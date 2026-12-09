# tinfoil.verifier

Offline verification of Tinfoil enclave attestation documents. The verifier
takes a document that you fetched, the nonce that you bound it to and the
repository or registry project that you trust, and returns a verification
report: the outcome of each step and the facts that the document proved, the
endorsed TLS key fingerprint and HPKE public key, the measured registers and
the deadline after which the result must not be reused. A rejected document
raises an error that carries the report of the rejection. It opens no
connections and keeps no state.

## Install and import

```sh
pip install tinfoil
```

```python
from tinfoil.verifier import Verifier, random_nonce
```

Every name documented here is importable from `tinfoil.verifier`; the
`_`-prefixed submodules are implementation detail and may change without
notice.

## Fetch, then verify

Verification is three steps: generate a nonce, fetch the document for that
nonce from the enclave, and verify it against the repository or registry
project that you expect the enclave to run. The verifier does not fetch; any HTTP client works.

```python
import urllib.request

from tinfoil.verifier import Pin, Verifier, VerifiedFacts, random_nonce


def fetch_and_verify(host: str, pin: Pin) -> VerifiedFacts:
    nonce = random_nonce()
    url = f"https://{host}/.well-known/tinfoil-attestation?nonce={nonce.hex()}"
    with urllib.request.urlopen(url, timeout=10) as response:
        document = response.read()
    report = Verifier().verify_v3(document, nonce, pin)
    assert report.verified_facts is not None  # always set on a report that verify_v3 returns
    return report.verified_facts
```

The pin is a `Pin`: `Pin(repo=...)` for a GitHub repository, `owner/name`,
`Pin(project=...)` for a config registry project, `org/project`, or both to
accept either. Each may carry a revision or a digest, as `org/project@v1.2.3`
or `org/project@sha256:<hex>`. Neither is satisfied by the other's collateral:
a document the pin does not cover is a `VerificationError` at the provenance
layer. Anything but a `Pin`, such as a bare string, is a `UsageError`.

`Pin()` accepts any config that the verifier's trust authorizes. Under default
config trust it is a `UsageError`; it needs an embedded config, a config
authorizer, config signing keys or `Registries`.

`check_pin_verifiability(pin)` raises the `UsageError` that `verify_v3` would
raise for that pin whatever the document, so that a caller can refuse a pin
before fetching anything.

A successful return is not the end of the caller's job. The returned
report's `verified_facts`, a `VerifiedFacts`, proves facts about the enclave
that served the document; the caller must bind its traffic to them:

- `verified.tls_public_key_fp`: pin every TLS connection to the enclave to
  this SPKI fingerprint (see "Pinning the TLS connection" below). A connection whose leaf
  certificate carries another key is not the attested enclave.
- `verified.hpke_public_key`: encrypt request bodies to this key when the
  transport uses HPKE, with the KEM that `verified.hpke_public_key_format`
  names: DHKEM(X25519, HKDF-SHA256) for `KEY_X25519_HPKE_V1_FORMAT`, and
  MLKEM768-X25519 for `KEY_MLKEM768_X25519_HPKE_V1_FORMAT`. The verifier
  checks only the key's size; check a hybrid key's ML-KEM-768 part with the
  encapsulation key check of FIPS 203 Section 7.2 before sealing to it.
- `verified.hpke_pq_public_key`: the optional `hpke-pq` key, always an
  MLKEM768-X25519 key. Where you can use MLKEM768-X25519, encrypt to this key
  instead of `hpke_public_key` when it is set; the enclave holds both keys.
  Where you seal to it, a failed ML-KEM check on it is a failure, not a
  reason to fall back to the `hpke` key. Where you can't use MLKEM768-X25519,
  ignore it and use the `hpke` key. `hpke_pq_public_key` is also None for an
  `hpke-pq` item in another format, which doesn't mean that the document has
  no such item: a consumer that uses this verifier alone must look for an
  `hpke-pq` item in `crypto_material` and reject the document when that item
  is in a format other than `KEY_MLKEM768_X25519_HPKE_V1_FORMAT`.
- `verified.freshness_expires_at`: stop using the result at this instant
  and verify a fresh document. It is the earliest approval/freshness deadline
  or current CPU collateral expiry, including when every reference is embedded.
  Verifier-produced results always have a deadline; clients reject manually
  constructed records whose deadline is `None`.

```python
from datetime import UTC, datetime


def still_usable(verified: VerifiedFacts) -> bool:
    expires = verified.freshness_expires_at
    return expires is not None and datetime.now(UTC) < expires
```

### Archived documents

`verify_v3` reads the clock once. `verify_v3_at` takes that instant from the
caller, which is how an archived document is re-verified as of the time it
was received:

```python
from datetime import UTC, datetime

received_at = datetime(2026, 8, 6, 12, 0, tzinfo=UTC)
report = Verifier().verify_v3_at(archived_document, archived_nonce, Pin(repo="org/repo"), received_at)
```

Authenticate that instant yourself. Every time-bound check, from the
freshness witnesses to the vendor certificate and CRL validity windows, is
made as of `verification_time`, so a time that an attacker can choose
accepts collateral that has since expired or been revoked. A naive datetime
is a `UsageError`.

## Config trust and policy

`Verifier()` with no arguments uses the embedded production trust roots,
Tinfoil's public config and artifact signing keys, and a seven-day
freshness bound. `Verifier(config, policy)` takes two optional values, both
plain frozen dataclasses:

- `config`, the config trust, names who vouches for the config that the
  enclave runs. None selects Tinfoil's public registry. The other choices
  are one value each:

  | Config trust | Effect |
  | --- | --- |
  | `Registries(ids)` | Configs that exactly these registries endorse, in place of the public registry alone. List `PUBLIC_REGISTRY_ID` to keep the public registry. |
  | `ConfigSigningKeys(keys)` | Configs whose endorsements these ECDSA P-256 keys sign, in place of Tinfoil's registry root. |
  | `ConfigAuthorizer(authorize)` | Caller policy that replaces config endorsement verification. |
  | `EmbeddedConfig(data, name)` | Exact JSON config bytes that the caller trusts outright. |
  | `EmbeddedConfigReference(digest, runtime, name)` | An exact config, by digest, and the runtime that it pins. |

- `policy`, a `Policy`, holds the checks that apply on top of the config
  trust:

  | Field | Effect |
  | --- | --- |
  | `pinned_registers` | Registers that the enclave must have measured, on top of what the release fixes. |
  | `freshness_max_age` | How old a witness or approval may be. `None` keeps seven days; a positive `timedelta` sets the bound, and zero or a negative age is a `UsageError`. |
  | `artifacts` | `EndorsedArtifacts(freshness_keys=...)`, the default, trusts the runtime and platform that the document's endorsements authenticate, with freshness approvals that Tinfoil's public keys or the given keys sign. `EmbeddedArtifacts(runtime=..., platform=...)` trusts the caller's own runtime manifest or platform artifact in place of its endorsement. |

Keys come from `load_public_key`, which accepts a PEM `PUBLIC KEY` block as
text or bytes, or SPKI DER, and rejects anything that is not an ECDSA P-256
key:

```python
from datetime import timedelta

from tinfoil.verifier import ConfigSigningKeys, Policy, Verifier, load_public_key

verifier = Verifier(
    ConfigSigningKeys([load_public_key(signing_key_pem)]),
    Policy(freshness_max_age=timedelta(days=1)),
)
```

Since each trust choice is one value, two choices that exclude each other
cannot be written together. The constructor checks each value and copies
what it keeps; a value of another type, an empty key or registry list, or a
malformed field is a `UsageError`. `EmbeddedArtifacts` needs a runtime or a
platform, and refuses `freshness_keys` when it embeds both, since no endorsed
artifact remains for the keys to verify. Any config trust other than None,
`EmbeddedArtifacts`, and `EndorsedArtifacts` with its own `freshness_keys`
require `attestation-collaterals/v3` collateral; a document that carries v2
collateral is then rejected at the provenance layer.

### Pinning registers

`Policy.pinned_registers` takes an `ExpectedSEVSNP` or an `ExpectedTDX`. Each set
register must match the enclave; an unset one (`None`, or `""` to the
parsers) is left to the release. A pin for one platform rejects every
enclave on the other.

```python
from tinfoil.verifier import Policy, Verifier, parse_expected_tdx

rtmr3 = "ab" * 48
pinned = Verifier(policy=Policy(pinned_registers=parse_expected_tdx("", "", "", "", rtmr3)))
```

To pin an enclave to exactly what it measured today, take the expectations
from its verified facts:

```python
locked = Verifier(policy=Policy(pinned_registers=verified.enclave_measurement.expected()))
```

## Reading the report

A `VerificationReport` describes one verification, step by step:

- `steps`: one `Step` for each layer, in order: `envelope`, `provenance`,
  `quote` and `policy` today. Each has a `layer`, a `status` (`STEP_PASSED`,
  `STEP_FAILED`, `STEP_SKIPPED` or `STEP_NOT_RUN`) and a `message`: the
  error's message for a failed step and the reason for a skipped one.
  Provenance is skipped when the verifier embeds every reference value, so
  that there is no endorsement to authenticate. `failed_step` is the step
  that failed, or `None`.
- `verified_facts`: the `VerifiedFacts` of an accepted document. It is set
  if and only if no step failed, and it is the only part of a report that
  carries the keys that a connection binds to.
- `partial_facts`: what a rejected verification established before the step
  that failed. It is set if and only if a step failed.
- `metadata`: the verifier's identity and the appraisal instant,
  `verified_at`, which the verifier supplies rather than the document, and
  `host`, which the verifier leaves `None` and a client sets (see below).

`verify_v3` returns a report only for a document that it accepts. A rejected
document raises a `VerificationError` whose `report` has the failed step and
the partial facts, so that a caller can never mistake a failed report for a
successful one. A `UsageError` has no report, since verification never
started.

`PartialFacts` hold two groups. `expected`, an `ExpectedFacts`, is set once
provenance passed or was skipped: the accepted `artifact`, `config` and `platform`, the
`code_measurement` that the release fixes, in the layout of the platform that
the document's CPU evidence names, and, once the policy step resolved it,
`measurement`, every register that the quote must attest, even if a later
check of that step failed. `measured`, a `MeasuredFacts`, is set once the
envelope passed: the `cpu` evidence, whose `measurement` is every register
that the hardware measured, set only once the quote authenticated, and the
`tls_public_key_fp`, `hpke_public_key_fp` and `hpke_pq_public_key_fp` that
the document endorses. An HPKE fingerprint is the lowercase-hex SHA-256 of the
key's bytes (`hpke_public_key_fp(key)` computes it for either item), never the
key itself. In a rejected
report the fingerprints are the document's claim, unverified: only the policy
step binds the keys to the enclave.

```python
from tinfoil.verifier import Pin, VerificationError, Verifier


def explain(document: bytes, nonce: bytes, pin: Pin) -> str:
    try:
        report = Verifier().verify_v3(document, nonce, pin)
    except VerificationError as err:
        rejected = err.report
        assert rejected is not None
        partial = rejected.partial_facts
        expected = partial.expected if partial is not None else None
        measured = partial.measured if partial is not None else None
        if expected is not None and expected.measurement is not None and measured is not None and measured.cpu:
            return f"expected {expected.measurement}, measured {measured.cpu.measurement}"
        return f"rejected at {err.layer}: {err.message}"
    return report.to_json(indent=2)
```

A report and its facts are frozen. `to_dict()` returns the report in the
JSON form that every Tinfoil SDK writes, as a `dict` of JSON values, and
`to_json()` returns it as a string, compact or with `indent`:

```json
{
  "schema_version": 1,
  "steps": [
    {"layer": "envelope", "status": "passed"},
    {"layer": "provenance", "status": "passed"},
    {"layer": "quote", "status": "passed"},
    {"layer": "policy", "status": "failed", "message": "<detail>"}
  ],
  "partial_facts": {
    "expected": {"config_repo": "...", "artifact": {}, "code_measurement": {}, "measurement": {}},
    "measured": {"cpu_measurement": {}, "tls_public_key_fp": "<hex>", "hpke_public_key_fp": "<hex>", "hpke_pq_public_key_fp": "<hex>"}
  },
  "metadata": {
    "verified_at": "2026-11-24T16:00:00Z",
    "verifier": {"name": "tinfoil-python", "version": "<version>"},
    "host": "inference.tinfoil.sh"
  }
}
```

Keys are snake_case, hex is lowercase and times are RFC 3339 in UTC, written
with `Z`. A report has `verified_facts` on success and `partial_facts` on a
rejection, never both. A fact that was not established is left out, never
written as `null` or `""`, while an established fact that is empty stays, as
in `"measured": {}`. A measurement names its platform and its registers:
`{"platform": "sev-snp", "launch": ...}` or `{"platform": "tdx", "mrtd": ...,
"rtmr0": ..., "rtmr1": ..., "rtmr2": ..., "rtmr3": ...}`, and a code
measurement leaves out the registers that the release leaves to the platform.
The channel keys appear only in `verified_facts.crypto_material`. A step has a
`message` only when it failed or was skipped. `metadata.verifier` is present
when the installed package names its version. `metadata.host` names the host
that a client contacted for the document (the router that a router client
chose, or a gateway replica). The clients set it on every report that they
produce or return, and the verifier, which doesn't know the host, leaves it
out. To name it on a report that you get from the verifier, build a copy:
`dataclasses.replace(report, metadata=dataclasses.replace(report.metadata, host=host))`. It is what the client connected to, not an attested fact, so it
proves nothing about the enclave. `REPORT_SCHEMA_VERSION` is the
form's version: adding a member keeps it, and removing, renaming or
redefining one bumps it.

The JSON is for display and transport only, and it never authorizes
anything. Nothing in this package reads it back into a report or into
verified facts, and anyone can write verified facts in JSON, so a client
binds a channel only to the `VerifiedFacts` of a verification that it ran
itself, never to a key that it read from the JSON.

## Reading the verified facts

`VerifiedFacts` is a frozen record. The measurements are a tagged union, so
`match` on the class:

```python
from tinfoil.verifier import SEVSNP, TDX, Measurement


def describe(measurement: Measurement) -> str:
    match measurement:
        case SEVSNP(launch=launch):
            return f"SEV-SNP launch {launch.hex()}"
        case TDX(mrtd=mrtd, rtmr3=rtmr3):
            return f"TDX mrtd {mrtd.hex()} rtmr3 {rtmr3.hex()}"


summary = describe(verified.enclave_measurement)
```

`code_measurement` is what the release fixes (`Expected*`, with `None` for
a register left to the platform) and `enclave_measurement` what the
hardware measured (`SEVSNP` or `TDX`, every register set). `config`,
`runtime` and `platform` say which reference values were accepted and on
whose authority (`source` is `"endorsement"`, `"embedded"` or `"policy"`);
a string fact that was not established is `""` and a time is `None`.

`to_dict()` and `to_json()` write the facts as the `verified_facts` member of
the report's JSON form, with registers as lowercase hex and times as RFC 3339
in UTC:

```python
as_dict = verified.to_dict()
compact = verified.to_json()
pretty = verified.to_json(indent=2)
```

The TLS fingerprint and HPKE key are the two crypto-material items that
every client needs, and the record names them. Any endorsed item is also
read by id and format; the TLS item carries the SPKI fingerprint format:

```python
from tinfoil.verifier import KEY_SPKI_FP_SHA256_V1_FORMAT

tls_fp = verified.tls_public_key_fp
same_fp = verified.crypto_material_data("tls", KEY_SPKI_FP_SHA256_V1_FORMAT)
```

`None` means that the document endorses no such item.

## Errors

Every error that the verifier raises is a `VerifyError`, with two
subclasses that call for different responses:

- `UsageError`: the verifier was built or called with invalid inputs. Fix
  the caller; retrying will not help. `str(err)` is the message. It is also
  a `ValueError`.
- `VerificationError`: the document must not be trusted. `err.layer` names
  the layer that rejected it, one of `LAYER_ENVELOPE`, `LAYER_PROVENANCE`,
  `LAYER_QUOTE` and `LAYER_POLICY` today, and `err.message` says why;
  `str(err)` is `"<layer>: <message>"`. `err.report` is the report of the
  rejected verification.

```python
from tinfoil.verifier import LAYER_PROVENANCE, Pin, UsageError, VerificationError, Verifier


def classify(document: bytes, nonce: bytes, project: str | None) -> str:
    try:
        Verifier().verify_v3(document, nonce, Pin(project=project))
    except UsageError as err:
        return f"bug in the caller: {err.message}"
    except VerificationError as err:
        if err.layer == LAYER_PROVENANCE:
            return f"reference values rejected, possibly a stale witness: {err.message}"
        return f"rejected at {err.layer}: {err.message}"
    return "verified"
```

A rejection at the provenance layer may be transient: a freshness witness
that has gone stale reads the same as a forged one, and a fresh document
from the enclave may verify. The message is the only distinction today.

A failure inside a layer that is not one of the verifier's own errors is
reported as a `VerificationError` at that layer with the underlying
exception as `__cause__`; an unfamiliar message may mean that the verifier
failed rather than that the document was forged. A `UsageError` raised
inside the pipeline passes through unwrapped.

The measurement parsers (`parse_register`, `parse_expected_sevsnp`,
`parse_expected_tdx`) and the measurement records raise a plain
`ValueError` for a malformed register, naming the field:

```python
from tinfoil.verifier import parse_expected_tdx

try:
    parse_expected_tdx("", "", "", "", "not hex")
except ValueError as err:
    problem = str(err)  # "rtmr3: register must be 96 hex characters, got 7"
```

## Pinning the TLS connection

`cert_pubkey_fp(cert_der)` computes the SPKI fingerprint of a DER
certificate in the form that `tls_public_key_fp` reports. A caller that
brings its own transport compares `cert_pubkey_fp` of the peer certificate
with `tls_public_key_fp` after the handshake and before the first byte is
written; the [client README](../../../README.md#pinning-your-own-tls-connection)
shows how.

## What is not here

The package verifies; it does not fetch documents, cache verifications,
renew them before `freshness_expires_at`, or speak HTTP. Those live in the
`tinfoil` package's clients: `RouterHTTPClient` for Tinfoil's router,
`EnclaveHTTPClient` for one enclave and `GatewayHTTPClient` for the gateway,
with `OpenAIClient` over any of them and `create_client` for the router. The enclave clients
verify a document before they return; the router client verifies the
router it discovers, or its fallback host on first use; the gateway client
verifies each model's replica on that model's first request. Every one
pins its transport to `tls_public_key_fp` or encrypts to `hpke_public_key`
as its transport calls for, and verifies again before the deadline. Use the verifier directly when you bring your own
transport.

## Auditing the code

The pipeline runs in `_verifier.py`: envelope, then reference values, then
the CPU quote, then policy. Each stage is its own subpackage:

| Subpackage | What it does |
| --- | --- |
| `_document` | Parses the attestation document with a strict JSON reader, checks the nonce binding and decodes each collateral entry by its format. |
| `_endorsement` | Authenticates reference values: release references, provenance bundles, config and artifact approvals and freshness witnesses, against the Sigstore trust root. |
| `_policy` | The platform policy artifact: which machines are endorsed, which configurations they may run and what each must satisfy. |
| `_quote/sev` | Authenticates an AMD SEV-SNP attestation report against the embedded AMD roots, the VCEK chain and CRL, and reads its measurement. |
| `_quote/tdx` | Authenticates an Intel TDX quote against the embedded Intel root, the PCK chain and PCS collateral, and reads its registers. |
| `_sigstore` | Sigstore bundles, keyed and certified signatures, RFC 3161 timestamps and the trusted root. |
| `_x509` | A strict DER decoder and the certificate, chain and CRL checks that the rest builds on. |
| `_verifier` | The `Verifier` type, its options and the pipeline that joins the stages; `_verification.py` holds the record. |

Trust anchors are embedded under `_trust`: the AMD Genoa and Turin
certificate chains, the Intel SGX root, the Sigstore trusted root and the
public signing keys. The public constructor accepts no replacements for
them.

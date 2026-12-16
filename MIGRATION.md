# Migrating to the v3 client

The client verifies enclaves with version 3 of Tinfoil's attestation format, through a verifier that is its own package, `tinfoil.verifier`. The low-level clients are `httpx` clients for one route each, and `OpenAIClient` is an `openai` client subclass built on top of one of them, so every HTTP resource of the `openai` package is available and the OpenAI client is the client itself; the websocket entry points are refused, as the table below says. The OpenAI clients need the optional `openai` extra: install `tinfoil[openai]`.

## From 0.16.1

A gateway client no longer fetches the gateway's catalog. `GatewayHTTPClient(...)` and `await AsyncGatewayHTTPClient.create(...)` do no network I/O, so an unreachable gateway fails a model's first request rather than the constructor. On that request the client asks the gateway for a replica, `GET {url}/replica-attestation?nonce={hex}`, with the model, the request's `Authorization` header and its cache hints; the gateway answers with the replica's attestation document, a label that names the replica, and the project and repository to verify it against. A redirect in answer to that request is a `NetworkError` and is not followed. The client verifies the document under its own policy before it seals anything, and asks again with `&exclude={labels}` when a replica fails verification, for three answers at most, after which the request fails with the last verification error. It remembers one replica for each model and value of the cache hints without their size, whatever the credential, for up to 1024 requests, and a replica that a seal redirect names takes the place of the one remembered. It keeps up to 256 replicas, and gives up the one that it used least recently. When the gateway refuses to select a replica, for example with `404` for a model that it doesn't serve, its answer is the request's response, as an API error is, and `ensure_verified(model)` raises a `ConfigurationError` for the `404` and a `NetworkError` for any other error status. With a `catalog=` option the client still never asks the gateway: a request that no replica is remembered for takes one of the hosts of the model's entry, the first that verifies of a random order. In 0.16.1 it took the host that its cache prefix ranked first.

| 0.16.1 | Now |
| --- | --- |
| `gateway.models()`, `await gateway.models()` | Removed. Send `GET {base_url}v1/models` without a body through `http_client`, or call `models.list()` on an `OpenAIClient`: the request goes to the gateway as it is, without EHBP, and the gateway's answer, which is not attested, is returned unchanged |
| A constructor that raised `NetworkError` when the catalog could not be fetched | The first request for a model, or `ensure_verified(model)`, raises it |
| `ReplicaVerification.host`, a replica's host | The label that the gateway names the replica by, which is not a host to connect to; with `catalog=`, still the catalog's host |
| `X-Tinfoil-Cache-Prefix` on a gateway client's requests | Replaced by `X-Tinfoil-Cache-Hints`: a token for the cache partition, one each for the `prompt_cache_key`, the tools, the system message and the first user message within 1024 bytes of its own, one for the whole first user message, and the size of the body. Every chat completions, completions and responses request carries it, whatever its size |
| A router client sent `user_cache_secret` as it was given, and left a caller's non-empty value in a body alone | A router or gateway client sets the body's `user_cache_secret` and `cache_salt` to two values derived from the secret, in place of a caller's; a caller's non-empty `user_cache_secret` is the secret of its request. Prompt caches that were filled before are not hit again |
| A gateway client derived `cache_salt` from the secret and the API key, and removed `user_cache_secret` from the body | The API key enters no derivation: give callers whose caches are to be kept apart a `user_cache_secret` of their own |
| A caller's `Tinfoil-SDK` or `Tinfoil-SDK-Version` header on a request through a gateway client | Replaced by the SDK's name and version, which every request to the gateway carries |

## From 0.16.0

`ModelPin` takes a config registry project, `ModelPin(project="tinfoil-inference/<name>[@revision][@sha256:<digest>]")`, and a gateway client verifies a pinned model's replicas against that complete reference. Its `repo` field is deprecated and emits a `DeprecationWarning`: a repository pin matches only v2 collateral, while Tinfoil's model enclaves attest through `tinfoil-inference` projects, and `repo` will be removed with v2 collateral. Replace `ModelPin("tinfoilsh/<name>")` with `ModelPin(project="tinfoil-inference/<name>")`. A pin that names both `project` and `repo`, or neither, is a `ConfigurationError` when the client is constructed, as is a project outside `tinfoil-inference`. A request for a pinned model whose entry, from the gateway or a `catalog`, names another project is an `AttestationError` before any replica is contacted, and one whose entry names no `tinfoil-inference` project, such as an entry that names only a repository, is a `ConfigurationError`. A repository pin keeps working as before, and it is never satisfied by a registry project of the same name.

A document may now carry an optional `hpke-pq` item, an MLKEM768-X25519 key, which `VerifiedFacts.hpke_pq_public_key` returns and whose fingerprint the report shows as `hpke_pq_public_key_fp`. The EHBP transport seals to it in preference to the `hpke` key wherever `cryptography` has ML-KEM, but it still requires the `hpke` item, so that a document with only an `hpke-pq` key is an `AttestationError` under EHBP; the TLS transport needs neither. An `hpke-pq` item in any other format is an `AttestationError` under either transport.

The `tinfoil-ehbp` requirement rises from 0.7.2 to 0.8.0, which returns a sealed 1xx or 2xx response only after its first chunk authenticates. A first chunk that fails to authenticate, a success response that ends before any chunk, or a read failure before the first chunk is now raised by the call that returns the response, such as entering `client.stream(...)`, rather than while the body is read. It is still an `AttestationError` whose cause is the EHBP error, it doesn't invalidate the verification or replay the request, and through the OpenAI clients it still reaches the caller without a retry. A failure in a later chunk still surfaces while the body is read.

## From 0.16.0rc5

A connection that the TLS transport pins to the attested key, which the enclave and router clients use by default, now offers TLS 1.3 only, and on Python 3.15 and later only the hybrid post-quantum key exchange groups `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`. A pinned connection to a server or proxy that can't do TLS 1.3, or on Python 3.15 and later that accepts none of those groups, now fails the handshake with a `NetworkError` rather than an `httpx.ConnectError`, and no request is sent. On Python 3.15 and later linked to an OpenSSL older than 3.5, constructing a client with the TLS transport is a `ConfigurationError`; use the EHBP transport there. Unpinned connections, such as the attestation fetch, router discovery, relays and the gateway catalog, keep the default TLS settings of `httpx`.

The `cryptography` requirement rises from 42 to 48. `VerifiedFacts.hpke_public_key` can now return a 1216-byte MLKEM768-X25519 key as well as a 32-byte X25519 key; the new `hpke_public_key_format` names the format that it is in. Code that assumes a 32-byte key should check the format. With a `cryptography` built against an OpenSSL older than 3.5, which lacks ML-KEM, an EHBP request to an enclave whose key is hybrid is a `ConfigurationError` that is raised before anything is sent.

## From 0.16.0rc4

The router clients no longer fetch a list of routers from `https://atc.tinfoil.sh/routers` and then the document of each router that they try. They make one request per candidate, `GET https://atc.tinfoil.sh/router-attestation?nonce={hex}`, and the endpoint picks a router and returns that router's document for the client's nonce, with the router's host in the `Tinfoil-Router-Host` header. A router that fails verification is excluded from the next request, as `&exclude={hosts}`, and a request that fails ends discovery with the fallback, `inference.tinfoil.sh`.

| 0.16.0rc4 | Now |
| --- | --- |
| `fetch_router_list=RouterListRelay(url)`, which fetched `{url}/routers` | `fetch_router_attestation=RouterAttestationRelay(url)`, which fetches `{url}/router-attestation?nonce={hex}[&exclude={hosts}]`. The relay forwards it to `https://atc.tinfoil.sh/router-attestation` with the same query and returns the status, the body and the `Tinfoil-Router-Host` header unchanged |
| A `RouterListFetcher`, or an `AsyncRouterListFetcher` on the asynchronous clients, returning the hosts to try | A `RouterAttestationFetcher`, or an `AsyncRouterAttestationFetcher`, called as `(nonce, exclude)` and returning `(host, document)`: a router that `exclude` doesn't name and its document for `nonce` |
| `fetch_attestation` fetching the document of each router that discovery tried | `fetch_attestation` fetching the documents of the fallback and of every later verification of the chosen router; a candidate's document comes with the candidate |
| Routers tried in a shuffled order | The endpoint picks the router |

A router host, from the header or from a fetcher, must now have one spelling: a DNS name or dotted-decimal IPv4 address, or an IPv6 address in brackets in its canonical form, with no zone and not IPv4-mapped, with a port only when it isn't 443. Any other host is a failed fetch, which ends discovery with the fallback.

## From 0.16.0rc3 and earlier pre-releases

The pre-releases configured clients with options that were checked against each other at run time. Settings that only make sense together are now one value: the trust argument, the `Transport` option and the verifier's config trust and `Policy` are each a frozen dataclass of one variant, so a combination that would be invalid can no longer be written.

| 0.16.0rc3 | Now |
| --- | --- |
| `pip install tinfoil` for the OpenAI clients | `pip install 'tinfoil[openai]'`. Without the extra, the verifier and the HTTP clients work, and an OpenAI name raises a `ModuleNotFoundError` that names it |
| `EnclaveHTTPClient(host, Pin(repo=r))` | `EnclaveHTTPClient(host, RepoPin(r))` |
| `Pin(project=p)` | `ProjectPin(p)` |
| `Pin(repo=r, project=p)` | `EitherPin(r, p)` |
| `Pin()` with a verifier that trusts the config itself | The trust variant that names that trust: `SignedBy(keys, project=None)`, `AuthorizedBy(authorize)` or `EmbeddedConfig(data, name)` |
| `verifier=Verifier(config_registry_ids=ids)` with `Pin(project=p)` | `ProjectPin(p, registry_ids=ids)`. `None` trusts the public registry and an empty list is a `ConfigurationError` |
| `tinfoil.Pin` | Removed; `tinfoil.verifier.Pin` stays for the verifier |
| `client.pin` | `client.trust` on the enclave clients, which returns the trust argument. The router clients have neither: the router's trust is fixed |
| `verifier=Verifier(...)` on a client | `policy=Policy(...)`, a `tinfoil.verifier.Policy`; the client builds the verifier, and an invalid policy is a `ConfigurationError` |
| `ModelPin(repo, verifier)` | `ModelPin(project=p, policy=policy)`; `None` inherits the gateway's policy. `ModelPin(repo, policy)` still works but is deprecated |
| `pinned_models_only=True` on a gateway client | Removed; a gateway client serves the models that it has pins for, and a model without a pin only from the `tinfoil-inference` config registry project that the gateway, or a `catalog`, names for it. A request for a model without a pin that they name anything else for, or for a model that a `catalog` lacks, is a `ConfigurationError`. The gateway's `policy` applies to the models without a pin and to the pins that set none |
| `transport_mode="tls"` | `transport=TLS()`, or nothing: it is the default |
| `transport_mode="ehbp"` | `transport=EHBP()` |
| `transport_mode="ehbp", base_url=proxy` | `transport=EHBP(proxy_url=mount)`, where `mount` is where the proxy is mounted, without the API path: `base_url="https://proxy.example/v1/"` becomes `proxy_url="https://proxy.example/"`, and the OpenAI client adds `/v1/` |
| `base_url=` a path on the enclave's own origin | Removed; pass `api_path=` to `OpenAIClient` for an API that is not at `/v1/`. It must be an RFC 3986 absolute path; an empty `api_path` is a `ConfigurationError` rather than `/v1/`, so leave it out for the default |
| `TransportMode`, `DEFAULT_TRANSPORT_MODE` | `Transport`, `TLS`, `EHBP` |
| A gateway client's `url` carrying the API path, `https://inference-gateway.tinfoil.sh/v1/` by default | The gateway's origin or the URL that it is mounted under, without the API path: `https://inference-gateway.tinfoil.sh/` by default, and `url="https://gateway.example/v1/"` becomes `url="https://gateway.example/"`. `OpenAIClient` joins its `api_path`, `/v1/` by default, under it, as under a proxy URL, and the attestation fetches join under a mounted URL's path rather than going to the host's root. `DEFAULT_GATEWAY_URL` has no `/v1/` |
| `user_cache_secret=` on an enclave client | Removed; the enclave client sends bodies as they are. Set `user_cache_secret` in each request body, for example with `extra_body`. The router and gateway clients keep the option |
| `EnclaveOpenAIClient(host, pin, <HTTP options>, http_timeout=t, **openai)` | `OpenAIClient(EnclaveHTTPClient(host, trust, <HTTP options>, timeout=t), **openai)` |
| `RouterOpenAIClient(...)`, `GatewayOpenAIClient(...)` | `OpenAIClient(RouterHTTPClient(...), ...)`, `OpenAIClient(GatewayHTTPClient(...), ...)` |
| `await AsyncEnclaveOpenAIClient.create(...)` and the other async OpenAI clients | `AsyncOpenAIClient(await AsyncEnclaveHTTPClient.create(...), ...)`; the OpenAI client does no network I/O, so it has a plain constructor |
| `create_client`, `Client`, `create_async_client`, `AsyncClient` | Unchanged; `Client` is now an `OpenAIClient` over a `RouterHTTPClient` |
| `base_url=` or `data_residency=` among the `openai` options | Ignored rather than refused: the SDK sets the base URL itself, after the caller's options, and `OPENAI_BASE_URL` has no effect either |
| `Verifier(config_registry_ids=ids)` | `Verifier(Registries(ids))`; list `PUBLIC_REGISTRY_ID` to keep the public registry |
| `Verifier(config_signing_keys=keys)` | `Verifier(ConfigSigningKeys(keys))` |
| `Verifier(config_authorizer=f)` | `Verifier(ConfigAuthorizer(f))`; `ConfigAuthorizer` is now this dataclass rather than the callable's type |
| `Verifier(embedded_references=EmbeddedReferences(config=c, runtime=r, platform=p))` | `Verifier(c, Policy(artifacts=EmbeddedArtifacts(runtime=r, platform=p)))`, with `c` an `EmbeddedConfig` or `EmbeddedConfigReference` |
| `Verifier(freshness_signing_keys=keys)` | `Verifier(policy=Policy(artifacts=EndorsedArtifacts(freshness_keys=keys)))`, or `freshness_keys` on `EmbeddedArtifacts` |
| `Verifier(pinned_registers=e, freshness_max_age=a)` | `Verifier(policy=Policy(pinned_registers=e, freshness_max_age=a))` |
| `freshness_max_age=timedelta(0)`, a bound of zero | A `UsageError` (a `ConfigurationError` from a client), since it would reject every witness; `None` still selects the seven-day default |
| `Verifier.caller_authorizes_config` | Removed |
| `verify_v3(...)` and `verify_v3_at(...)` returning a `Verification` | A `VerificationReport`; the facts are its `verified_facts`, a `VerifiedFacts`, which is `Verification` renamed without `metadata`. The metadata is the report's `metadata`. A `VerificationError` carries the rejection's report as `report` |
| `Verification.to_dict()` and `to_json()` | `VerificationReport.to_dict()` and `to_json()` write the report in the JSON form that every Tinfoil SDK writes: `schema_version` `1`, the `steps`, exactly one of `verified_facts` and `partial_facts`, and `metadata` with `verified_at`, `verifier` when the installed package names its version, and `host`, the host that the client contacted, in a report that a client hands out; the host is not attested. `VerifiedFacts.to_dict()` writes the `verified_facts` member, which leaves out `code_tag` when the artifact has no tag and `code_measurement` when the release fixes no register on the enclave's platform, rather than writing `""` or a measurement without registers. A CPU measurement in partial facts is `cpu_measurement`. Nothing reads the JSON back, and it authorizes nothing |
| `verification_check` called with a `Verification` | Called with the `VerifiedFacts` |
| `client.current`, the last successful verification | `client.current_verification()`, the report of the verification that requests are bound to now, or `None` once it has expired or a failure discarded it; `client.last_verification_attempt()` returns the most recent attempt as `(report, error)`, in which a later failure replaces an earlier success. On a gateway client, `current()` is `replicas()`, a list of `ReplicaVerification` whose `verification` field is replaced by `current`, under the same rule, and `last_attempt`, the replica's most recent attempt as `(report, error)` |
| A gateway client's `ensure_verified(model)` only | Also `reverify(model)`, which verifies again the replica that `ensure_verified(model)` would return |
| `ensure_verified()` and `reverify()` returning a `Verification` | A `VerificationReport`; read its `verified_facts` |
| Watching verifications | `on_verification_attempt=` on every HTTP client, called with the host, the report and the error of every attempt |

The checks that rejected conflicting options are gone with them, since those combinations can no longer be written. The one check that spans two fields that remains is `EmbeddedArtifacts` with both artifacts embedded and `freshness_keys` set, since nothing would be left for the keys to verify.

## From 0.15

The table maps each name and option of 0.15 to its replacement; a sentence follows where the mapping is not one to one.

| 0.15 | v3 |
| --- | --- |
| `TinfoilAI(api_key=k)` | `create_client(api_key=k)` |
| `TinfoilAI(enclave=host, repo=r, api_key=k)` | `OpenAIClient(EnclaveHTTPClient(host, RepoPin(r)), api_key=k)`. `host` and the trust are positional and required. The trust names what vouches for the enclave's config: `RepoPin(r)` for a GitHub repository, `ProjectPin(p)` for a config registry project, `EitherPin(r, p)` to accept either, or `SignedBy`, `AuthorizedBy` or `EmbeddedConfig` for configs that you vouch for yourself. A bare string or `None` is a `ConfigurationError`. The HTTP client's `repo` property is `trust`. |
| `AsyncTinfoilAI(...)` | `await create_async_client(...)` for the router, `AsyncOpenAIClient(await AsyncEnclaveHTTPClient.create(host, RepoPin(r)), ...)` for one enclave. Every asynchronous HTTP client is built with `await Cls.create(...)`, since it verifies. |
| `client.chat`, `client.embeddings`, `client.audio` | Unchanged, and every other resource of the `openai` package with them, except the websocket entry points: `realtime`, its `beta.realtime` alias and the `connect` methods of `responses`, `beta.responses`, `live`, `live.sideband` and `live.forks` raise `ConfigurationError`, because a websocket can't use the attested HTTP client and would bypass the attested connection. The `websocket_base_url` option is refused for the same reason when it is set; `None` counts as unset. |
| `client.client` | The client itself: it is an `openai.OpenAI`. |
| `client.enclave` | `client.http_client.enclave` |
| `NewSecureClient().get(url, headers, timeout)`, `.post(...)` | `RouterHTTPClient()`, or `EnclaveHTTPClient(host, RepoPin(repo))`, then `c.http_client.get(c.base_url + "v1/...", headers=..., timeout=...)`, which returns an `httpx.Response`. `http_client` is an `httpx.Client` with every method, and `base_url` ends in a slash. |
| `SecureClient`, `make_secure_http_client()`, `make_secure_async_http_client()` | `EnclaveHTTPClient(host, RepoPin(repo)).http_client` and `(await AsyncEnclaveHTTPClient.create(host, RepoPin(repo))).http_client`. |
| `SecureClient.verify()`, `assert_request_allowed()` | `ensure_verified()` returns a verification that is valid now and `reverify()` forces a fresh one; the origin guard is built into `http_client`, which refuses requests to any other origin. |
| `get_router_address(platform)` | Removed. `RouterHTTPClient()` and `create_client()` discover, verify and keep the router; `.enclave` on the HTTP client names it. |
| `measurement=` | `policy=Policy(pinned_registers=ExpectedSEVSNP(...))` or `ExpectedTDX(...)` pins registers on top of the repository's release; `EmbeddedConfig(data)` as the trust supplies an embedded config instead of an endorsed one. `Policy` and the register types are `tinfoil.verifier` names. |
| `attestation_bundle_url=` | Removed. v3 documents carry their provenance, so there is no bundle to fetch. |
| `transport=` | `transport=TLS()`, the default, or `transport=EHBP()`. |
| `base_url=` | `transport=EHBP(proxy_url=...)` for a proxy, where the URL is where the proxy is mounted; `api_path=` on `OpenAIClient` for an API path other than `/v1/`. A `base_url` among the `openai` options has no effect. |
| `user_cache_secret=` | The same name on the router and gateway clients, which use a random secret that is generated once per process when it is unset; pass a value for a secret that is stable across processes. An enclave client has no cache-secret option. |
| `timeout=` on `TinfoilAI` | `timeout=` on `OpenAIClient`, which is the `openai` package's per-request timeout, and `timeout=` on the HTTP client, the attested client's: the attestation fetch and requests through `http_client`. |
| `get_verification_document()`, `VerificationDocument` | `client.http_client.ensure_verified()`, a `tinfoil.verifier.VerificationReport` whose `verified_facts` have `code_tag`, `code_digest`, `config_repo`, `enclave_measurement`, `tls_public_key_fp`, `hpke_public_key` and `freshness_expires_at`, with `metadata.verified_at` and `to_json()` on the report. `current_verification()` returns the report of the verification that requests are bound to now, and `last_verification_attempt()` the most recent attempt, as `(report, error)`, both without I/O. |
| `ValueError` on bad options | `ConfigurationError`, beside `AttestationError` (the enclave could not be trusted) and `NetworkError` (attestation material could not be fetched). All three subclass `TinfoilError`. The `openai` package's errors are unchanged, and re-exported from `tinfoil`. |
| `tinfoil.attestation`, `tinfoil.sigstore`, `tinfoil.github` | `tinfoil.verifier`: `Verifier().verify_v3(document, nonce, Pin(repo=repo, project=project))` returns a `VerificationReport` whose `verified_facts` are what the document proved, or raises `VerificationError`, which carries the report of the rejection, when the evidence is rejected and `UsageError` when the call is invalid, as when `Pin()` meets a verifier with default config trust. |

## Examples

The router, with a chat completion:

```python
import os

from tinfoil import create_client

client = create_client(api_key=os.environ["TINFOIL_API_KEY"])
chat_completion = client.chat.completions.create(
    model="llama3-3-70b",
    messages=[{"role": "user", "content": "Hi"}],
)
```

One enclave, with the verification read back:

```python
import os

from tinfoil import EitherPin, EnclaveHTTPClient, OpenAIClient

http_client = EnclaveHTTPClient(
    "inference.tinfoil.sh",
    EitherPin("tinfoilsh/confidential-model-router", "tinfoilsh/confidential-model-router"),
)
client = OpenAIClient(http_client, api_key=os.environ["TINFOIL_API_KEY"])
verified = http_client.ensure_verified().verified_facts
assert verified is not None
print(verified.code_tag, verified.tls_public_key_fp)
print(verified.to_json())
```

A proxy, in place of `transport_mode="ehbp", base_url=...`:

```python
import os

from tinfoil import EHBP, OpenAIClient, RouterHTTPClient

http_client = RouterHTTPClient(transport=EHBP(proxy_url="https://proxy.example.com/tinfoil"))
client = OpenAIClient(http_client, api_key=os.environ["TINFOIL_API_KEY"])  # sends to .../tinfoil/v1/
```

A request outside the OpenAI API:

```python
from tinfoil import RouterHTTPClient

client = RouterHTTPClient()
response = client.http_client.get(client.base_url + "v1/models", timeout=30)
print(response.status_code)
```

Pinned registers, in place of `measurement=`:

```python
import os

from tinfoil import EitherPin, EnclaveHTTPClient, OpenAIClient
from tinfoil.verifier import Policy, parse_expected_sevsnp

launch = os.environ["EXPECTED_LAUNCH_MEASUREMENT"]  # 96 hex characters
http_client = EnclaveHTTPClient(
    "inference.tinfoil.sh",
    EitherPin("tinfoilsh/confidential-model-router", "tinfoilsh/confidential-model-router"),
    policy=Policy(pinned_registers=parse_expected_sevsnp(launch)),
)
client = OpenAIClient(http_client, api_key=os.environ["TINFOIL_API_KEY"])
```

The errors:

```python
import os

from tinfoil import AttestationError, ConfigurationError, NetworkError, create_client

try:
    client = create_client(api_key=os.environ["TINFOIL_API_KEY"])
except ConfigurationError as err:
    print("fix the options:", err)
except NetworkError as err:
    print("retry later:", err)
except AttestationError as err:
    print("the router could not be trusted:", err)
```

"""The conformance adapter's wire contract, driven in-process.

Every v3 vector is run through ``run``: an implemented stage must produce the
fixture's verdict and facts; an unimplemented one must exit unsupported and
nothing else. The CLI is exercised once end to end as a subprocess.
"""

from __future__ import annotations

import base64
import decimal
import hashlib
import io
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

import tinfoil_conformance as adapter

_CLI = Path(__file__).resolve().parents[2] / "conformance" / "tinfoil_conformance.py"

_FACTS = (
    "code_digest",
    "code_measurement",
    "enclave_measurement",
    "tls_public_key_fp",
    "hpke_public_key",
    "signing_key_hint",
    "timestamp",
)

_WELL_FORMED: dict[str, Any] = {
    "schema_version": "1",
    "document_b64": "e30=",
    "nonce_hex": "00" * 32,
    "repo": "tinfoilsh/confidential-model-router",
}


def test_capabilities_shape() -> None:
    caps = adapter.capabilities()
    assert caps["schema_version"] == "1"
    assert caps["sdk"] == "tinfoil-python"
    v3 = caps["v3"]
    assert v3["supported"] is bool(v3["stages_supported"])
    assert set(v3["stages_supported"]) <= set(adapter.ALL_STAGES)
    assert set(v3["synthetic_roots"]) == {"amd", "intel", "sigstore"}
    assert v3["channel_binding"] in {"tls-spki", "hpke", "none"}
    assert v3["verification_report"] is True


@pytest.mark.parametrize(
    "raw",
    [
        [],
        "text",
        {},
        {"schema_version": "2"},
        {"schema_version": 1},
        {**_WELL_FORMED, "document_b64": "not base64!"},
        {**_WELL_FORMED, "document_b64": "e30"},  # missing padding
        {**_WELL_FORMED, "nonce_hex": "AB"},  # upper case
        {**_WELL_FORMED, "nonce_hex": "abc"},  # odd length
        {**_WELL_FORMED, "nonce_hex": " abcd"},  # whitespace
        {**_WELL_FORMED, "nonce_hex": "0xabcd"},  # prefix
        {**_WELL_FORMED, "repo": None},  # null is not an absent member
        {**_WELL_FORMED, "project": None},
        {**_WELL_FORMED, "verification_time_unix": None},
        {**_WELL_FORMED, "signing_keys_pem": None},
        {**_WELL_FORMED, "extra": 1},  # unknown member
        {**_WELL_FORMED, "amd_root_ca_pem": "x"},  # without ask_pem
        {**_WELL_FORMED, "ask_pem": "x"},  # without amd_root_ca_pem
        {**_WELL_FORMED, "verification_time_unix": "1"},
        {**_WELL_FORMED, "verification_time_unix": -1},
        {**_WELL_FORMED, "verification_time_unix": True},
        {**_WELL_FORMED, "signing_keys_pem": "pem"},
        {**_WELL_FORMED, "signing_keys_pem": [1]},
        {**_WELL_FORMED, "artifact_digest_hex": "AB" * 32},
        {**_WELL_FORMED, "sigstore_trusted_root_json_b64": "@@"},
    ],
)
def test_malformed_input_is_reported_first(raw: Any) -> None:
    for stage in adapter.ALL_STAGES:
        result = adapter.run(stage, raw)
        assert result.exit_code == adapter.EXIT_MALFORMED
        assert result.output == {"stage": stage, "accepted": False, "rejection": {"code": "MALFORMED_INPUT"}}


@pytest.mark.parametrize(
    "stage",
    [
        adapter.STAGE_VERIFY,
        adapter.STAGE_CHECK_ENVELOPE,
        adapter.STAGE_AUTHENTICATE_QUOTE,
        adapter.STAGE_CHECK_TIMESTAMPED_ENVELOPE,
    ],
)
def test_document_stages_treat_an_unparseable_sigstore_root_as_malformed(stage: str) -> None:
    # "e30=" is "{}": well-formed base64 and JSON that is not a trusted-root document.
    result = adapter.run(stage, {**_WELL_FORMED, "sigstore_trusted_root_json_b64": "e30="})
    assert result.exit_code == adapter.EXIT_MALFORMED
    assert result.output == {"stage": stage, "accepted": False, "rejection": {"code": "MALFORMED_INPUT"}}


def test_verify_stage_reports_usage_errors_as_malformed_and_rejections_by_layer() -> None:
    """The full stage: a nonce the verifier cannot use is the adapter's mistake; a document that does not parse is an
    envelope rejection; a document without reference values is a provenance rejection."""
    stage = adapter.STAGE_VERIFY
    result = adapter.run(stage, {**_WELL_FORMED, "nonce_hex": "ab"})
    assert result.exit_code == adapter.EXIT_MALFORMED
    result = adapter.run(stage, {**_WELL_FORMED, "nonce_hex": ""})
    assert result.exit_code == adapter.EXIT_MALFORMED
    result = adapter.run(stage, _WELL_FORMED)
    assert result.exit_code == adapter.EXIT_REJECTED
    report = result.output.pop("report")
    assert result.output == {"stage": stage, "accepted": False, "rejection": {"code": "ENVELOPE_REJECTED"}}
    # The report is in the JSON form that the SDK exports, messages and metadata included.
    assert report["schema_version"] == 1
    assert [(step["layer"], step["status"]) for step in report["steps"]] == [
        ("envelope", "failed"),
        ("provenance", "not_run"),
        ("quote", "not_run"),
        ("policy", "not_run"),
    ]
    assert report["steps"][0]["message"]
    assert report["partial_facts"] == {}
    assert "verified_facts" not in report
    assert "verified_at" in report["metadata"]
    result = adapter.run(stage, {**_WELL_FORMED, "document_b64": ""})
    assert result.output["rejection"] == {"code": "ENVELOPE_REJECTED"}
    from tests import document_builder

    _, raw = document_builder.build(document_builder.test_nonce(), collateral_entries=[])
    bound = {**_WELL_FORMED, "document_b64": _b64(raw), "nonce_hex": document_builder.test_nonce().hex()}
    result = adapter.run(stage, bound)
    assert result.exit_code == adapter.EXIT_REJECTED
    assert result.output["rejection"] == {"code": "PROVENANCE_REJECTED"}
    assert result.output["report"]["partial_facts"] == {
        "measured": {
            "tls_public_key_fp": document_builder.TLS_KEY.hex(),
            "hpke_public_key_fp": hashlib.sha256(document_builder.HPKE_KEY).hexdigest(),
        }
    }
    code = {
        "id": "code",
        "role": "reference-values",
        "format": "https://tinfoil.sh/collateral/sigstore-code/v1",
        "subjects": [],
        "data": {"repo": "", "tag": "", "digest": "digest", "sigstore_bundle": {}},
    }
    _, with_code = document_builder.build(document_builder.test_nonce(), collateral_entries=[code])
    result = adapter.run(stage, {**bound, "document_b64": _b64(with_code), "repo": "not a reference"})
    assert result.exit_code == adapter.EXIT_MALFORMED, "a repository pin the verifier rejects outright"


def test_unknown_stage_is_unsupported() -> None:
    result = adapter.run("no-such-stage", _WELL_FORMED)
    assert result.exit_code == adapter.EXIT_UNSUPPORTED
    assert result.output == {"stage": "no-such-stage", "accepted": False}


def test_unimplemented_stages_are_unsupported() -> None:
    for stage in adapter.ALL_STAGES:
        if stage in adapter.STAGES_SUPPORTED:
            continue
        result = adapter.run(stage, _WELL_FORMED)
        assert result.exit_code == adapter.EXIT_UNSUPPORTED
        assert result.output == {"stage": stage, "accepted": False}


def test_input_decodes_every_member() -> None:
    decoded = adapter.Input.from_json(
        {
            **_WELL_FORMED,
            "amd_root_ca_pem": "ARK\n",
            "ask_pem": "ASK\n",
            "intel_sgx_root_pem": "ROOT\n",
            "sigstore_trusted_root_json_b64": "e30=",
            "verification_time_unix": 1_700_000_000,
            "bundle_json_b64": "e30=",
            "signing_keys_pem": ["k1", "k2"],
            "artifact_digest_hex": "ab" * 32,
            "timestamp_response_b64": "AA==",
            "timestamp_input_b64": "AQ==",
            "route": "gateway",
            "user_cache_secret": "secret",
            "request_path": "/v1/responses",
            "request_body_b64": "e30=",
        }
    )
    assert decoded.document == b"{}"
    assert decoded.nonce == bytes(32)
    assert decoded.repo == "tinfoilsh/confidential-model-router"
    assert decoded.project == "", "a project is named only by its own member"
    assert decoded.amd_chain_pem == b"ASK\nARK\n"
    assert decoded.intel_root_pem == b"ROOT\n"
    assert decoded.sigstore_trusted_root == b"{}"
    assert decoded.verification_time is not None
    assert decoded.verification_time.timestamp() == 1_700_000_000
    assert decoded.verification_time.tzinfo is not None
    assert decoded.bundle_json == b"{}"
    assert decoded.signing_keys_pem == ("k1", "k2")
    assert decoded.artifact_digest == "ab" * 32
    assert decoded.timestamp_response == b"\x00"
    assert decoded.timestamp_input == b"\x01"
    assert (decoded.route, decoded.user_cache_secret, decoded.request_path) == ("gateway", "secret", "/v1/responses")
    assert decoded.request_body == b"{}"


def test_zero_verification_time_selects_the_current_time() -> None:
    decoded = adapter.Input.from_json({"schema_version": "1", "verification_time_unix": 0})
    assert decoded.verification_time is None


def test_absent_members_select_defaults() -> None:
    decoded = adapter.Input.from_json({"schema_version": "1"})
    assert decoded.document is None
    assert decoded.nonce is None
    assert decoded.repo == ""
    assert decoded.project == ""
    assert decoded.amd_chain_pem is None
    assert decoded.intel_root_pem is None
    assert decoded.sigstore_trusted_root is None
    assert decoded.verification_time is None
    assert decoded.signing_keys_pem == ()
    assert decoded.artifact_digest == ""
    assert (decoded.route, decoded.user_cache_secret, decoded.request_path) == ("", "", "")
    assert decoded.request_body is None


_LAYERS = ("envelope", "provenance", "quote", "policy")
_REJECTION_LAYERS = {
    "ENVELOPE_REJECTED": "envelope",
    "PROVENANCE_REJECTED": "provenance",
    "QUOTE_REJECTED": "quote",
    "POLICY_REJECTED": "policy",
}


def assert_contains(got: Any, want: Any, path: str = "$") -> None:
    """``got`` has every member of ``want`` with the same value, at any depth; arrays match element by element. A
    vector states the members of the report's JSON form that it expects, not the whole form."""
    if isinstance(want, dict):
        assert isinstance(got, dict), f"{path} is {got!r}, want an object"
        for key, value in want.items():
            assert key in got, f"{path}.{key} is missing"
            assert_contains(got[key], value, f"{path}.{key}")
    elif isinstance(want, list):
        assert isinstance(got, list), f"{path} is {got!r}, want an array"
        assert len(got) == len(want), f"{path} is {got!r}, want {len(want)} elements"
        for index, (got_item, want_item) in enumerate(zip(got, want, strict=True)):
            assert_contains(got_item, want_item, f"{path}[{index}]")
    else:
        assert got == want, f"{path} is {got!r}, want {want!r}"


def check_report(output: dict[str, Any]) -> None:
    """A full-verify output's report agrees with its verdict and keeps the report's rules: the four layers in
    order; on an accept, every step passed or was skipped and there are no partial facts; on a rejection, the
    failed step is the rejection code's layer, no step after it ran, and each partial fact is present only once
    the step that establishes it passed. A step before the failed one may be not_run, since checks don't always
    run in layer order. Other stages carry no report."""
    report = output.get("report")
    if output["stage"] != adapter.STAGE_VERIFY:
        assert report is None
        return
    if report is None:
        # A malformed input never ran, and the adapter's own channel-key rule rejects a document that the
        # verifier accepted.
        assert output.get("rejection", {}).get("code") in ("ENVELOPE_REJECTED", "MALFORMED_INPUT"), output
        return
    steps = report["steps"]
    assert [step["layer"] for step in steps] == list(_LAYERS)
    assert all(step["status"] in ("passed", "failed", "skipped", "not_run") for step in steps), steps
    assert report["schema_version"] == 1
    if output["accepted"]:
        assert all(step["status"] in ("passed", "skipped") for step in steps), steps
        assert "partial_facts" not in report
        assert "verified_facts" in report
        return
    assert "verified_facts" not in report
    failed = [index for index, step in enumerate(steps) if step["status"] == "failed"]
    assert len(failed) == 1, steps
    assert _LAYERS[failed[0]] == _REJECTION_LAYERS[output["rejection"]["code"]]
    assert all(step["status"] == "not_run" for step in steps[failed[0] + 1 :]), steps
    ran = {step["layer"] for step in steps if step["status"] in ("passed", "skipped")}
    partial = report["partial_facts"]
    assert ("measured" in partial) == ("envelope" in ran)
    assert ("expected" in partial) == ("provenance" in ran)
    if "measured" in partial:
        assert ("cpu_measurement" in partial["measured"]) == ("quote" in ran)
    if "measurement" in partial.get("expected", {}):
        assert _LAYERS[failed[0]] == "policy"


def assert_scoped_request(given: dict[str, Any], expected: dict[str, Any], outputs: dict[str, Any]) -> None:
    """What a cache scope accept sends, as the suite's runner checks it: the declared cache members in a body
    that is otherwise the input's, or the input body as it is when none is declared, and the declared hints or
    none."""
    body = base64.b64decode(given["request_body_b64"])
    sent = base64.b64decode(outputs["request_body_b64"], validate=True)
    if "user_cache_secret" in expected:
        members = {name: expected[name] for name in ("user_cache_secret", "cache_salt")}
        # Every number is read as a decimal, so that one changed in a digit that a float does not hold is seen.
        want, have = (json.loads(text, parse_float=decimal.Decimal) for text in (body, sent))
        assert have == {**want, **members}
    else:
        assert sent == body
    assert outputs.get("cache_hints") == expected.get("cache_hints")


_SCOPED: dict[str, Any] = {
    "schema_version": "1",
    "route": "gateway",
    "user_cache_secret": "test-secret",
    "request_path": "/v1/chat/completions",
    "request_body_b64": base64.b64encode(
        b'{"model":"test-model","prompt_cache_key":"spec","seed":12345678901234567890,"messages":[]}'
    ).decode(),
}
_SCOPED_MEMBERS = {
    "user_cache_secret": "KqdnLRGE_WzkenhJak71wArWVJYxTL01IFGkqxcX3Q4",
    "cache_salt": "F2pNViQ1aUPagy4IE_5pVQqz2FJKADsdYuTEsV0tFes",
}


@pytest.mark.parametrize(
    ("changed", "expected"),
    [
        (
            {},
            {
                **_SCOPED_MEMBERS,
                "cache_hints": "v=1; p=2887dac03c29918ecc3f73d87cbdcb32; k=51bdb59471bd66de059ebb31078d37a3; n=90",
            },
        ),
        ({"route": "router"}, _SCOPED_MEMBERS),
        ({"request_path": "/v1/embeddings"}, {}),
        ({"route": "router", "request_path": "/v1/embeddings"}, {}),
        ({"request_body_b64": base64.b64encode(b'["hello"]').decode()}, {}),
    ],
    ids=["gateway", "router", "gateway, not eligible", "router, not eligible", "gateway, not an object"],
)
def test_scope_cache_reports_the_request_that_a_client_sends(changed: dict[str, str], expected: dict[str, str]) -> None:
    given = {**_SCOPED, **changed}
    result = adapter.run(adapter.STAGE_SCOPE_CACHE, given)
    assert result.exit_code == adapter.EXIT_ACCEPTED, result.diagnostic
    assert result.output["accepted"] is True
    assert_scoped_request(given, expected, result.output["outputs"])


@pytest.mark.parametrize(
    "changed",
    [
        {"route": "enclave"},
        {"route": ""},
        {"user_cache_secret": ""},
        {"request_body_b64": "@@"},
        {"request_path": "v1"},
    ],
    ids=["another route", "no route", "an empty secret", "a body that is not base64", "a path without its slash"],
)
def test_scope_cache_reports_malformed_input(changed: dict[str, str]) -> None:
    result = adapter.run(adapter.STAGE_SCOPE_CACHE, {**_SCOPED, **changed})
    assert result.exit_code == adapter.EXIT_MALFORMED
    without_a_body = {name: value for name, value in _SCOPED.items() if name != "request_body_b64"}
    assert adapter.run(adapter.STAGE_SCOPE_CACHE, without_a_body).exit_code == adapter.EXIT_MALFORMED


def test_vector(fixture: dict[str, Any]) -> None:
    """Each vector: the fixture's verdict and facts, or a clean unsupported, and a report that agrees with the
    verdict."""
    stage = fixture["stage"]
    expected = fixture["expected"]
    result = adapter.run(stage, fixture["input"])
    expects_malformed = expected.get("code") == adapter.MALFORMED_INPUT
    if stage not in adapter.STAGES_SUPPORTED:
        # Input decoding runs before the stage dispatch, so a fixture whose
        # verdict is MALFORMED_INPUT may already be reported as such; any
        # other input must come back as a clean unsupported.
        if expects_malformed and result.exit_code == adapter.EXIT_MALFORMED:
            assert result.output == {
                "stage": stage,
                "accepted": False,
                "rejection": {"code": adapter.MALFORMED_INPUT},
            }
            return
        assert result.exit_code == adapter.EXIT_UNSUPPORTED, result.output
        assert result.output == {"stage": stage, "accepted": False}
        return
    assert result.output["stage"] == stage
    check_report(result.output)
    if expected.get("failed_step"):
        failed = [step["layer"] for step in result.output["report"]["steps"] if step["status"] == "failed"]
        assert failed == [expected["failed_step"]]
    if expected.get("report"):
        assert_contains(result.output["report"], expected["report"])
    if expected["accepted"]:
        assert result.exit_code == adapter.EXIT_ACCEPTED, result.output
        assert result.output["accepted"] is True
        # A stage that yields no facts, such as the envelope check, omits outputs.
        facts = result.output.get("outputs") or {}
        for key in _FACTS:
            if key in expected:
                assert facts.get(key) == expected[key], key
        if stage == adapter.STAGE_SCOPE_CACHE:
            assert_scoped_request(fixture["input"], expected, facts)
    else:
        want_exit = adapter.EXIT_MALFORMED if expects_malformed else adapter.EXIT_REJECTED
        assert result.exit_code == want_exit, result.output
        assert result.output["accepted"] is False
        if expected.get("code"):
            assert result.output["rejection"]["code"] == expected["code"]


def _cli(args: list[str], stdin: bytes = b"") -> tuple[int, dict[str, Any]]:
    proc = subprocess.run([sys.executable, str(_CLI), *args], input=stdin, capture_output=True, check=False)
    return proc.returncode, json.loads(proc.stdout)


def test_cli_capabilities() -> None:
    code, out = _cli(["capabilities"])
    assert code == adapter.EXIT_ACCEPTED
    assert out == adapter.capabilities()


def test_cli_rejects_non_json_stdin_as_malformed() -> None:
    code, out = _cli([adapter.STAGE_VERIFY], b"{not json")
    assert code == adapter.EXIT_MALFORMED
    assert out["rejection"] == {"code": "MALFORMED_INPUT"}


def test_cli_live_verify_without_a_request_is_malformed() -> None:
    """A request that names no enclave is reported before any connection is opened."""
    code, out = _cli([adapter.STAGE_LIVE_VERIFY], b"{}")
    assert code == adapter.EXIT_MALFORMED
    assert out == {"stage": adapter.STAGE_LIVE_VERIFY, "accepted": False, "rejection": {"code": "MALFORMED_INPUT"}}


def test_cli_capture_without_flags_is_usage_error() -> None:
    proc = subprocess.run([sys.executable, str(_CLI), adapter.STAGE_CAPTURE], capture_output=True, check=False)
    assert proc.returncode == adapter.EXIT_MALFORMED
    assert proc.stdout == b""
    assert b"usage" in proc.stderr


def test_main_without_arguments_is_usage_error() -> None:
    stderr = io.StringIO()
    code = adapter.main([], io.BytesIO(b""), io.StringIO(), stderr)
    assert code == adapter.EXIT_MALFORMED
    assert "usage" in stderr.getvalue()


# --- the provenance, policy and approval stages over a synthetic Sigstore world ----------------


def _world_inputs() -> tuple[Any, dict[str, Any]]:
    from tests.sigstore_world import World

    world = World()
    return world, {"schema_version": "1", "sigstore_trusted_root_json_b64": _b64(world.trusted_root_json())}


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _document_with(entries: list[dict[str, Any]]) -> str:
    from tests import document_builder

    _, raw = document_builder.build(document_builder.test_nonce(), collateral_entries=entries)
    return _b64(raw)


def _code_entry(world: Any, repo: str, tag: str) -> tuple[dict[str, Any], str, dict[str, str]]:
    from tests.sigstore_world import FulcioIdentity, statement

    digest = "3b" * 32
    registers = {"snp": "aa" * 48, "rtmr1": "bb" * 48, "rtmr2": "cc" * 48}
    predicate = {
        "snp_measurement": registers["snp"],
        "tdx_measurement": {"rtmr1": registers["rtmr1"], "rtmr2": registers["rtmr2"]},
        "vm_shape": {"cpus": 8, "memory_mb": 32768, "gpus": 1, "disks": 2},
    }
    payload = statement(
        [{"name": "cip", "digest": {"sha256": digest}}],
        "https://tinfoil.sh/predicate/snp-tdx-multiplatform/v1",
        predicate,
    )
    identity = FulcioIdentity(
        san=f"https://github.com/{repo}/.github/workflows/release.yml@refs/tags/{tag}",
        source_repository_ref=f"refs/tags/{tag}",
    )
    entry = {
        "id": "sigstore-code",
        "role": "reference-values",
        "format": "https://tinfoil.sh/collateral/sigstore-code/v1",
        "subjects": [],
        "data": {"repo": repo, "tag": tag, "digest": digest, "sigstore_bundle": world.fulcio_bundle(payload, identity)},
    }
    return entry, digest, registers


def test_authenticate_provenance_stage() -> None:
    world, base = _world_inputs()
    repo = "tinfoilsh/confidential-inference-proxy"
    entry, digest, registers = _code_entry(world, repo, "v1.0.0")
    accepted = {**base, "document_b64": _document_with([entry]), "repo": repo}
    result = adapter.run(adapter.STAGE_AUTHENTICATE_PROVENANCE, accepted)
    assert result.exit_code == adapter.EXIT_ACCEPTED, result.output
    assert result.output["outputs"] == {
        "code_digest": digest,
        "code_measurement": {
            "type": "https://tinfoil.sh/predicate/snp-tdx-multiplatform/v1",
            "registers": [registers["snp"], registers["rtmr1"], registers["rtmr2"]],
        },
    }
    # The pins in the reference take precedence over the document's hints.
    assert adapter.run(adapter.STAGE_AUTHENTICATE_PROVENANCE, {**accepted, "repo": repo + "@v1.0.0"}).exit_code == 0
    for name, raw, want in [
        ("no document", {**base, "repo": repo}, adapter.EXIT_MALFORMED),
        ("undecodable document", {**accepted, "document_b64": _b64(b"{")}, adapter.EXIT_MALFORMED),
        ("unparseable root", {**accepted, "sigstore_trusted_root_json_b64": _b64(b"{}")}, adapter.EXIT_MALFORMED),
        ("no code entry", {**accepted, "document_b64": _document_with([])}, adapter.EXIT_REJECTED),
        ("bad reference", {**accepted, "repo": "no-slash"}, adapter.EXIT_REJECTED),
        ("other repository", {**accepted, "repo": "tinfoilsh/other"}, adapter.EXIT_REJECTED),
        ("other tag", {**accepted, "repo": repo + "@v2.0.0"}, adapter.EXIT_REJECTED),
        ("other digest", {**accepted, "repo": repo + "@sha256:" + "ff" * 32}, adapter.EXIT_REJECTED),
        (
            "unknown root",
            {**accepted, "sigstore_trusted_root_json_b64": _world_inputs()[1]["sigstore_trusted_root_json_b64"]},
            adapter.EXIT_REJECTED,
        ),
    ]:
        result = adapter.run(adapter.STAGE_AUTHENTICATE_PROVENANCE, raw)
        assert result.exit_code == want, (name, result.output)
        code = "MALFORMED_INPUT" if want == adapter.EXIT_MALFORMED else "PROVENANCE_REJECTED"
        assert result.output == {
            "stage": adapter.STAGE_AUTHENTICATE_PROVENANCE,
            "accepted": False,
            "rejection": {"code": code},
        }


def test_assemble_policy_stage() -> None:
    from pathlib import Path

    from tests.sigstore_world import FulcioIdentity, statement

    world, base = _world_inputs()
    artifact = (Path(__file__).resolve().parents[1] / "testdata" / "platform-endorsements.json").read_bytes()
    digest = hashlib.sha256(artifact).hexdigest()
    payload = (
        b'{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"platform-endorsements.json","digest":{"sha256":"'
        + digest.encode()
        + b'"}}],"predicateType":"https://tinfoil.sh/predicate/platform-endorsements/v1","predicate":'
        + artifact
        + b"}"
    )
    identity = FulcioIdentity(
        san="https://github.com/tinfoilsh/cvmimage/.github/workflows/platform-release.yml@refs/tags/platform-v1.0.0",
        source_repository_ref="refs/tags/platform-v1.0.0",
        source_repository_identifier="902195777",
        source_repository_owner_identifier="168487856",
    )

    def entry(bundle: dict[str, Any], repo: str = "tinfoilsh/cvmimage") -> dict[str, Any]:
        return {
            "id": "sigstore-platform",
            "role": "reference-values",
            "format": "https://tinfoil.sh/collateral/sigstore-platform/v1",
            "subjects": [],
            "data": {"repo": repo, "tag": "platform-v1.0.0", "digest": digest, "sigstore_bundle": bundle},
        }

    accepted = {**base, "document_b64": _document_with([entry(world.fulcio_bundle(payload, identity))]), "repo": "x/y"}
    result = adapter.run(adapter.STAGE_ASSEMBLE_POLICY, accepted)
    assert result.exit_code == adapter.EXIT_ACCEPTED, result.output
    assert result.output == {"stage": adapter.STAGE_ASSEMBLE_POLICY, "accepted": True}
    other_workflow = FulcioIdentity(**{**identity.__dict__, "san": identity.san.replace("platform-release", "release")})
    for name, raw, want in [
        ("no document", base, adapter.EXIT_MALFORMED),
        ("undecodable document", {**accepted, "document_b64": _b64(b"nope")}, adapter.EXIT_MALFORMED),
        ("no platform entry", {**accepted, "document_b64": _document_with([])}, adapter.EXIT_REJECTED),
        (
            "wrong repo",
            {**accepted, "document_b64": _document_with([entry(world.fulcio_bundle(payload, identity), "o/r")])},
            adapter.EXIT_REJECTED,
        ),
        (
            "other workflow",
            {**accepted, "document_b64": _document_with([entry(world.fulcio_bundle(payload, other_workflow))])},
            adapter.EXIT_REJECTED,
        ),
        (
            "v2 statement",
            {
                **accepted,
                "document_b64": _document_with(
                    [entry(world.fulcio_bundle(payload.replace(b"endorsements/v1", b"endorsements/v2", 1), identity))]
                ),
            },
            adapter.EXIT_REJECTED,
        ),
    ]:
        result = adapter.run(adapter.STAGE_ASSEMBLE_POLICY, raw)
        assert result.exit_code == want, (name, result.output)
    assert statement is not None


def test_authenticate_containers_stage() -> None:
    """The recorded build attestation of a published image, which verifies against the embedded root, and configs
    whose container runs that image."""
    from tests import document_builder
    from tests.test_endorsement_container import RECORDED_BUNDLE, RECORDED_DIGEST, RECORDED_IMAGE, RECORDED_PROVENANCE

    stage = adapter.STAGE_AUTHENTICATE_CONTAINERS
    assert stage in adapter.capabilities()["v3"]["stages_supported"]
    proof = {
        "id": "container:sha256:" + RECORDED_DIGEST,
        "role": "reference-values",
        "format": "https://tinfoil.sh/collateral/container-provenance/v1",
        "subjects": [],
        "data": {"digest": RECORDED_DIGEST, "sigstore_bundle": json.loads(RECORDED_BUNDLE.read_bytes())},
    }

    def config(members: str) -> dict[str, Any]:
        """A config entry whose container runs the recorded image and has the given members besides."""
        data = f'{{"containers":[{{"image":"{RECORDED_IMAGE}"{members}}}]}}'
        return {
            "id": "tinfoil-config",
            "role": "reference-values",
            "format": "https://tinfoil.sh/collateral/config/v1",
            "subjects": [],
            "data": {"config_base64": _b64(data.encode())},
        }

    def raw(*entries: dict[str, Any]) -> dict[str, Any]:
        _, document = document_builder.build(
            document_builder.test_nonce(),
            collateral_entries=list(entries),
            collateral_format="https://tinfoil.sh/predicate/attestation-collaterals/v3",
        )
        return {"schema_version": "1", "document_b64": _b64(document)}

    requiring = ',"provenance":' + RECORDED_PROVENANCE
    proven = raw(config(requiring), proof)
    another_root = _world_inputs()[1]["sigstore_trusted_root_json_b64"]
    for name, input_, want in [
        ("proven", proven, adapter.EXIT_ACCEPTED),
        ("no requirement", raw(config("")), adapter.EXIT_ACCEPTED),
        ("no entry", raw(config(requiring)), adapter.EXIT_REJECTED),
        ("another workflow", raw(config(requiring.replace("build.yml", "release.yml")), proof), adapter.EXIT_REJECTED),
        ("unknown kind", raw(config(',"provenance":{"gitlab":{}}'), proof), adapter.EXIT_REJECTED),
        ("no config", raw(proof), adapter.EXIT_REJECTED),
        ("another trusted root", {**proven, "sigstore_trusted_root_json_b64": another_root}, adapter.EXIT_REJECTED),
        ("unparseable root", {**proven, "sigstore_trusted_root_json_b64": _b64(b"{}")}, adapter.EXIT_MALFORMED),
        ("undecodable document", {"schema_version": "1", "document_b64": _b64(b"{}")}, adapter.EXIT_MALFORMED),
    ]:
        result = adapter.run(stage, input_)
        assert result.exit_code == want, (name, result.output)
        if want == adapter.EXIT_ACCEPTED:
            assert result.output == {"stage": stage, "accepted": True}, name
        else:
            code = "MALFORMED_INPUT" if want == adapter.EXIT_MALFORMED else "PROVENANCE_REJECTED"
            assert result.output == {"stage": stage, "accepted": False, "rejection": {"code": code}}, name


def test_authenticate_approval_stage() -> None:
    from tests import pki
    from tests.sigstore_world import statement

    world, base = _world_inputs()
    digest = "ab" * 32
    payload = statement(
        [{"name": "artifact", "digest": {"sha256": digest}}], "https://tinfoil.sh/predicate/test/v1", {}
    )
    bundle = json.dumps(world.keyed_bundle(payload)).encode()
    accepted = {
        **base,
        "bundle_json_b64": _b64(bundle),
        "signing_keys_pem": [world.public_key_pem],
        "artifact_digest_hex": digest,
    }
    result = adapter.run(adapter.STAGE_AUTHENTICATE_APPROVAL, accepted)
    assert result.exit_code == adapter.EXIT_ACCEPTED, result.output
    assert result.output["outputs"] == {"signing_key_hint": world.hint}
    # Document members are not read by this stage, even undecodable ones.
    assert (
        adapter.run(
            adapter.STAGE_AUTHENTICATE_APPROVAL, {**accepted, "document_b64": "%%%", "nonce_hex": "zz"}
        ).exit_code
        == adapter.EXIT_MALFORMED
    )
    assert (
        adapter.run(
            adapter.STAGE_AUTHENTICATE_APPROVAL, {**accepted, "document_b64": "e30=", "nonce_hex": "zz"}
        ).exit_code
        == adapter.EXIT_MALFORMED
    )
    assert (
        adapter.run(
            adapter.STAGE_AUTHENTICATE_APPROVAL, {**accepted, "document_b64": "e30=", "nonce_hex": "ab"}
        ).exit_code
        == adapter.EXIT_ACCEPTED
    )
    other = _world_inputs()[0]
    for name, raw, want in [
        (
            "malformed key",
            {**accepted, "signing_keys_pem": ["-----BEGIN PUBLIC KEY-----\nbm90IGEga2V5\n-----END PUBLIC KEY-----\n"]},
            adapter.EXIT_MALFORMED,
        ),
        ("no keys", {**accepted, "signing_keys_pem": []}, adapter.EXIT_MALFORMED),
        ("repeated key", {**accepted, "signing_keys_pem": [world.public_key_pem] * 2}, adapter.EXIT_MALFORMED),
        ("unsupported key", {**accepted, "signing_keys_pem": [pki.public_pem(pki.p384())]}, adapter.EXIT_MALFORMED),
        ("unparseable root", {**accepted, "sigstore_trusted_root_json_b64": _b64(b"[]")}, adapter.EXIT_MALFORMED),
        (
            "root without logs",
            {**accepted, "sigstore_trusted_root_json_b64": _b64(world.trusted_root_json(tlogs=False))},
            adapter.EXIT_REJECTED,
        ),
        (
            "no bundle",
            {**base, "signing_keys_pem": [world.public_key_pem], "artifact_digest_hex": digest},
            adapter.EXIT_REJECTED,
        ),
        ("unparseable bundle", {**accepted, "bundle_json_b64": _b64(b"{")}, adapter.EXIT_REJECTED),
        ("wrong digest", {**accepted, "artifact_digest_hex": "cd" * 32}, adapter.EXIT_REJECTED),
        ("no digest", {**accepted, "artifact_digest_hex": ""}, adapter.EXIT_REJECTED),
        ("unpinned key", {**accepted, "signing_keys_pem": [other.public_key_pem]}, adapter.EXIT_REJECTED),
        (
            "unknown log",
            {**accepted, "sigstore_trusted_root_json_b64": _b64(other.trusted_root_json())},
            adapter.EXIT_REJECTED,
        ),
    ]:
        result = adapter.run(adapter.STAGE_AUTHENTICATE_APPROVAL, raw)
        assert result.exit_code == want, (name, result.output)
        code = "MALFORMED_INPUT" if want == adapter.EXIT_MALFORMED else "PROVENANCE_REJECTED"
        assert result.output["rejection"] == {"code": code}, name


def test_verify_timestamp_stage_uses_the_approval_window() -> None:
    from datetime import timedelta

    world, base = _world_inputs()
    data = b"tinfoil-approval-core"
    gen_time = world.now - timedelta(hours=1)

    def raw(now: Any) -> dict[str, Any]:
        return {
            **base,
            "timestamp_response_b64": _b64(world.timestamp(data, gen_time)),
            "timestamp_input_b64": _b64(data),
            "verification_time_unix": int(now.timestamp()),
        }

    result = adapter.run(adapter.STAGE_VERIFY_TIMESTAMP, raw(world.now))
    assert result.exit_code == adapter.EXIT_ACCEPTED, result.output
    assert result.output["outputs"] == {"timestamp": gen_time.strftime("%Y-%m-%dT%H:%M:%SZ")}
    assert (
        adapter.run(adapter.STAGE_VERIFY_TIMESTAMP, raw(gen_time + timedelta(days=7))).exit_code
        == adapter.EXIT_ACCEPTED
    )
    assert (
        adapter.run(adapter.STAGE_VERIFY_TIMESTAMP, raw(gen_time + timedelta(days=7, seconds=1))).exit_code
        == adapter.EXIT_REJECTED
    )
    assert (
        adapter.run(adapter.STAGE_VERIFY_TIMESTAMP, raw(gen_time - timedelta(minutes=5))).exit_code
        == adapter.EXIT_ACCEPTED
    )
    assert (
        adapter.run(adapter.STAGE_VERIFY_TIMESTAMP, raw(gen_time - timedelta(minutes=5, seconds=1))).exit_code
        == adapter.EXIT_REJECTED
    )
    assert (
        adapter.run(adapter.STAGE_VERIFY_TIMESTAMP, {**raw(world.now), "timestamp_input_b64": _b64(b"other")}).exit_code
        == adapter.EXIT_REJECTED
    )
    assert (
        adapter.run(adapter.STAGE_VERIFY_TIMESTAMP, {**raw(world.now), "verification_time_unix": 0}).exit_code
        == adapter.EXIT_MALFORMED
    )


def test_check_timestamped_envelope_stage() -> None:
    from tests import document_builder

    stage = adapter.STAGE_CHECK_TIMESTAMPED_ENVELOPE
    issued_at = 1797037323
    _, timestamped = document_builder.build_timestamped(issued_at)
    raw = {"schema_version": "1", "document_b64": _b64(timestamped), "repo": "tinfoilsh/confidential-model-router"}
    result = adapter.run(stage, raw)
    assert result.exit_code == adapter.EXIT_ACCEPTED, result.output
    assert result.output == {"stage": stage, "accepted": True, "outputs": {"timestamp": "2026-12-12T01:02:03Z"}}
    _, latest = document_builder.build_timestamped(253402300799)
    result = adapter.run(stage, {**raw, "document_b64": _b64(latest)})
    assert result.output == {"stage": stage, "accepted": True, "outputs": {"timestamp": "9999-12-31T23:59:59Z"}}

    # The stages that answer a nonce, the whole verifier among them, reject it even for the bytes of its time.
    time32 = bytes(24) + issued_at.to_bytes(8, "big")
    for nonce_stage in (adapter.STAGE_VERIFY, adapter.STAGE_CHECK_ENVELOPE):
        result = adapter.run(nonce_stage, {**raw, "nonce_hex": time32.hex()})
        assert result.exit_code == adapter.EXIT_REJECTED
        assert result.output["rejection"] == {"code": "ENVELOPE_REJECTED"}

    _, challenged = document_builder.build(time32)
    for document in (challenged, b""):
        result = adapter.run(stage, {**raw, "document_b64": _b64(document), "nonce_hex": time32.hex()})
        assert result.exit_code == adapter.EXIT_REJECTED
        assert result.output == {"stage": stage, "accepted": False, "rejection": {"code": "ENVELOPE_REJECTED"}}

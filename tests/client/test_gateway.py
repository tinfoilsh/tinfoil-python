"""The gateway: the catalog, the pin policy, routing headers, the cache members spliced into the body and the cache
hints, the bound on buffered uploads, seal redirects with their single replay and bound, the replica that is
remembered for a request, the replicas that the gateway selects, and the request for the model list."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import socket
import sys
import threading
import time
import types
import warnings
from collections.abc import AsyncIterator, Callable, Iterator, Mapping
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import NamedTuple

import httpx
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from tests.client.helpers import (
    SPEC_MEMBERS,
    SPEC_SECRET,
    Recorder,
    cache_members,
    facts_of,
    fake_enclave,
    report_of,
    response,
    verification,
)
from tinfoil import _cachesecret, _ehbp, _fetch, _gateway
from tinfoil._chain import ENCLAVE_URL_HEADER, replayable
from tinfoil._errors import AttestationError, ConfigurationError, NetworkError, TinfoilError, network_error
from tinfoil._gateway import (
    CACHE_HINTS_HEADER,
    MAX_CATALOG_BYTES,
    MAX_PICK_ATTEMPTS,
    MODEL_HEADER,
    PROJECT_HEADER,
    REPO_HEADER,
    SEAL_HEADER,
    AsyncGatewayTransport,
    AsyncReplicaTransport,
    Catalog,
    CatalogEntry,
    GatewayTransport,
    ModelPin,
    ReplicaTransport,
    _Policy,
    _Replica,
    fetch_catalog,
    fetch_replica,
    fetch_replica_async,
    memory_key,
    multipart_model,
    parse_catalog,
    prepare,
    replica_chain,
)
from tinfoil._keys import PeerLacksKeyError, key_rejection
from tinfoil._sdkinfo import attestation_headers
from tinfoil._transport import CLIENT_CLOSED, AsyncAttestedTransport, AsyncEHBPMode, AttestedTransport, EHBPMode
from tinfoil._types import VerificationAttempt
from tinfoil.verifier import NONCE_SIZE, EndorsedArtifacts, Pin, Policy, VerificationReport, VerifiedFacts

MODEL = "test-model"
PINS = {MODEL: ModelPin(project="tinfoil-inference/test")}
INITIAL = "initial.example"
# The vector of the client specification: a body with every field that the cache hints cover, and its tokens under
# SPEC_SECRET, for the partition, the prompt_cache_key, the tools, the system message, and the first user message
# within its budget and whole.
SPEC_BODY = (
    b'{"model":"test-model","prompt_cache_key":"spec","tools":[{"strict":true,"name":"f","n":1.5}],'
    b'"messages":[{"role":"system","content":"sys"},{"role":"user","content":"hello"}]}'
)
SPEC_TOKENS = {
    "p": "2887dac03c29918ecc3f73d87cbdcb32",
    "k": "51bdb59471bd66de059ebb31078d37a3",
    "t": "6d8e0eab54c5877e6fddf427d0ad6bc0",
    "s": "f182391294f72c108830a4841b5eecc1",
    "u": "547ca5cd239b55d21b629ae556826be4",
    "c": "36a2a06026fdd9f98935dbc585c5c944",
}
SPEC_AUTHORIZATION = "Bearer test-api-key"
CHAT_PATH = "/v1/chat/completions"
HINT_FIELD_BYTES = 1024
"""The client specification's budget of a field that the cache hints cover."""

Connect = Callable[[str], httpx.BaseTransport]


def catalog(hosts: tuple[str, ...] = (INITIAL,), project: str = "tinfoil-inference/test") -> Catalog:
    return {MODEL: CatalogEntry(project=project, hosts=hosts)}


class FakeKeyed:
    """A replica's attested transport: verifies by calling ``connect`` until it succeeds, then reuses the result."""

    def __init__(self, host: str, connect: Connect) -> None:
        self.host = host
        self.connect = connect
        self.transport: httpx.BaseTransport | None = None
        self.verified = report_of(verification(host))
        self.last: VerificationAttempt = (None, None)

    def last_verification_attempt(self) -> VerificationAttempt:
        return self.last

    def current_verification(self) -> VerificationReport | None:
        return self.verified if self.transport is not None else None

    def reverify(self, *, timeout: object = None) -> VerificationReport:
        self.transport = None
        return self.ensure_verified(timeout=timeout)

    def ensure_verified(self, *, timeout: object = None) -> VerificationReport:
        if self.transport is None:
            try:
                self.transport = self.connect(self.host)
            except TinfoilError as err:
                self.last = (None, err)
                raise
            self.last = (self.verified, None)
        return self.verified

    def ensure_verified_with(self, document: bytes, nonce: bytes, *, timeout: object = None) -> VerificationReport:
        return self.ensure_verified(timeout=timeout)


class FakeChain(httpx.BaseTransport):
    def __init__(self, keyed: FakeKeyed) -> None:
        self.keyed = keyed

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        assert self.keyed.transport is not None
        return self.keyed.transport.handle_request(request)

    def close(self) -> None:
        if self.keyed.transport is not None:
            self.keyed.transport.close()


def seal_transport(
    connect: Connect, *, catalog_entries: Catalog | None = None, secret: str | None = ""
) -> GatewayTransport:
    def build(replica: _Replica) -> ReplicaTransport:
        keyed = FakeKeyed(replica.host, connect)
        return ReplicaTransport(keyed, FakeChain(keyed))

    entries = catalog() if catalog_entries is None else catalog_entries
    return GatewayTransport(
        base_url="https://gateway.example/",
        catalog=lambda: entries,
        model_pins=PINS,
        user_cache_secret=secret,
        _build=build,
    )


def seal_mismatch(host: str) -> httpx.Response:
    return response(412, headers={SEAL_HEADER: host})


def fixed_response(status: int, body: bytes = b"") -> Callable[[httpx.Request], httpx.Response]:
    return lambda _: response(status, body)


def lp(content: bytes | str) -> bytes:
    """``content`` behind its length in four big-endian bytes, as the client specification's ``lp`` writes it."""
    raw = content.encode() if isinstance(content, str) else content
    return len(raw).to_bytes(4, "big") + raw


def spec_hints(members: str, size: int, **other: str) -> str:
    """The cache hints of a body of ``size`` bytes with the members that ``members`` names by their letters, each
    with its token of the specification's vector unless ``other`` gives another."""
    tokens = {**SPEC_TOKENS, **other}
    return "v=1; " + "; ".join(f"{name}={tokens[name]}" for name in members) + f"; n={size}"


def shaped(
    path: str, body: str | bytes, *, secret: str = SPEC_SECRET, authorization: str = SPEC_AUTHORIZATION
) -> tuple[dict[str, object], str]:
    """The body that a gateway client sends for a POST of ``body`` to ``path``, decoded, and its cache hints."""
    headers = httpx.Headers({"Content-Type": "application/json", "Authorization": authorization})
    prepared = prepare("POST", path, headers, body.encode() if isinstance(body, str) else body, secret)
    assert prepared.body is not None
    return json.loads(prepared.body), prepared.headers[CACHE_HINTS_HEADER]


def hints_of(path: str, body: str | bytes, *, secret: str = SPEC_SECRET) -> dict[str, str]:
    """The members of the cache hints of a POST of ``body`` to ``path``, by their names and in their order."""
    return dict(member.split("=", 1) for member in shaped(path, body, secret=secret)[1].split("; "))


def hint(name: str, keyed: bytes, secret: str = SPEC_SECRET) -> str:
    """The token ``name`` of the input ``keyed`` under ``secret``, derived here without the client."""
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"tinfoil/client-cache-hints/v1").derive(
        secret.encode()
    )
    return hmac.new(key, name.encode() + b"\x00" + keyed, hashlib.sha256).digest()[:16].hex()


class TestCatalog:
    def test_parse_keeps_only_trusted_entries(self) -> None:
        parsed = parse_catalog(
            json.dumps(
                {
                    "ok": {"repo": "tinfoilsh/ok", "hosts": ["a.example"]},
                    "tagged": {"repo": "tinfoilsh/ok@v1", "hosts": ["a.example"]},
                    "other": {"repo": "acme/ok", "hosts": ["a.example"]},
                    "empty": {"repo": "tinfoilsh/empty", "hosts": []},
                    "bare": {"repo": "tinfoilsh/bare"},
                    "project": {"project": "tinfoil-inference/ok", "hosts": ["a.example"]},
                    "revision": {"project": "tinfoil-inference/ok@v1", "hosts": ["a.example"]},
                    "other project": {"project": "acme/ok", "hosts": ["a.example"]},
                    "empty project": {"project": "tinfoil-inference/empty", "hosts": []},
                }
            ).encode()
        )
        assert parsed == {
            "ok": CatalogEntry("tinfoilsh/ok", ("a.example",)),
            "project": CatalogEntry(project="tinfoil-inference/ok", hosts=("a.example",)),
        }

    @pytest.mark.parametrize(
        "body",
        [b"[]", b"not json", b'{"m": "x"}', b'{"m": {"repo": 1}}', b'{"m": {"project": 1}}', b'{"m": {"hosts": "a"}}'],
    )
    def test_parse_rejects_other_shapes(self, body: bytes) -> None:
        with pytest.raises(NetworkError, match="decoding gateway catalog"):
            parse_catalog(body)

    def test_fetch_rejects_an_oversized_catalog(self, monkeypatch: pytest.MonkeyPatch) -> None:
        entry = b'{"m":{"repo":"tinfoilsh/m","hosts":["a.example"]}}'
        maximal = entry + b" " * (MAX_CATALOG_BYTES - len(entry))
        recorder = Recorder(lambda _: response(200, maximal))
        monkeypatch.setattr(_fetch, "_TRANSPORT", recorder.transport)
        assert "m" in fetch_catalog("gateway.example")
        assert str(recorder.requests[0].url) == "https://gateway.example/catalog"
        recorder.handler = lambda _: response(200, maximal + b" ")
        with pytest.raises(NetworkError, match="exceeds"):
            fetch_catalog("gateway.example")
        recorder.handler = lambda _: response(204)
        with pytest.raises(NetworkError, match="204"):
            fetch_catalog("gateway.example")

    def test_fetch_refuses_insecure_redirects(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url) == "https://gateway.example/catalog":
                return response(302, headers={"Location": "http://mirror.example/catalog"})
            return response(200, b'{"m": {"repo": "tinfoilsh/m", "hosts": ["a.example"]}}')

        monkeypatch.setattr(_fetch, "_TRANSPORT", httpx.MockTransport(handler))
        with pytest.raises(NetworkError, match="refusing redirect to non-HTTPS URL"):
            fetch_catalog("gateway.example")


REPO_PIN_DEPRECATED = pytest.mark.filterwarnings("ignore:ModelPin.repo is deprecated:DeprecationWarning")
"""Marks a test of the deprecated repository pins."""


class TestPolicy:
    def test_rejects_invalid_options(self) -> None:
        invalid = Policy(artifacts=EndorsedArtifacts(freshness_keys=[]))
        with pytest.raises(ConfigurationError, match="freshness signing keys must not be empty"):
            _Policy({"m": ModelPin(project="tinfoil-inference/m", policy=Policy())}, invalid)
        with pytest.raises(ConfigurationError, match="freshness signing keys must not be empty"):
            _Policy({"m": ModelPin(project="tinfoil-inference/m", policy=invalid)}, None)
        with pytest.raises(ConfigurationError, match="policy must be a Policy value"):
            _Policy({"m": ModelPin(project="tinfoil-inference/m", policy="strict")}, None)  # type: ignore[arg-type]
        with pytest.raises(ConfigurationError, match="must be a ModelPin value"):
            _Policy({"m": "tinfoil-inference/m"}, None)  # type: ignore[dict-item]
        with pytest.raises(ConfigurationError, match='model pin " " must name a model'):
            _Policy({" ": ModelPin(project="tinfoil-inference/m")}, None)
        for outside in ("tinfoilsh/m", "acme/m", "tinfoil-inferencex/m", ""):
            with pytest.raises(ConfigurationError, match="must belong to tinfoil-inference/"):
                _Policy({"m": ModelPin(project=outside)}, None)
        for malformed in ("tinfoil-inference/m@", "tinfoil-inference/m@sha256:bad", "tinfoil-inference/m/x"):
            with pytest.raises(ConfigurationError, match='model "m"'):
                _Policy({"m": ModelPin(project=malformed)}, None)
        with pytest.raises(ConfigurationError, match='model pin "m" must name exactly one of project and repo'):
            _Policy({"m": ModelPin()}, None)

    @REPO_PIN_DEPRECATED
    def test_rejects_invalid_repository_pins(self) -> None:
        with pytest.raises(ConfigurationError, match='model pin "m" must name exactly one of project and repo'):
            _Policy({"m": ModelPin("tinfoilsh/m", project="tinfoil-inference/m")}, None)
        with pytest.raises(ConfigurationError, match="must belong to tinfoilsh/"):
            _Policy({"m": ModelPin("acme/m")}, None)
        with pytest.raises(ConfigurationError, match="must belong to tinfoilsh/"):
            _Policy({"m": ModelPin("tinfoil-inference/m")}, None)
        with pytest.raises(ConfigurationError, match='model "m"'):
            _Policy({"m": ModelPin("tinfoilsh/m@")}, None)

    def test_a_repository_pin_is_deprecated(self) -> None:
        with pytest.warns(DeprecationWarning, match="ModelPin.repo is deprecated") as warned:
            ModelPin("tinfoilsh/m")
        assert warned[0].filename == __file__, "the warning names the caller's line"
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            ModelPin(project="tinfoil-inference/m")

    def test_resolve(self) -> None:
        gateway_policy = Policy(freshness_max_age=timedelta(hours=2))
        pin_policy = Policy(freshness_max_age=timedelta(hours=1))
        policy = _Policy(
            {
                "pinned": ModelPin(project="tinfoil-inference/pinned@v1", policy=pin_policy),
                "inherits": ModelPin(project="tinfoil-inference/inherits"),
                "missing": ModelPin(project="tinfoil-inference/missing"),
                "repository": ModelPin(project="tinfoil-inference/repository"),
                "untrusted": ModelPin(project="tinfoil-inference/untrusted"),
                "mismatch": ModelPin(project="tinfoil-inference/mismatch@sha256:" + "ab" * 32),
            },
            gateway_policy,
        )
        gateway_verifier = policy.pins["inherits"].verifier
        assert gateway_verifier.freshness_max_age == timedelta(hours=2)
        entries: Catalog = {
            "pinned": CatalogEntry(project="tinfoil-inference/pinned", hosts=("a.example",)),
            "inherits": CatalogEntry("tinfoilsh/inherits", ("b.example",), "tinfoil-inference/inherits"),
            "unpinned": CatalogEntry("tinfoilsh/unpinned", ("c.example",)),
            "repository": CatalogEntry("tinfoil-inference/repository", ("d.example",)),
            "untrusted": CatalogEntry(project="acme/untrusted", hosts=("e.example",)),
            "mismatch": CatalogEntry(project="tinfoil-inference/other", hosts=("f.example",)),
        }
        hosts, replica = policy.resolve("pinned", entries)
        assert hosts == ("a.example",)
        assert replica == _Replica("", "tinfoil-inference/pinned@v1", "pinned")
        assert replica.pin() == Pin(project="tinfoil-inference/pinned@v1"), "the complete reference is pinned"
        assert policy.verifier_for(replica).freshness_max_age == timedelta(hours=1), "a pin's policy replaces"
        _, inherits = policy.resolve("inherits", entries)
        assert inherits == _Replica("", "tinfoil-inference/inherits", "inherits")
        assert inherits.pin() == Pin(project="tinfoil-inference/inherits"), "the entry's repository is not used"
        assert policy.verifier_for(inherits) is gateway_verifier, "a pin without a policy inherits the gateway's"
        with pytest.raises(ConfigurationError, match='model "unpinned" is not pinned'):
            policy.resolve("unpinned", entries)
        for model in ("missing", "repository", "untrusted"):
            with pytest.raises(ConfigurationError, match=f'model "{model}" has no valid bare tinfoil-inference/'):
                policy.resolve(model, entries)
        with pytest.raises(
            AttestationError,
            match='model "mismatch": expected project "tinfoil-inference/mismatch", gateway offered '
            '"tinfoil-inference/other"',
        ):
            policy.resolve("mismatch", entries)

    @REPO_PIN_DEPRECATED
    def test_resolve_repository_pins(self) -> None:
        gateway_policy = Policy(freshness_max_age=timedelta(hours=2))
        pin_policy = Policy(freshness_max_age=timedelta(hours=1))
        policy = _Policy(
            {
                "pinned": ModelPin("tinfoilsh/pinned@v1", pin_policy),
                "inherits": ModelPin("tinfoilsh/inherits"),
                "missing": ModelPin("tinfoilsh/missing"),
                "untrusted": ModelPin("tinfoilsh/untrusted"),
                "mismatch": ModelPin("tinfoilsh/pinned@v2"),
            },
            gateway_policy,
        )
        gateway_verifier = policy.pins["inherits"].verifier
        entries: Catalog = {
            "pinned": CatalogEntry("tinfoilsh/pinned", ("a.example",), "tinfoil-inference/pinned"),
            "inherits": CatalogEntry("tinfoilsh/inherits", ("b.example",)),
            "untrusted": CatalogEntry("acme/x", ("e.example",)),
            "mismatch": CatalogEntry("tinfoilsh/other", ("d.example",)),
        }
        hosts, replica = policy.resolve("pinned", entries)
        assert hosts == ("a.example",)
        assert replica == _Replica("", "tinfoilsh/pinned@v1", "pinned")
        assert replica.pin() == Pin(repo="tinfoilsh/pinned@v1"), (
            "a repository pin names the repository only, and the entry's project is not used: a registry project "
            "of the same name has an unrelated owner"
        )
        assert policy.verifier_for(replica).freshness_max_age == timedelta(hours=1), "a pin's policy replaces"
        _, inherits = policy.resolve("inherits", entries)
        assert inherits == _Replica("", "tinfoilsh/inherits", "inherits")
        assert policy.verifier_for(inherits) is gateway_verifier, "a pin without a policy inherits the gateway's"
        with pytest.raises(ConfigurationError, match="no valid bare tinfoilsh/ repository"):
            policy.resolve("missing", entries)
        with pytest.raises(ConfigurationError, match="no valid bare"):
            policy.resolve("untrusted", entries)
        with pytest.raises(
            AttestationError, match='expected repository "tinfoilsh/pinned", gateway offered "tinfoilsh/other"'
        ):
            policy.resolve("mismatch", entries)

    def test_an_unpinned_model_is_verified_against_its_catalog_project(self) -> None:
        policy = _Policy({"pinned": ModelPin(project="tinfoil-inference/pinned@v1")}, None)
        hosts = ("a.example",)
        entries: Catalog = {
            "project": CatalogEntry("tinfoilsh/project", hosts, "tinfoil-inference/project"),
            "pinned": CatalogEntry("tinfoilsh/pinned", hosts, "tinfoil-inference/pinned"),
            "repository": CatalogEntry("tinfoilsh/repository", hosts),
            "elsewhere": CatalogEntry(project="tinfoilsh/elsewhere", hosts=hosts),
            "revision": CatalogEntry(project="tinfoil-inference/revision@v1", hosts=hosts),
        }
        got, replica = policy.resolve("project", entries)
        assert got == hosts
        assert replica.pin() == Pin(project="tinfoil-inference/project")
        assert policy.verifier_for(replica) is policy.verifier
        _, replica = policy.resolve("pinned", entries)
        assert replica.pin() == Pin(project="tinfoil-inference/pinned@v1"), "a pin takes precedence"
        for model in ("repository", "elsewhere", "revision", "missing"):
            with pytest.raises(ConfigurationError, match=f'model "{model}" is not pinned and has no valid bare'):
                policy.resolve(model, entries)
        no_pins_cases: tuple[dict[str, ModelPin] | None, ...] = (None, {})
        for no_pins in no_pins_cases:
            _, replica = _Policy(no_pins, None).resolve("project", entries)
            assert replica == _Replica("", "tinfoil-inference/project", "project")

    def test_pins_are_copied(self) -> None:
        pins = {"m": ModelPin(project="tinfoil-inference/m")}
        policy = _Policy(pins, None)
        pins["later"] = ModelPin(project="tinfoil-inference/later")
        assert "later" not in policy.pins


class TestRouting:
    def test_prepare_sets_routing_headers_and_the_cache_members(self) -> None:
        for content_type in ("application/json", "application/json; charset=utf-8"):
            headers = httpx.Headers({"Content-Type": content_type, "Authorization": "Bearer test-api-key"})
            prepared = prepare("POST", CHAT_PATH, headers, SPEC_BODY, SPEC_SECRET)
            assert prepared.headers[MODEL_HEADER] == MODEL
            assert prepared.headers[CACHE_HINTS_HEADER] == spec_hints("pktsuc", len(SPEC_BODY))
            assert prepared.body is not None
            assert json.loads(prepared.body) == {**json.loads(SPEC_BODY), **SPEC_MEMBERS}
            assert prepared.headers["Authorization"] == "Bearer test-api-key"
            for sent in (prepared.body.decode(), *prepared.headers.values()):
                assert SPEC_SECRET not in sent, "the root secret never leaves the client"
            for value in SPEC_MEMBERS.values():
                assert value not in "".join(prepared.headers.values()), "no header carries an injected value"

    def test_prepare_preserves_number_tokens_and_caller_values(self) -> None:
        body = b'{"model":"m","seed":9007199254740993,"messages":[],"cache_salt":"old"}'
        headers = httpx.Headers(
            {"Content-Type": "application/json", MODEL_HEADER: "caller", CACHE_HINTS_HEADER: "caller"}
        )
        prepared = prepare("POST", CHAT_PATH, headers, body, SPEC_SECRET)
        assert prepared.headers[MODEL_HEADER] == "caller", "a caller-set model header is kept"
        assert prepared.headers[CACHE_HINTS_HEADER] == spec_hints("p", len(body)), (
            "the caller's hints are replaced by the derived ones on a request that the client injects into"
        )
        assert prepared.body is not None
        assert b'"seed":9007199254740993' in prepared.body
        assert json.loads(prepared.body)["cache_salt"] == SPEC_MEMBERS["cache_salt"]
        assert prepared.body.count(b"cache_salt") == 1

    @pytest.mark.parametrize(
        ("body", "want"),
        [
            (
                b'{ "messages" : [ {"role":"user","content":"hello"} ],\n\t"seed":9007199254740993 ,"model":"m",'
                b'"user_cache_secret":""}',
                b'{ "messages" : [ {"role":"user","content":"hello"} ],\n\t"seed":9007199254740993 ,"model":"m",'
                b'"user_cache_secret":%(secret)s,"cache_salt":%(salt)s}',
            ),
            (
                b'{"user_cache_secret":7 , "model":"m","cache_salt" : "old","n":1.50}',
                b'{"user_cache_secret":%(secret)s , "model":"m","cache_salt" : %(salt)s,"n":1.50}',
            ),
            (b'{ "user_cache_secret" : null }', b'{ "user_cache_secret" : %(secret)s ,"cache_salt":%(salt)s}'),
            (b'{"cache_salt":"old","z":[ ]}', b'{"cache_salt":%(salt)s,"z":[ ],"user_cache_secret":%(secret)s}'),
            (b'{"model":"m","n":1e3}', b'{"model":"m","n":1e3,"user_cache_secret":%(secret)s,"cache_salt":%(salt)s}'),
            (b"{}", b'{"user_cache_secret":%(secret)s,"cache_salt":%(salt)s}'),
        ],
        ids=[
            "odd whitespace and a large integer",
            "both members to replace",
            "the secret alone",
            "the salt alone",
            "neither member",
            "an empty object",
        ],
    )
    def test_prepare_splices_only_the_cache_members(self, body: bytes, want: bytes) -> None:
        """Everything the caller sent other than the two members stays byte for byte: whitespace, key order and
        number spellings included."""
        headers = httpx.Headers({"Content-Type": "application/json", "Authorization": "Bearer test-api-key"})
        prepared = prepare("POST", CHAT_PATH, headers, body, SPEC_SECRET)
        members = {name: json.dumps(value).encode() for name, value in SPEC_MEMBERS.items()}
        assert prepared.body == want % {b"secret": members["user_cache_secret"], b"salt": members["cache_salt"]}

    def test_prepare_without_a_secret_keeps_the_callers_hints(self) -> None:
        headers = httpx.Headers({"Content-Type": "application/json", CACHE_HINTS_HEADER: "caller"})
        prepared = prepare("POST", CHAT_PATH, headers, b'{"model":"m","messages":[]}', "")
        assert prepared.headers[CACHE_HINTS_HEADER] == "caller"
        assert prepared.headers[MODEL_HEADER] == "m"
        assert prepared.body == b'{"model":"m","messages":[]}'
        embeddings = prepare("POST", "/v1/embeddings", headers, b'{"model":"m","input":"x"}', SPEC_SECRET)
        assert embeddings.headers[CACHE_HINTS_HEADER] == "caller", (
            "as on any request that the client does not inject into"
        )

    def test_prepare_per_request_secret_wins(self) -> None:
        """The body's own secret is the root secret of its request: the specification's values for
        ``caller-secret`` under the client-level secret ``test-secret``."""
        body = (
            b'{"model":"test-model","user_cache_secret":"caller-secret","messages":[{"role":"user","content":"hello"}]}'
        )
        prepared = prepare("POST", CHAT_PATH, httpx.Headers({"Content-Type": "application/json"}), body, SPEC_SECRET)
        assert prepared.body is not None
        sent = json.loads(prepared.body)
        assert (sent["user_cache_secret"], sent["cache_salt"]) == (
            "Jibuw_wNvK28zqAh_9574GMrWImuWxyQlLYeDjiM8io",
            "_hQA1NEVjP6qj5RKjRbMnGLFgtOrjrPfz7_F41FzHZA",
        )
        assert prepared.headers[CACHE_HINTS_HEADER] == (
            "v=1; p=96f672e71f7fa02128d81fabc7801905; u=cf5c904624e953db49539030eef33813; "
            "c=7be92938aa5fc77e498ab3c437baeb4d; n=105"
        ), "the hints are keyed on the body's secret, and the size is that of the body as the caller gave it"
        assert b"caller-secret" not in prepared.body
        for given in (b'""', b"7", b"null"):
            other = prepare(
                "POST",
                CHAT_PATH,
                httpx.Headers({"Content-Type": "application/json"}),
                body.replace(b'"caller-secret"', given),
                SPEC_SECRET,
            )
            assert other.body is not None
            assert json.loads(other.body) == {**json.loads(body), **SPEC_MEMBERS}, (
                "a value that is no secret is replaced under the client-level secret"
            )
            assert other.headers[CACHE_HINTS_HEADER].startswith(spec_hints("puc", 0).removesuffix("0"))

    @pytest.mark.parametrize("authorization", ["Bearer test-api-key", "Bearer " + "a.b.c", "Basic dGVzdA==", ""])
    def test_no_credential_enters_a_derivation(self, authorization: str) -> None:
        headers = httpx.Headers({"Content-Type": "application/json"})
        if authorization:
            headers["Authorization"] = authorization
        prepared = prepare("POST", CHAT_PATH, headers, SPEC_BODY, SPEC_SECRET)
        assert prepared.body is not None
        assert json.loads(prepared.body) == {**json.loads(SPEC_BODY), **SPEC_MEMBERS}
        assert prepared.headers[CACHE_HINTS_HEADER] == spec_hints("pktsuc", len(SPEC_BODY))

    @pytest.mark.parametrize(
        ("path", "body", "want_model", "want_body_unchanged"),
        [
            ("/v1/embeddings", b'{"model":"m","input":"x","user_cache_secret":"caller-secret"}', "m", True),
            ("/v1/chat/completions", b"[1]", None, True),
            ("/v1/chat/completions", b"not json", None, True),
            ("/v1/chat/completions", b'{"model":1}', None, False),
            ("/v1/chat/completions", b'{"model":""}', None, False),
        ],
    )
    def test_prepare_bodies_without_routing(
        self, path: str, body: bytes, want_model: str | None, want_body_unchanged: bool
    ) -> None:
        headers = httpx.Headers({"Content-Type": "application/json"})
        prepared = prepare("POST", path, headers, body, "s")
        assert prepared.headers.get(MODEL_HEADER) == want_model
        if want_body_unchanged:
            assert prepared.body == body
            assert CACHE_HINTS_HEADER not in prepared.headers

    def test_prepare_leaves_other_requests_alone(self) -> None:
        headers = httpx.Headers({"Content-Type": "text/plain"})
        assert prepare("POST", "/v1/chat/completions", headers, b"x", "s").body is None
        assert prepare("GET", "/v1/models", httpx.Headers(), None, "s").body is None
        assert (
            prepare("POST", "/v1/chat/completions", httpx.Headers({"Content-Type": "application/json"}), b"", "s").body
            is None
        )

    def test_prepare_refuses_repeated_security_members(self) -> None:
        headers = httpx.Headers({"Content-Type": "application/json"})
        for body, name in (
            (b'{"model":"a","model":"b"}', "model"),
            (b'{"user_cache_secret":"a","user_cache_secret":"b"}', "user_cache_secret"),
            (b'{"cache_salt":"a","cache_salt":"b"}', "cache_salt"),
        ):
            with pytest.raises(ConfigurationError) as err:
                prepare("POST", "/v1/chat/completions", headers, body, "s")
            assert str(err.value) == f'request body repeats the "{name}" member'
        with pytest.raises(ConfigurationError, match='repeats the "model", "cache_salt" members'):
            prepare(
                "POST",
                "/v1/chat/completions",
                headers,
                b'{"model":"a","cache_salt":"x","model":"b","cache_salt":"y"}',
                "s",
            )


def chat(tools: str, system: str, user: str, rest: str = "") -> str:
    """A chat completions body with ``tools``, a system message, a first user message and ``rest``, further
    messages."""
    return (
        '{"model":"test-model","tools":' + tools + ',"messages":[{"role":"system","content":"' + system + '"},'
        '{"role":"user","content":"' + user + '"}' + rest + "]}"
    )


TOOL = '[{"type":"function","function":{"name":"lookup","parameters":{"type":"object"}}}]'
USER = '{"model":"test-model","messages":[{"role":"user","content":"hello"}]}'
"""A body whose only covered field is the first user message of the specification's vector."""
RESPONSES_PATH = "/v1/responses"
COMPLETIONS_PATH = "/v1/completions"

# The shared vectors of the client specification, by the name of their fixture: the path, the body and the cache
# hints under SPEC_SECRET.
VECTORS: dict[str, tuple[str, str, str]] = {
    "all-tokens": (CHAT_PATH, SPEC_BODY.decode(), spec_hints("pktsuc", 174)),
    "first-message-past-budget": (
        CHAT_PATH,
        '{"model":"test-model","messages":[{"role":"user","content":"' + "word " * 400 + '"}]}',
        spec_hints("puc", 2064, u="5e9ba26abd879cd7f132ab411c54cb89", c="b2ba624e9fd5a2fa25182d000a0c3017"),
    ),
    "partition-only": (CHAT_PATH, '{"model":"test-model","messages":[]}', spec_hints("p", 36)),
    "prompt-cache-key-only": (
        CHAT_PATH,
        '{"model":"test-model","prompt_cache_key":"spec","messages":[]}',
        spec_hints("pk", 62),
    ),
    "tools-only": (
        CHAT_PATH,
        '{"model":"test-model","tools":[{"type":"function","function":{"name":"lookup","description":'
        '"Look a word up.","parameters":{"type":"object","properties":{}}}}],"messages":[]}',
        spec_hints("pt", 174, t="9dbdca2a980b22d40987b4c1ffdb2d68"),
    ),
    "system-only": (
        CHAT_PATH,
        '{"model":"test-model","messages":[{"role":"system","content":"sys"}]}',
        spec_hints("ps", 69),
    ),
    "first-message-only": (CHAT_PATH, USER, spec_hints("puc", 69)),
    "no-tools": (
        CHAT_PATH,
        '{"model":"test-model","prompt_cache_key":"spec","messages":[{"role":"system","content":"sys"},'
        '{"role":"user","content":"hello"}]}',
        spec_hints("pksuc", 129),
    ),
    "fields-that-flatten-to-nothing": (
        CHAT_PATH,
        '{"model":"test-model","prompt_cache_key":"","tools":[],"messages":[{"role":"system","content":null},'
        '{"role":"user","content":"hello"}]}',
        spec_hints("puc", 135),
    ),
    "cache-key-not-a-string": (
        CHAT_PATH,
        '{"model":"test-model","prompt_cache_key":7,"messages":[{"role":"user","content":"hello"}]}',
        spec_hints("puc", 90),
    ),
    "empty-system-string": (
        CHAT_PATH,
        '{"model":"test-model","messages":[{"role":"system","content":""},{"role":"user","content":"hello"}]}',
        spec_hints("psuc", 100, s="8668325156c9250d544536b60537cfb3"),
    ),
    "system-past-budget": (
        CHAT_PATH,
        '{"model":"test-model","messages":[{"role":"system","content":"'
        + "rule " * 600
        + '"},{"role":"user","content":"hello"}]}',
        spec_hints("psuc", 3100, s="33ff153203ddce91f30f3e4de6910541"),
    ),
    "budget-ends-after-a-frame": (
        COMPLETIONS_PATH,
        '{"model":"test-model","prompt":["' + "a" * 1016 + '","b"]}',
        spec_hints("puc", 1056, u="c1584d2666d23298235f9e262f1399b3", c="c79ae848df2f9ea950ece52276a18bf5"),
    ),
    "budget-cuts-a-second-frame": (
        COMPLETIONS_PATH,
        '{"model":"test-model","prompt":["' + "a" * 1015 + '","bc"]}',
        spec_hints("puc", 1056, u="01fa846d8884961fdae4000b3b8b2815", c="4afa785becc22f61344180f395279c89"),
    ),
    "cut-inside-a-character": (
        CHAT_PATH,
        '{"model":"test-model","messages":[{"role":"user","content":"' + "a" * 1019 + '\u00e9z"}]}',
        spec_hints("puc", 1086, u="1c2dbb47c96c6e50f35e5bfe6d8271df", c="9bf179f426972a780936ed6acb634e18"),
    ),
    "content-parts": (
        CHAT_PATH,
        '{"model":"test-model","messages":[{"role":"user","content":[{"type":"text","text":"hello"},'
        '{"type":"text","text":"world"}]}]}',
        spec_hints("puc", 125, u="04d4348f2e5f386576e3949cadb5ddde", c="a50aa66363ed4b64163da53babd9827e"),
    ),
    "numbers-as-written": (
        CHAT_PATH,
        '{"model":"test-model","tools":[{"name":"f","ratio":1.50e0,"seed":12345678901234567890}],'
        '"messages":[{"role":"user","content":"hello"}]}',
        spec_hints("ptuc", 135, t="f3e9c604443eeb9fe69f5ac32b0df0dd"),
    ),
    "developer-role": (
        CHAT_PATH,
        '{"model":"test-model","messages":[{"role":"developer","content":"sys"},{"role":"user","content":"hello"}]}',
        spec_hints("psuc", 106),
    ),
    "later-turn": (
        CHAT_PATH,
        '{"temperature":0.2,"model":"another-model","prompt_cache_key":"spec","tools":[{"name":"f","n":1.5,'
        '"strict":true}],"messages":[{"role":"system","content":"sys"},{"role":"user","content":"hello"},'
        '{"role":"assistant","content":"hi"},{"role":"user","content":"and then?"}]}',
        spec_hints("pktsuc", 269),
    ),
    "path-prefix": ("/proxy/chat/completions", USER, spec_hints("puc", 69)),
    "responses-instructions": (
        RESPONSES_PATH,
        '{"model":"test-model","instructions":"sys","input":[{"role":"developer","content":"other"},'
        '{"role":"user","content":"hello"}]}',
        spec_hints("psuc", 126),
    ),
    "responses-developer-item": (
        RESPONSES_PATH,
        '{"model":"test-model","input":[{"role":"developer","content":"sys"},{"role":"user","content":"hello"}]}',
        spec_hints("psuc", 103),
    ),
    "responses-system-item": (
        RESPONSES_PATH,
        '{"model":"test-model","instructions":null,"input":[{"role":"user","content":"hello"},'
        '{"role":"system","content":"sys"},{"role":"developer","content":"other"}]}',
        spec_hints("psuc", 159),
    ),
    "responses-string-input": (RESPONSES_PATH, '{"model":"test-model","input":"hello"}', spec_hints("puc", 38)),
    "completions": (COMPLETIONS_PATH, '{"model":"test-model","prompt":"hello"}', spec_hints("puc", 39)),
    "body-cache-salt": (
        CHAT_PATH,
        '{"model":"test-model","cache_salt":"caller-salt","messages":[{"role":"user","content":"hello"}]}',
        spec_hints("puc", 96),
    ),
}


class TestCacheHints:
    """The cache hints hold a token for the cache partition and one for each field that makes requests share a
    prompt prefix, each field within a budget of its own, and the size of the body."""

    @pytest.mark.parametrize("vector", VECTORS)
    def test_shared_vectors(self, vector: str) -> None:
        path, body, hints = VECTORS[vector]
        sent, header = shaped(path, body)
        assert header == hints
        assert sent == {**json.loads(body), **SPEC_MEMBERS}, "and every other member keeps its value"

    def test_each_token_is_the_keyed_hash_of_its_input(self) -> None:
        tokens = hints_of(CHAT_PATH, SPEC_BODY)
        tools = lp("n") + lp("1.5") + lp("name") + lp("f") + lp("strict") + lp("true")
        assert len(tools) == 43, "object members go by name, each name and scalar framed"
        assert tokens == {
            "v": "1",
            "p": hint("p", b""),
            "k": hint("k", b"spec"),
            "t": hint("t", tools),
            "s": hint("s", lp("sys")),
            "u": hint("u", lp("hello")),
            "c": hint("c", lp("hello")),
            "n": str(len(SPEC_BODY)),
        }
        assert list(tokens) == list("vpktsucn"), "the members are in this order"
        message = "word " * 400
        long = hints_of(CHAT_PATH, VECTORS["first-message-past-budget"][1])
        assert long["u"] == hint("u", lp(message[: HINT_FIELD_BYTES - 4])), "the frame ends at the budget"
        assert long["c"] == hint("c", lp(message)), "and one token covers the whole message"

    def test_requests_that_share_a_prompt_prefix_share_their_tokens(self) -> None:
        body = chat(TOOL, "be brief", "first question")
        base = hints_of(CHAT_PATH, body)
        later = ',{"role":"assistant","content":"an answer"},{"role":"user","content":"a second question"}'
        reordered = '[{"function":{"parameters":{"type":"object"},"name":"lookup"},"type":"function"}]'
        same = {
            "later turns of a conversation": chat(TOOL, "be brief", "first question", later),
            "the order of an object's members": chat(reordered, "be brief", "first question"),
            "either role for the system message": body.replace('"role":"system"', '"role":"developer"', 1),
            "what is not prompt": body.replace('"model":"test-model"', '"model":"another-model","temperature":0.5', 1),
        }
        for why, unchanged in same.items():
            assert {**hints_of(CHAT_PATH, unchanged), "n": base["n"]} == base, why
        different = {
            "t": chat('[{"type":"function","function":{"name":"search"}}]', "be brief", "first question"),
            "s": chat(TOOL, "be thorough", "first question"),
            "uc": chat(TOOL, "be brief", "another question"),
            "k": '{"prompt_cache_key":"tenant-a",' + body[1:],
        }
        for changed, other in different.items():
            tokens = hints_of(CHAT_PATH, other)
            assert {name for name in "pktsuc" if tokens.get(name) != base.get(name)} == set(changed), (
                "a field changes its own tokens and no other"
            )
        for scoped in (
            hints_of(CHAT_PATH, '{"user_cache_secret":"another-secret",' + body[1:]),
            hints_of(CHAT_PATH, body, secret="another-secret"),
        ):
            assert not {name for name in "ptsuc" if scoped[name] == base[name]}, "another secret changes every token"

    def test_each_field_has_a_budget_of_its_own(self) -> None:
        fills = "s" * (2 * HINT_FIELD_BYTES)
        one = hints_of(CHAT_PATH, chat(TOOL, fills, "one question"))
        another = hints_of(CHAT_PATH, chat(TOOL, fills, "another question"))
        assert (one["t"], one["s"]) == (another["t"], another["s"])
        assert one["u"] != another["u"], "a long system message takes nothing from the first user message"
        assert one["s"] == hint("s", lp(fills[: HINT_FIELD_BYTES - 4]))
        start = "same start " + "x" * HINT_FIELD_BYTES
        one, another = (hints_of(CHAT_PATH, chat(TOOL, "sys", start + end)) for end in (" one end", " another end"))
        assert one["u"] == another["u"], "what lies past the budget changes nothing"
        assert one["c"] != another["c"], "except in the token of the whole message"

    def test_values_that_are_not_text(self) -> None:
        tokens = hints_of(
            CHAT_PATH,
            '{"prompt_cache_key":"k","messages":[7,{"role":"user","content":[null,true,false,{"b":2,"a":"\\ud800"}]}]}',
        )
        user = lp("true") + lp("false") + lp("a") + lp("\ufffd") + lp("b") + lp("2")
        assert tokens["u"] == hint("u", user), "a lone surrogate is the replacement character"
        nested = "[" * 2000 + '"deep"' + "]" * 2000
        deep = hints_of(CHAT_PATH, '{"prompt_cache_key":"k","tools":' + nested + "}")
        assert deep["k"] == hint("k", b"k"), "nesting deeper than the interpreter's call stack is not an error"

    def test_a_request_that_is_not_scoped_has_no_hints(self) -> None:
        embeddings = '{"model":"test-model","input":"hello","user_cache_secret":"caller-secret"}'
        headers = httpx.Headers({"Content-Type": "application/json"})
        prepared = prepare("POST", "/v1/embeddings", headers, embeddings.encode(), SPEC_SECRET)
        assert (prepared.body, prepared.headers.get(CACHE_HINTS_HEADER)) == (embeddings.encode(), None)
        assert prepared.headers[MODEL_HEADER] == MODEL, "an endpoint that is not eligible still names its model"
        other = prepare("POST", CHAT_PATH, headers, b'["hello"]', SPEC_SECRET)
        assert (other.body, dict(other.headers)) == (b'["hello"]', dict(headers)), "a body that is no object has none"


class TestMultipart:
    def body(self, parts: list[tuple[str, str | None, bytes]], boundary: str = "b1") -> bytes:
        chunks = []
        for name, filename, content in parts:
            disposition = f'form-data; name="{name}"' + (f'; filename="{filename}"' if filename else "")
            chunks.append(f"--{boundary}\r\nContent-Disposition: {disposition}\r\n\r\n".encode() + content + b"\r\n")
        return b"".join(chunks) + f"--{boundary}--\r\n".encode()

    def test_extracts_the_model_field(self) -> None:
        body = self.body([("file", "a.wav", b"RIFF"), ("model", None, b"whisper")])
        assert multipart_model(body, "b1") == "whisper"

    @pytest.mark.parametrize(
        "parts",
        [
            [("file", "a.wav", b"RIFF")],
            [("model", None, b"a"), ("model", None, b"b")],
            [("model", None, b"  ")],
            [("model", "model.txt", b"whisper")],
        ],
    )
    def test_rejects_missing_repeated_empty_or_file_models(self, parts: list[tuple[str, str | None, bytes]]) -> None:
        with pytest.raises(ConfigurationError, match="exactly one non-empty model field"):
            multipart_model(self.body(parts), "b1")

    def test_rejects_missing_boundary_and_malformed_bodies(self) -> None:
        with pytest.raises(ConfigurationError, match="missing its boundary"):
            multipart_model(b"--b1\r\n", "")
        with pytest.raises(ConfigurationError, match="invalid multipart upload"):
            multipart_model(b"no boundary here", "b1")
        with pytest.raises(ConfigurationError, match="invalid multipart upload"):
            multipart_model(self.body([("model", None, b"m")], "other"), "b1")

    def test_prepare_routes_an_upload(self) -> None:
        body = self.body([("model", None, b"whisper")])
        headers = httpx.Headers({"Content-Type": "multipart/form-data; boundary=b1"})
        prepared = prepare("POST", "/v1/audio/transcriptions", headers, body, "s")
        assert prepared.headers[MODEL_HEADER] == "whisper"
        assert prepared.body == body
        routed = prepare(
            "POST", "/v1/audio/transcriptions", httpx.Headers({**headers, MODEL_HEADER: "caller"}), None, "s"
        )
        assert routed.body is None, "an explicitly routed upload streams"

    def test_oversized_uploads_are_refused_before_they_are_buffered(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(_gateway, "MAX_MULTIPART_BODY_SIZE", 64)
        seal = seal_transport(lambda _: pytest.fail("no replica is touched"))
        headers = {"Content-Type": "multipart/form-data; boundary=b1"}
        url = "https://gateway.example/v1/audio/transcriptions"
        read: list[int] = []

        def chunks(count: int) -> Iterator[bytes]:
            for _ in range(count):
                read.append(1)
                yield b"x" * 16

        declared = httpx.Request("POST", url, headers={**headers, "Content-Length": "65"}, content=chunks(1))
        with pytest.raises(ConfigurationError, match="exceeds 64 bytes"):
            seal.handle_request(declared)
        assert read == [], "a declared length over the limit is refused before any of the body is read"

        streaming = httpx.Request("POST", url, headers=headers, content=chunks(100))
        with pytest.raises(ConfigurationError, match="exceeds 64 bytes"):
            seal.handle_request(streaming)
        assert len(read) == 5, "a streamed body is read only up to the chunk that crosses the limit"

        buffered = httpx.Request("POST", url, headers=headers, content=b"x" * 65)
        with pytest.raises(ConfigurationError, match="exceeds 64 bytes"):
            seal.handle_request(buffered)
        within = httpx.Request("POST", url, headers=headers, content=iter([self.body([("model", None, b"m")])]))
        with pytest.raises(ConfigurationError, match="exceeds 64 bytes"):
            seal.handle_request(within)  # the body is read whole; it is simply too big for this test's cap

    @pytest.mark.asyncio
    async def test_oversized_uploads_are_refused_before_they_are_buffered_async(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(_gateway, "MAX_MULTIPART_BODY_SIZE", 64)
        seal = AsyncGatewayTransport(
            base_url="https://gateway.example/",
            catalog=catalog,
            model_pins=PINS,
            user_cache_secret="",
            _build=lambda _: pytest.fail("no replica is touched"),
        )
        headers = {"Content-Type": "multipart/form-data; boundary=b1"}
        url = "https://gateway.example/v1/audio/transcriptions"
        read: list[int] = []

        async def chunks(count: int) -> AsyncIterator[bytes]:
            for _ in range(count):
                read.append(1)
                yield b"x" * 16

        with pytest.raises(ConfigurationError, match="exceeds 64 bytes"):
            await seal.handle_async_request(
                httpx.Request("POST", url, headers={**headers, "Content-Length": "65"}, content=chunks(1))
            )
        assert read == []
        with pytest.raises(ConfigurationError, match="exceeds 64 bytes"):
            await seal.handle_async_request(httpx.Request("POST", url, headers=headers, content=chunks(100)))
        assert len(read) == 5


class TestSeal:
    def test_reroute_is_per_request(self) -> None:
        verification_error = network_error("verification failed")
        next_builds = 0
        initial_hits = 0

        def connect(host: str) -> httpx.BaseTransport:
            nonlocal next_builds
            if host != INITIAL:
                next_builds += 1
                if next_builds == 1:
                    raise verification_error

            def handler(_: httpx.Request) -> httpx.Response:
                nonlocal initial_hits
                if host == INITIAL:
                    initial_hits += 1
                    return seal_mismatch("next.example")
                return response(204)

            return httpx.MockTransport(handler)

        seal = seal_transport(connect)

        def get() -> httpx.Response:
            return seal.handle_request(
                httpx.Request("GET", "https://gateway.example/reroute", headers={MODEL_HEADER: MODEL})
            )

        with pytest.raises(NetworkError, match=r"following gateway route to enclave next\.example") as err:
            get()
        assert err.value.__cause__ is verification_error
        for _ in range(2):
            assert get().status_code == 204
        assert initial_hits == 3, "every request starts from its own pick, not the last reroute"
        assert next_builds == 2, "a failed verification is retried, a successful one is reused"

    def test_refuses_upgrades_before_touching_replicas(self) -> None:
        def connect(_: str) -> httpx.BaseTransport:
            pytest.fail("an upgrade reached a replica")

        seal = seal_transport(connect)
        request = httpx.Request(
            "GET", "https://gateway.example/v1/realtime", headers={MODEL_HEADER: MODEL, "Upgrade": "websocket"}
        )
        with pytest.raises(ConfigurationError, match="WebSocket"):
            seal.handle_request(request)

    def test_upload_replay(self) -> None:
        payload = b"upload contents"
        attempts = 0

        def connect(host: str) -> httpx.BaseTransport:
            def handler(request: httpx.Request) -> httpx.Response:
                nonlocal attempts
                attempts += 1
                if host == INITIAL:
                    return seal_mismatch("next.example")
                assert request.read() == payload
                return response(204)

            return httpx.MockTransport(handler)

        seal = seal_transport(connect)
        headers = {"Content-Type": "multipart/form-data; boundary=test", MODEL_HEADER: MODEL}
        buffered = httpx.Request(
            "POST", "https://gateway.example/v1/audio/transcriptions", headers=headers, content=payload
        )
        assert seal.handle_request(buffered).status_code == 204
        assert attempts == 2

        attempts = 0
        streaming = httpx.Request(
            "POST", "https://gateway.example/v1/audio/transcriptions", headers=headers, content=iter([payload])
        )
        resp = seal.handle_request(streaming)
        assert resp.status_code == 412, "a seal redirect on a body that can't be replayed passes through"
        assert attempts == 1

    def test_json_routing_preserves_the_injected_body_across_retries(self) -> None:
        bodies: list[bytes] = []
        hints: list[str] = []

        def connect(host: str) -> httpx.BaseTransport:
            def handler(request: httpx.Request) -> httpx.Response:
                bodies.append(request.read())
                assert request.headers[MODEL_HEADER] == MODEL
                assert request.headers[SEAL_HEADER] == host
                assert {name: request.headers[name] for name in attestation_headers()} == attestation_headers()
                hints.append(request.headers[CACHE_HINTS_HEADER])
                if host == INITIAL:
                    return seal_mismatch("next.example")
                return response(204)

            return httpx.MockTransport(handler)

        seal = seal_transport(connect, secret="test-secret")
        request = httpx.Request(
            "POST",
            "https://gateway.example/v1/chat/completions",
            headers={"Content-Type": "application/json", "Authorization": "Bearer test-api-key"},
            content=SPEC_BODY,
        )
        assert seal.handle_request(request).status_code == 204
        assert len(bodies) == 2
        assert bodies[0] == bodies[1]
        assert json.loads(bodies[0]) == {**json.loads(SPEC_BODY), **SPEC_MEMBERS}
        assert hints == [spec_hints("pktsuc", len(SPEC_BODY))] * 2
        for name in (MODEL_HEADER, CACHE_HINTS_HEADER, SEAL_HEADER, *attestation_headers()):
            assert name not in request.headers, "the caller's request is not mutated"

    def test_falls_over_to_a_replica_that_verifies(self) -> None:
        hosts = ("a.example", "b.example", "c.example")
        verified: list[str] = []
        sent: list[str] = []

        def connect(host: str) -> httpx.BaseTransport:
            verified.append(host)
            if host != hosts[2]:
                raise network_error("verification failed")

            def handler(request: httpx.Request) -> httpx.Response:
                sent.append(request.headers[SEAL_HEADER])
                return response(204)

            return httpx.MockTransport(handler)

        seal = seal_transport(connect, catalog_entries=catalog(hosts), secret="test-secret")
        request = httpx.Request(
            "POST",
            "https://gateway.example/v1/chat/completions",
            headers={"Content-Type": "application/json", "Authorization": "Bearer test-api-key"},
            content=SPEC_BODY,
        )
        assert seal.handle_request(request).status_code == 204
        assert verified[-1] == hosts[2], "the entry's hosts are verified in turn until one passes"
        assert sorted(set(verified)) == sorted(verified), "each of them once"
        assert sent == [hosts[2]], "the request is sealed only to a replica that verified"
        tried = list(verified)
        assert seal.handle_request(request).status_code == 204
        assert (verified, sent) == (tried, [hosts[2]] * 2), (
            "which is then remembered for the request: no other host is tried again"
        )

    def test_reseal_bound(self) -> None:
        hosts = ["a.example", "b.example"]
        attempts: list[str] = []

        def connect(host: str) -> httpx.BaseTransport:
            def handler(_: httpx.Request) -> httpx.Response:
                attempts.append(host)
                return seal_mismatch(hosts[(hosts.index(host) + 1) % 2])

            return httpx.MockTransport(handler)

        seal = seal_transport(connect, catalog_entries=catalog(tuple(hosts)))
        request = httpx.Request(
            "POST",
            "https://gateway.example/v1/chat/completions",
            headers={"Content-Type": "application/json"},
            content=b'{"model":"test-model"}',
        )
        with pytest.raises(NetworkError, match="kept routing away"):
            seal.handle_request(request)
        assert len(attempts) == 4, "the initial attempt and three re-seals"

    @pytest.mark.parametrize(
        "reply",
        [
            response(412),
            response(412, headers={SEAL_HEADER: INITIAL}),
            response(422, headers={SEAL_HEADER: "next.example"}),
        ],
        ids=["bare 412", "412 naming the sealed enclave", "422 naming another host"],
    )
    def test_other_responses_pass_through(self, reply: httpx.Response) -> None:
        verified: list[str] = []

        def connect(host: str) -> httpx.BaseTransport:
            verified.append(host)
            return httpx.MockTransport(lambda _: reply)

        seal = seal_transport(connect)
        resp = seal.handle_request(
            httpx.Request(
                "POST",
                "https://gateway.example/v1/chat/completions",
                headers={"Content-Type": "application/json"},
                content=b'{"model":"test-model"}',
            )
        )
        assert resp.status_code == reply.status_code
        assert verified == [INITIAL], "no verification of the named host is attempted"

    def test_cache_scope_per_request_and_never_per_credential(self) -> None:
        def scope(client_secret: str, authorization: str, body: bytes) -> tuple[dict[str, str], str]:
            fields: dict[str, str] = {}
            hints = ""

            def connect(_: str) -> httpx.BaseTransport:
                def handler(request: httpx.Request) -> httpx.Response:
                    nonlocal hints
                    fields.update(json.loads(request.read()))
                    hints = request.headers.get(CACHE_HINTS_HEADER, "")
                    return response(204)

                return httpx.MockTransport(handler)

            seal = seal_transport(connect, secret=client_secret)
            headers = {"Content-Type": "application/json"}
            if authorization:
                headers["Authorization"] = authorization
            seal.handle_request(
                httpx.Request("POST", "https://gateway.example/v1/chat/completions", headers=headers, content=body)
            )
            return {name: fields[name] for name in SPEC_MEMBERS}, hints.partition("; n=")[0]

        got = scope("client-secret", "Bearer test-api-key", b'{"model":"test-model","user_cache_secret":"end-user"}')
        assert got == scope("end-user", "Bearer test-api-key", b'{"model":"test-model"}')
        assert got[0] == cache_members("end-user"), "the body's own secret is the root secret of its request"
        assert scope("client-secret", "Bearer test-api-key", b'{"model":"test-model"}')[0] != got[0]
        spec = (SPEC_MEMBERS, spec_hints("pktsuc", 0).partition("; n=")[0])
        for authorization in ("Bearer test-api-key", "Bearer other-api-key", "Basic test-api-key", ""):
            assert scope(SPEC_SECRET, authorization, SPEC_BODY) == spec, "no credential enters a derivation"

    def test_no_secret_sets_only_the_model_header(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(_cachesecret, "resolve", lambda explicit: explicit or "")
        seen: list[httpx.Headers] = []

        def connect(_: str) -> httpx.BaseTransport:
            def handler(request: httpx.Request) -> httpx.Response:
                seen.append(request.headers)
                return response(204)

            return httpx.MockTransport(handler)

        seal = seal_transport(connect, secret="")
        seal.handle_request(
            httpx.Request(
                "POST",
                "https://gateway.example/v1/chat/completions",
                headers={"Content-Type": "application/json"},
                content=SPEC_BODY,
            )
        )
        assert seen[0][MODEL_HEADER] == MODEL
        assert CACHE_HINTS_HEADER not in seen[0]


class TestVerifications:
    def test_names_replica_hosts_in_order(self) -> None:
        seal = seal_transport(lambda _: httpx.MockTransport(fixed_response(204)))
        for host in ("b.example", "a.example"):
            seal._transport(_Replica(host, "tinfoilsh/model", MODEL)).keyed.ensure_verified()
        got = seal.replicas()
        assert [v.host for v in got] == ["a.example", "b.example"]
        assert got[0].reference == "tinfoilsh/model"
        assert got[0].pinned_model == MODEL
        assert seal_transport(lambda _: httpx.MockTransport(fixed_response(204))).replicas() == []

    def test_ensure_verified_falls_over(self) -> None:
        hosts = ("a.example", "b.example", "c.example")
        order = list(hosts)
        attempts: list[str] = []

        def connect(host: str) -> httpx.BaseTransport:
            attempts.append(host)
            if host != order[2]:
                raise network_error("verification failed")
            return httpx.MockTransport(fixed_response(204))

        seal = seal_transport(connect, catalog_entries=catalog(hosts))
        verified = facts_of(seal.ensure_verified(MODEL))
        assert verified.code_tag == order[2]
        assert attempts == order, "replicas are tried in the order of the model's entry until one verifies"
        entries = {v.host: v for v in seal.replicas()}
        assert sorted(entries) == sorted(order), "every replica tried has an entry, failed ones included"
        assert facts_of(entries[order[2]].last_attempt[0]).code_tag == order[2]
        for host in order[:2]:
            assert entries[host].last_attempt[0] is None, "each replica's entry holds its own last attempt"
            assert isinstance(entries[host].last_attempt[1], NetworkError)
            assert entries[host].current is None, "a failed replica's entry has no current verification"
        unreachable = seal_transport(
            lambda _: (_ for _ in ()).throw(network_error("verification failed")), catalog_entries=catalog(hosts)
        )
        with pytest.raises(NetworkError, match="verification failed"):
            unreachable.ensure_verified(MODEL)

    def test_evicts_replicas_a_changed_catalog_no_longer_lists(self) -> None:
        closes: dict[str, int] = {}
        entries: dict[str, Catalog] = {"current": catalog(("a.example",))}

        class Counting(httpx.BaseTransport):
            def __init__(self, host: str) -> None:
                self.host = host

            def handle_request(self, request: httpx.Request) -> httpx.Response:
                return httpx.Response(204 if request.url.path == "/stream" else 200, stream=httpx.ByteStream(b"body"))

            def close(self) -> None:
                closes[self.host] = closes.get(self.host, 0) + 1

        seal = seal_transport(Counting, catalog_entries=None)
        seal._supplied = lambda: entries["current"]

        def post(path: str = "/v1/chat/completions") -> httpx.Response:
            return seal.handle_request(
                httpx.Request(
                    "POST",
                    f"https://gateway.example{path}",
                    headers={"Content-Type": "application/json"},
                    content=b'{"model":"test-model"}',
                )
            )

        post().read()
        streaming = post("/stream")  # a response in flight through a.example
        assert [v.host for v in seal.replicas()] == ["a.example"]
        entries["current"] = catalog(("a.example",))  # equal content: nothing changes
        post().read()
        assert closes == {}
        entries["current"] = catalog(("b.example",))
        post().read()
        assert [v.host for v in seal.replicas()] == ["b.example"], "a.example is no longer retained"
        assert closes == {}, "the evicted replica stays open while its response is in flight"
        streaming.close()
        assert closes == {"a.example": 1}, "and closes once the response is done"
        entries["current"] = catalog(("a.example",))
        post().read()
        assert closes == {"a.example": 1, "b.example": 1}, "an idle evicted replica closes at once"
        assert [v.host for v in seal.replicas()] == ["a.example"], "a relisted host gets a new transport"
        seal.close()
        assert closes == {"a.example": 2, "b.example": 1}

    def test_keeps_one_transport_per_replica(self) -> None:
        arrived = threading.Barrier(2, timeout=5)
        builds = 0

        def build(replica: _Replica) -> ReplicaTransport:
            nonlocal builds
            builds += 1
            keyed = FakeKeyed(replica.host, lambda _: httpx.MockTransport(fixed_response(204)))
            return ReplicaTransport(keyed, FakeChain(keyed))

        seal = GatewayTransport(
            base_url="https://gateway.example/",
            catalog=catalog,
            model_pins=PINS,
            _build=build,
        )
        results: list[ReplicaTransport] = []

        def use() -> None:
            arrived.wait()
            results.append(seal._transport(_Replica("a.example", "tinfoilsh/test", MODEL)))

        threads = [threading.Thread(target=use) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(5)
        assert results[0] is results[1], "concurrent first uses share one replica transport"
        assert builds == 1


def test_replica_chain_replays_and_names_the_replica() -> None:
    attempts: list[httpx.Request] = []

    def conn(request: httpx.Request) -> httpx.Response:
        attempts.append(request)
        if len(attempts) == 1:
            raise key_rejection(PeerLacksKeyError(RuntimeError("rotated key")))
        return response(200)

    chain = replica_chain(httpx.MockTransport(conn), "replica.example", "https://gateway.example/v1/")
    request = httpx.Request("POST", "https://gateway.example/v1/chat/completions", content=iter([b'{"model":"m"}']))
    assert chain.handle_request(request).status_code == 200
    assert len(attempts) == 2, "a key rejection is replayed once"
    for attempt in attempts:
        assert attempt.headers[ENCLAVE_URL_HEADER] == "https://replica.example"
        assert replayable(attempt)


def unread(reply: httpx.Response) -> httpx.Response:
    """``reply`` as a transport hands a response over: open until its body is read or it is closed."""
    return httpx.Response(reply.status_code, headers=reply.headers, stream=httpx.ByteStream(reply.content))


def kept_text(root: object) -> Iterator[str | bytes]:
    """Every string and bytes value that ``root`` holds, as deep as its state goes: the values of its attributes,
    the items of the mappings and collections among them, and their attributes in turn. Classes, modules and
    functions are not state and are not looked into."""
    seen: set[int] = set()
    pending = [root]
    while pending:
        item = pending.pop()
        if id(item) in seen or isinstance(item, type | types.ModuleType | types.FunctionType | types.MethodType):
            continue
        seen.add(id(item))
        if isinstance(item, str | bytes):
            yield item
        elif isinstance(item, Mapping):
            pending.extend(item.keys())
            pending.extend(item.values())
        elif isinstance(item, list | tuple | set | frozenset):
            pending.extend(item)
        else:
            pending.extend(getattr(item, "__dict__", {}).values())
            for cls in type(item).__mro__:
                slots = getattr(cls, "__slots__", ())
                names = (slots,) if isinstance(slots, str) else slots
                pending.extend(getattr(item, name) for name in names if hasattr(item, name))


REFUSALS = [
    (404, {"Content-Type": "application/json"}, b'{"error":{"message":"model not found","code":"model_not_found"}}'),
    (503, {"Content-Type": "application/json", "Retry-After": "7"}, b'{"error":{"message":"no healthy replica"}}'),
    (401, {"Content-Type": "text/plain", "WWW-Authenticate": "Bearer"}, b"no such key"),
]
"""Answers by which a gateway refuses to select a replica: their status, headers and body."""
REFUSAL_IDS = ["a model that is not served", "no healthy replica", "a credential that is not accepted"]


def selected(answer: tuple[str, CatalogEntry, bytes] | httpx.Response) -> tuple[str, CatalogEntry, bytes]:
    """The replica that the gateway's ``answer`` names, which is not a refusal."""
    assert not isinstance(answer, httpx.Response), "the gateway refused to select a replica"
    return answer


def assert_is_refusal(reply: object, status: int, headers: dict[str, str], body: bytes) -> None:
    """Checks that ``reply`` is the gateway's refusal as it was sent: its status, each of its headers and its
    body."""
    assert isinstance(reply, httpx.Response), "the refusal is an answer, not a replica"
    assert reply.status_code == status
    for name, value in headers.items():
        assert reply.headers[name] == value
    assert reply.read() == body


class Pick(NamedTuple):
    """One request for a replica that a ``SelectingGateway`` received."""

    model: str
    authorization: str
    hints: str
    exclude: tuple[str, ...]


class SelectingGateway:
    """A gateway that selects replicas, behind the fetch seam, and the transports that ask it. It answers the nth
    request for a replica with the nth of ``answers``, and every later one with the last, unless ``refuse`` gives
    another answer for it. Each replica verifies through a real attested transport unless it is in ``broken``, and
    answers a request as ``reply`` says, or with 204."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, *answers: str) -> None:
        self.answers = list(answers)
        self.named: dict[str, str] = {PROJECT_HEADER: "tinfoil-inference/test"}
        """What the gateway says to verify a replica against."""
        self.entries: list[dict[str, str]] = []
        """When not empty, what the gateway says in its nth answer, and in every later one the last, in place of
        ``named``."""
        self.asked: list[httpx.Request] = []
        self.picks: list[Pick] = []
        self.broken: set[str | tuple[str, str]] = set()
        """The labels, or the labels with a reference, whose verification fails."""
        self.verified: list[tuple[str, str]] = []
        """The label and the reference of each verification attempt."""
        self.closed: list[str] = []
        """The label of each replica whose connections were closed."""
        self.lifetime = timedelta(hours=1)
        """How long a verification that passes from now on stays valid."""
        self.hold: threading.Event | None = None
        """When set, a verification waits for it."""
        self.verifications: dict[str, int] = {}
        self.sent: list[str] = []
        self.reply: Callable[[str], httpx.Response | None] = lambda _: None
        self.refuse: Callable[[Pick], httpx.Response | None] = lambda _: None
        """Gives the answer by which the gateway refuses to select a replica for a request, or None to select."""
        asks = httpx.MockTransport(self.pick)
        unused = httpx.MockTransport(lambda _: pytest.fail("a replica's own transport was used"))
        for module, name, transport in (
            (_fetch, "_TRANSPORT", asks),
            (_fetch, "_ASYNC_TRANSPORT", asks),
            (_ehbp, "_INNER_TRANSPORT", unused),
            (_ehbp, "_ASYNC_INNER_TRANSPORT", unused),
        ):
            monkeypatch.setattr(module, name, transport)
        self.transport = GatewayTransport(
            base_url="https://gateway.example/", model_pins=PINS, user_cache_secret="", _build=self.build
        )
        self.async_transport = AsyncGatewayTransport(
            base_url="https://gateway.example/", model_pins=PINS, user_cache_secret="", _build=self.build_async
        )

    def pick(self, request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/replica-attestation"
        exclude = request.url.params.get("exclude")
        self.asked.append(request)
        self.picks.append(
            Pick(
                request.headers[MODEL_HEADER],
                request.headers.get("Authorization", ""),
                request.headers.get(CACHE_HINTS_HEADER, ""),
                tuple(exclude.split(",")) if exclude else (),
            )
        )
        refusal = self.refuse(self.picks[-1])
        if refusal is not None:
            return refusal
        label = self.answers[min(len(self.picks), len(self.answers)) - 1]
        named = self.entries[min(len(self.picks), len(self.entries)) - 1] if self.entries else self.named
        return response(200, b"document", {SEAL_HEADER: label, **named})

    def verify(self, replica: _Replica) -> VerifiedFacts:
        if self.hold is not None:
            assert self.hold.wait(5)
        label = replica.host
        self.verifications[label] = self.verifications.get(label, 0) + 1
        self.verified.append((label, replica.ref))
        if label in self.broken or (label, replica.ref) in self.broken:
            raise AttestationError("replica does not verify")
        return verification(label, deadline=datetime.now(UTC) + self.lifetime)

    def answer(self, label: str) -> httpx.MockTransport:
        def handler(request: httpx.Request) -> httpx.Response:
            self.sent.append(request.headers[SEAL_HEADER])
            return self.reply(label) or response(204)

        closed = self.closed

        class Connections(httpx.MockTransport):
            """Answers as a connection does, with a body that is still to read, and records when it is closed."""

            def handle_request(self, request: httpx.Request) -> httpx.Response:
                return unread(super().handle_request(request))

            async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
                return unread(await super().handle_async_request(request))

            def close(self) -> None:
                closed.append(label)

            async def aclose(self) -> None:
                closed.append(label)

        return Connections(handler)

    def build(self, replica: _Replica) -> ReplicaTransport:
        keyed = AttestedTransport(fake_enclave(lambda: self.verify(replica), host=replica.host), EHBPMode())
        return ReplicaTransport(keyed, self.answer(replica.host))

    def build_async(self, replica: _Replica) -> AsyncReplicaTransport:
        enclave = fake_enclave(lambda: self.verify(replica), host=replica.host)
        return AsyncReplicaTransport(AsyncAttestedTransport(enclave, AsyncEHBPMode()), self.answer(replica.host))

    def files(self, authorization: str = "", hints: str = "") -> httpx.Request:
        """A request for ``MODEL`` with the credential and the cache hints, which the client keeps as a caller
        sets them on a request that it does not inject into."""
        headers = {MODEL_HEADER: MODEL}
        if authorization:
            headers["Authorization"] = authorization
        if hints:
            headers[CACHE_HINTS_HEADER] = hints
        return httpx.Request("GET", "https://gateway.example/v1/files", headers=headers)

    def request(self, authorization: str = "", hints: str = "") -> str:
        """Sends ``files``, reads the answer to its end, and returns the label of the replica that answered it."""
        reply = self.transport.handle_request(self.files(authorization, hints))
        reply.close()
        assert reply.status_code == 204
        return self.sent[-1]

    async def request_async(self, authorization: str = "", hints: str = "") -> str:
        reply = await self.async_transport.handle_async_request(self.files(authorization, hints))
        await reply.aclose()
        assert reply.status_code == 204
        return self.sent[-1]

    def remembered(self) -> dict[tuple[str, str], str]:
        """The label of the replica that the synchronous transport remembers for each memory key."""
        return {key: replica.host for key, replica in self.transport._shared.memory.items()}


class TestGatewaySelects:
    def test_the_gateway_names_the_replica_of_a_request_that_has_none(self, monkeypatch: pytest.MonkeyPatch) -> None:
        gateway = SelectingGateway(monkeypatch, "first")
        assert gateway.request("Bearer one", "v=1; p=a; n=10") == "first"
        assert gateway.picks == [Pick(MODEL, "Bearer one", "v=1; p=a; n=10", ())], (
            "the gateway is asked with what it routes a request by"
        )
        for name, value in attestation_headers().items():
            assert gateway.asked[0].headers[name] == value
        assert len(bytes.fromhex(gateway.asked[0].url.params["nonce"])) == NONCE_SIZE
        assert gateway.verifications == {"first": 1}, "the replica is verified from the answer, before the request"

        assert gateway.request("Bearer one", "v=1; p=a; n=4096") == "first"
        assert len(gateway.picks) == 1, "a later request whose hints differ only in the size goes where the first went"
        assert gateway.request("Bearer two", "v=1; p=a; n=10") == "first"
        assert gateway.request("", "v=1; p=a; n=10") == "first"
        assert len(gateway.picks) == 1, "and so does another credential: it is no part of what is remembered"

        assert gateway.request("Bearer one", "v=1; p=b; n=10") == "first"
        assert gateway.picks[1] == Pick(MODEL, "Bearer one", "v=1; p=b; n=10", ()), "other hints ask the gateway"
        assert gateway.request("Bearer one") == "first"
        assert gateway.picks[2] == Pick(MODEL, "Bearer one", "", ()), "and so does a request without any"
        assert gateway.verifications == {"first": 1}, "a replica that already verified is not verified again"
        assert len({asked.url.params["nonce"] for asked in gateway.asked}) == 3, "each ask has a fresh nonce"
        assert gateway.remembered() == {
            (MODEL, "v=1; p=a"): "first",
            (MODEL, "v=1; p=b"): "first",
            (MODEL, ""): "first",
        }, "one replica for each model and hints value without its size, and for the model alone without hints"
        assert [(v.host, v.reference, v.pinned_model) for v in gateway.transport.replicas()] == [
            ("first", "tinfoil-inference/test", MODEL)
        ]

    def test_a_verification_that_no_request_started_is_remembered_for_the_model_alone(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        gateway = SelectingGateway(monkeypatch, "first", "second")
        assert facts_of(gateway.transport.ensure_verified(MODEL)).code_tag == "first"
        assert gateway.picks == [Pick(MODEL, "", "", ())]
        for name in ("Authorization", CACHE_HINTS_HEADER):
            assert name not in gateway.asked[0].headers, "no credential and no hints are invented"
        assert gateway.request("Bearer one") == "first"
        assert facts_of(gateway.transport.ensure_verified(MODEL)).code_tag == "first"
        assert len(gateway.picks) == 1, "a request without hints uses the replica remembered for its model"

    def test_a_seal_redirect_replaces_the_remembered_replica(self, monkeypatch: pytest.MonkeyPatch) -> None:
        gateway = SelectingGateway(monkeypatch, "first")
        gateway.reply = lambda label: seal_mismatch("second") if label == "first" else None
        assert gateway.request("Bearer one", "v=1; p=moved; n=1") == "second"
        assert gateway.sent == ["first", "second"], "the request is sealed again to the replica the gateway names"
        assert gateway.remembered() == {(MODEL, "v=1; p=moved"): "second"}

        gateway.reply = lambda _: None
        assert gateway.request("Bearer one", "v=1; p=moved; n=2") == "second", "later requests seal there directly"
        assert gateway.sent == ["first", "second", "second"]
        assert gateway.request("Bearer one", "v=1; p=other; n=1") == "first", "other hints go where the gateway says"
        assert len(gateway.picks) == 2
        assert gateway.remembered() == {(MODEL, "v=1; p=moved"): "second", (MODEL, "v=1; p=other"): "first"}

    def test_a_replica_that_fails_verification_is_left_out_of_the_next_answer(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        gateway = SelectingGateway(monkeypatch, "bad", "worse", "good")
        gateway.broken = {"bad", "worse"}
        assert gateway.request("Bearer one") == "good"
        assert [pick.exclude for pick in gateway.picks] == [(), ("bad",), ("bad", "worse")]
        assert len({asked.url.params["nonce"] for asked in gateway.asked}) == 3, "each ask has a fresh nonce"
        assert gateway.sent == ["good"], "nothing is sent to a replica that failed verification"
        tried = {v.host: v for v in gateway.transport.replicas()}
        assert sorted(tried) == ["bad", "good", "worse"], "every replica tried is reported, failed ones included"
        for label in ("bad", "worse"):
            assert tried[label].current is None
            assert isinstance(tried[label].last_attempt[1], AttestationError)
        assert gateway.remembered() == {(MODEL, ""): "good"}, "a replica that failed verification is not remembered"

        never = SelectingGateway(monkeypatch, "bad")
        never.broken = {"bad"}
        with pytest.raises(AttestationError, match="replica does not verify"):
            never.transport.handle_request(never.files())
        assert len(never.picks) == MAX_PICK_ATTEMPTS, "the gateway is asked a bounded number of times"
        assert never.sent == []
        assert never.remembered() == {}
        [reported] = never.transport.replicas()
        assert (reported.host, reported.current) == ("bad", None)

    def test_a_remembered_replica_that_no_longer_verifies_is_replaced(self, monkeypatch: pytest.MonkeyPatch) -> None:
        gateway = SelectingGateway(monkeypatch, "first", "second")
        gateway.lifetime = timedelta(seconds=0.2)
        assert gateway.request("Bearer one", "v=1; p=a; n=1") == "first"
        gateway.broken = {"first"}
        gateway.lifetime = timedelta(hours=1)
        assert gateway.request("Bearer one", "v=1; p=a; n=1") == "first", "a valid verification is not made again"

        time.sleep(0.25)
        assert gateway.request("Bearer one", "v=1; p=a; n=1") == "second", (
            "a replica whose verification ran out and fails is forgotten, and a new one asked for"
        )
        assert len(gateway.picks) == 2
        assert gateway.request("Bearer one", "v=1; p=a; n=1") == "second"
        assert len(gateway.picks) == 2, "the new replica is remembered in its place"
        assert gateway.remembered() == {(MODEL, "v=1; p=a"): "second"}
        tried = {v.host: v.current for v in gateway.transport.replicas()}
        assert sorted(tried) == ["first", "second"], "the replica given up is still reported, with its failed attempt"
        assert tried["first"] is None

    def test_reverify_moves_on_from_a_replica_that_loses_its_verification(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        gateway = SelectingGateway(monkeypatch, "first", "second")
        assert facts_of(gateway.transport.ensure_verified(MODEL)).code_tag == "first"

        gateway.broken = {"first"}
        assert facts_of(gateway.transport.reverify(MODEL)).code_tag == "second", (
            "a replica whose verification an attestation failure discards is given up for another"
        )
        assert len(gateway.picks) == 2, "the gateway is asked for the other replica"
        assert gateway.remembered() == {(MODEL, ""): "second"}
        # A reverification that fails is attempted twice, and the replica that takes over is verified from the
        # gateway's answer and then again.
        assert gateway.verifications == {"first": 3, "second": 2}, "the replica given up is not tried once more"

        gateway.broken = {"first", "second"}
        gateway.answers = ["second"]
        with pytest.raises(AttestationError, match="replica does not verify"):
            gateway.transport.reverify(MODEL)

    def test_concurrent_first_requests_verify_their_replica_once(self, monkeypatch: pytest.MonkeyPatch) -> None:
        gateway = SelectingGateway(monkeypatch, "first")
        gateway.hold = threading.Event()
        answered: list[str] = []
        threads = [threading.Thread(target=lambda: answered.append(gateway.request("Bearer one"))) for _ in range(4)]
        for thread in threads:
            thread.start()
        deadline = time.monotonic() + 5
        while len(gateway.picks) < len(threads):
            assert time.monotonic() < deadline, "not every request asked for a replica"
            time.sleep(0.01)
        gateway.hold.set()
        for thread in threads:
            thread.join(5)
        assert answered == ["first"] * 4
        assert gateway.verifications == {"first": 1}, "the requests share one verification of the replica"

    def test_remembers_a_bounded_number_of_requests(self, monkeypatch: pytest.MonkeyPatch) -> None:
        bound = 3
        monkeypatch.setattr(_gateway, "MAX_REMEMBERED", bound)
        gateway = SelectingGateway(monkeypatch, "first")
        for n in range(bound):
            gateway.request("Bearer one", f"v=1; p={n}; n=1")
        assert len(gateway.picks) == bound
        gateway.request("Bearer one", "v=1; p=0; n=2")
        assert len(gateway.picks) == bound, "a remembered request asks for nothing"
        gateway.request("Bearer one", "v=1; p=new; n=1")
        assert gateway.remembered() == dict.fromkeys(
            [(MODEL, "v=1; p=2"), (MODEL, "v=1; p=0"), (MODEL, "v=1; p=new")], "first"
        ), "the entry that was used least recently is given up for the new one"
        gateway.request("Bearer one", "v=1; p=1; n=1")
        assert gateway.picks[-1].hints == "v=1; p=1; n=1", "and a later request with its key asks the gateway again"
        assert len(gateway.picks) == bound + 2
        assert len(gateway.remembered()) == bound

    @pytest.mark.parametrize(
        ("named", "error", "message"),
        [
            ({}, ConfigurationError, 'model "test-model" has no valid bare tinfoil-inference/ project'),
            ({REPO_HEADER: "tinfoilsh/test"}, ConfigurationError, "has no valid bare tinfoil-inference/ project"),
            ({PROJECT_HEADER: "tinfoil-inference/test@v1"}, ConfigurationError, "has no valid bare"),
            (
                {PROJECT_HEADER: "tinfoil-inference/other"},
                AttestationError,
                'expected project "tinfoil-inference/test", gateway offered "tinfoil-inference/other"',
            ),
        ],
        ids=["no project", "a repository alone", "a project with a revision", "another project"],
    )
    def test_an_answer_that_the_pin_refuses_verifies_nothing(
        self, monkeypatch: pytest.MonkeyPatch, named: dict[str, str], error: type[TinfoilError], message: str
    ) -> None:
        gateway = SelectingGateway(monkeypatch, "first")
        gateway.named = named
        with pytest.raises(error, match=message):
            gateway.transport.handle_request(gateway.files("Bearer one"))
        with pytest.raises(error, match=message):
            gateway.transport.ensure_verified(MODEL)
        assert len(gateway.picks) == 2, "the answer is not asked for again"
        assert gateway.verifications == {}, "the answer's document is not verified"
        assert gateway.sent == [], "and nothing is sealed"
        assert gateway.transport.replicas() == []

    def test_an_unpinned_model_is_verified_against_the_project_the_gateway_names(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        gateway = SelectingGateway(monkeypatch, "first")
        gateway.named = {PROJECT_HEADER: "tinfoil-inference/unpinned", REPO_HEADER: "tinfoilsh/unpinned"}
        request = httpx.Request("GET", "https://gateway.example/v1/files", headers={MODEL_HEADER: "unpinned"})
        assert gateway.transport.handle_request(request).status_code == 204
        assert [(v.host, v.reference, v.pinned_model) for v in gateway.transport.replicas()] == [
            ("first", "tinfoil-inference/unpinned", "unpinned")
        ]
        gateway.named = {REPO_HEADER: "tinfoilsh/started"}
        started = httpx.Request("GET", "https://gateway.example/v1/files", headers={MODEL_HEADER: "started"})
        with pytest.raises(ConfigurationError, match='model "started" is not pinned'):
            gateway.transport.handle_request(started)
        assert gateway.sent == ["first"], "a model that the gateway starts to serve without a project is refused"

    def test_a_request_for_the_model_list_goes_to_the_gateway_as_it_is(self, monkeypatch: pytest.MonkeyPatch) -> None:
        models = b'{"object":"list","data":[]}'
        listed = Recorder(lambda _: response(200, models, {"Content-Type": "application/json"}))
        monkeypatch.setattr(_gateway, "_MODELS_TRANSPORT", listed.transport)
        gateway = SelectingGateway(monkeypatch, "first")
        with_a_catalog = seal_transport(lambda _: pytest.fail("a request for the model list reached a replica"))
        targets = ("https://gateway.example/v1/models", "https://gateway.example/mount/openai/v1/models?limit=2")
        for transport in (gateway.transport, with_a_catalog):
            for target in targets:
                for headers in ({"Authorization": "Bearer one"}, {"Tinfoil-SDK": "a caller's"}):
                    request = httpx.Request("GET", target, headers=headers)
                    reply = transport.handle_request(request)
                    assert (reply.status_code, reply.read()) == (200, models), "the gateway's answer is returned"
                    sent = listed.requests[-1]
                    assert str(sent.url) == target
                    assert sent.headers.get("Authorization") == headers.get("Authorization")
                    for name in (SEAL_HEADER, MODEL_HEADER, CACHE_HINTS_HEADER, ENCLAVE_URL_HEADER):
                        assert name not in sent.headers, "nothing is sealed, so no replica is named"
                    assert {name: sent.headers[name] for name in attestation_headers()} == attestation_headers(), (
                        "it carries the SDK's name and version, in place of a caller's"
                    )
                    assert request.headers.get("Tinfoil-SDK") == headers.get("Tinfoil-SDK"), (
                        "the caller's request is not changed"
                    )
        assert len(listed.requests) == 8
        assert gateway.picks == [], "the gateway is asked for no replica"

        for method, target in (
            ("GET", "https://gateway.example/v1/models/some-model"),
            ("GET", "https://gateway.example/v1/modelsets"),
            ("POST", "https://gateway.example/v1/models"),
        ):
            request = httpx.Request(method, target, headers={MODEL_HEADER: MODEL})
            assert gateway.transport.handle_request(request).status_code == 204
        assert len(listed.requests) == 8, "any other request goes to a replica"
        assert gateway.sent == ["first"] * 3

        for body in (b"a body", iter([b"a body"])):
            carrying = httpx.Request("GET", targets[0], headers={MODEL_HEADER: MODEL}, content=body)
            assert gateway.transport.handle_request(carrying).status_code == 204
        assert len(listed.requests) == 8, "a request for the model list that carries a body is not sent as it is"
        assert gateway.sent == ["first"] * 5, "it goes to a replica as any other request, so its body is sealed"
        empty = httpx.Request("GET", targets[0], content=b"")
        assert gateway.transport.handle_request(empty).read() == models, "an empty body is no body"

        upgrade = httpx.Request("GET", targets[0], headers={"Upgrade": "websocket"})
        with pytest.raises(ConfigurationError, match="WebSocket"):
            gateway.transport.handle_request(upgrade)
        gateway.transport.close()
        with pytest.raises(ConfigurationError, match=CLIENT_CLOSED):
            gateway.transport.handle_request(httpx.Request("GET", targets[0]))

    def test_keeps_a_bounded_number_of_replicas(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(_gateway, "MAX_REPLICAS", 2)
        gateway = SelectingGateway(monkeypatch, "a", "a", "b", "c", "a", "d")
        one, two, three, four, five = (f"v=1; p={n}" for n in range(5))
        assert gateway.request(hints=one) == "a"
        assert gateway.request(hints=two) == "a"
        assert gateway.request(hints=three) == "b"
        assert gateway.closed == []

        assert gateway.request(hints=four) == "c"
        assert gateway.closed == ["a"], "the replica used least recently is given up, and its connections closed"
        assert [v.host for v in gateway.transport.replicas()] == ["b", "c"]
        assert gateway.remembered() == {(MODEL, three): "b", (MODEL, four): "c"}, (
            "it is given up with every entry that names it"
        )

        assert gateway.request(hints=one) == "a"
        assert len(gateway.picks) == 5, "a request whose replica was given up asks the gateway again"
        assert gateway.verifications["a"] == 2, "and a replica that was given up is verified again"
        assert gateway.closed == ["a", "b"]

        assert gateway.request(hints=four) == "c"
        assert gateway.request(hints=five) == "d"
        assert gateway.closed == ["a", "b", "a"], "a replica that was used since stays, and the other is given up"
        assert gateway.request(hints=three) == "d"
        assert gateway.closed == ["a", "b", "a"], "a replica that is already kept takes no other's place"
        assert len(gateway.picks) == 7

    def test_the_replicas_kept_do_not_grow_past_the_bound(self, monkeypatch: pytest.MonkeyPatch) -> None:
        bound = 4
        monkeypatch.setattr(_gateway, "MAX_REPLICAS", bound)
        labels = [f"replica-{n}" for n in range(20)]
        gateway = SelectingGateway(monkeypatch, *labels)
        for n, label in enumerate(labels):
            assert gateway.request(hints=f"v=1; p={n}") == label
            assert len(gateway.transport._shared.enclaves) <= bound
        assert [v.host for v in gateway.transport.replicas()] == labels[-bound:]
        assert gateway.closed == labels[:-bound]

        failing = SelectingGateway(monkeypatch, *labels)
        failing.broken = set(labels)
        asked = len(labels) // MAX_PICK_ATTEMPTS * MAX_PICK_ATTEMPTS
        for _ in range(asked // MAX_PICK_ATTEMPTS):
            with pytest.raises(AttestationError, match="replica does not verify"):
                failing.transport.handle_request(failing.files("Bearer one"))
            assert len(failing.transport._shared.enclaves) <= bound
        reported = failing.transport.replicas()
        assert [v.host for v in reported] == labels[asked - bound : asked], (
            "replicas that failed verification are kept within the same bound"
        )
        assert all(v.current is None and isinstance(v.last_attempt[1], AttestationError) for v in reported)
        assert failing.closed == labels[: asked - bound], "and given up when they were used least recently"

    def test_a_redirect_to_a_replica_that_fails_verification_is_not_remembered(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        gateway = SelectingGateway(monkeypatch, "first")
        gateway.broken = {"bogus"}
        gateway.reply = lambda label: seal_mismatch("bogus") if label == "first" else None
        with pytest.raises(AttestationError, match="following gateway route to enclave bogus"):
            gateway.transport.handle_request(gateway.files("Bearer one"))
        assert gateway.sent == ["first"], "nothing is sent to the replica that failed verification"
        assert gateway.remembered() == {(MODEL, ""): "first"}
        assert {v.host: v.current is not None for v in gateway.transport.replicas()} == {
            "bogus": False,
            "first": True,
        }, "the replica that failed is reported, and takes no remembered replica's place"

    def test_keeps_no_credential(self, monkeypatch: pytest.MonkeyPatch) -> None:
        gateway = SelectingGateway(monkeypatch, "first")
        gateway.reply = lambda label: seal_mismatch("second") if label == "first" else None
        for authorization, hints in (("Bearer one", "v=1; p=one; n=1"), ("Bearer two", "v=1; p=two; n=1")):
            assert gateway.request(authorization, hints) == "second"
        gateway.transport.ensure_verified(MODEL)
        assert [pick.authorization for pick in gateway.picks] == ["Bearer one", "Bearer two", ""], (
            "the header is sent on its own request for a replica"
        )
        kept = list(kept_text(gateway.transport))
        assert "v=1; p=one" in kept, "the client's whole state is looked through"
        for text in kept:
            assert b"Bearer" not in (text if isinstance(text, bytes) else text.encode()), (
                "and no credential is kept after the request that carried it"
            )

    def test_one_label_named_with_two_entries_is_tried_under_each(self, monkeypatch: pytest.MonkeyPatch) -> None:
        first, second = "tinfoil-inference/first", "tinfoil-inference/second"
        unpinned = httpx.Request(
            "GET", "https://gateway.example/v1/files", headers={MODEL_HEADER: "unpinned", "Authorization": "Bearer one"}
        )

        gateway = SelectingGateway(monkeypatch, "label")
        gateway.entries = [{PROJECT_HEADER: first}, {PROJECT_HEADER: second}]
        gateway.broken = {("label", first)}
        assert gateway.transport.handle_request(unpinned).status_code == 204
        assert gateway.verified == [("label", first), ("label", second)], "each answer is tried under its own entry"
        assert gateway.picks[1].exclude == ("label",)
        assert [(v.host, v.reference, v.current is not None) for v in gateway.transport.replicas()] == [
            ("label", first, False),
            ("label", second, True),
        ]

    @pytest.mark.parametrize(("status", "headers", "body"), REFUSALS, ids=REFUSAL_IDS)
    @pytest.mark.asyncio
    async def test_the_gateways_refusal_to_select_a_replica_answers_the_request(
        self, monkeypatch: pytest.MonkeyPatch, status: int, headers: dict[str, str], body: bytes
    ) -> None:
        gateway = SelectingGateway(monkeypatch, "first")
        gateway.refuse = lambda _: response(status, body, headers)

        def chat_request() -> httpx.Request:
            return httpx.Request(
                "POST",
                "https://gateway.example/v1/chat/completions",
                headers={"Content-Type": "application/json", "Authorization": "Bearer one"},
                content=SPEC_BODY,
            )

        assert_is_refusal(gateway.transport.handle_request(chat_request()), status, headers, body)
        assert_is_refusal(await gateway.async_transport.handle_async_request(chat_request()), status, headers, body)
        assert [(pick.model, pick.authorization, pick.exclude) for pick in gateway.picks] == [
            (MODEL, "Bearer one", ())
        ] * 2, "each request asks the gateway once"
        assert gateway.verifications == {}, "nothing is verified"
        assert gateway.sent == [], "and nothing is sealed or sent to a replica"
        assert gateway.transport.replicas() == [] == gateway.async_transport.replicas()

        gateway.refuse = lambda _: None
        assert gateway.request("Bearer one") == "first", "a refusal is not kept: the next request asks again"

    @pytest.mark.asyncio
    async def test_a_refusal_fails_a_verification_that_no_request_started(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        gateway = SelectingGateway(monkeypatch, "first")
        gateway.refuse = lambda _: response(404, b'{"error":{"message":"model not found"}}')
        unserved = 'model "test-model" is not served by the gateway'
        with pytest.raises(ConfigurationError, match=unserved):
            gateway.transport.ensure_verified(MODEL)
        with pytest.raises(ConfigurationError, match=unserved):
            gateway.transport.reverify(MODEL)
        with pytest.raises(ConfigurationError, match=unserved):
            await gateway.async_transport.ensure_verified(MODEL)
        with pytest.raises(ConfigurationError, match=unserved):
            await gateway.async_transport.reverify(MODEL)

        def refusing(status: int) -> Callable[[Pick], httpx.Response]:
            return lambda _: response(status, headers={"Retry-After": "7"})

        for status in (401, 500, 503):
            gateway.refuse = refusing(status)
            refused = f'gateway refused to select a replica of model "test-model": {status}'
            with pytest.raises(NetworkError, match=refused):
                gateway.transport.ensure_verified(MODEL)
            with pytest.raises(NetworkError, match=refused):
                await gateway.async_transport.ensure_verified(MODEL)
        assert gateway.verifications == {}
        assert all(pick == Pick(MODEL, "", "", ()) for pick in gateway.picks)

    @pytest.mark.parametrize(("status", "headers", "body"), REFUSALS, ids=REFUSAL_IDS)
    @pytest.mark.asyncio
    async def test_a_refusal_does_not_replace_a_replicas_failed_verification(
        self, monkeypatch: pytest.MonkeyPatch, status: int, headers: dict[str, str], body: bytes
    ) -> None:
        """The gateway refuses to select another replica once the request excludes the one that failed."""
        gateway = SelectingGateway(monkeypatch, "bad")
        gateway.broken = {"bad"}
        gateway.refuse = lambda pick: response(status, body, headers) if pick.exclude else None
        with pytest.raises(AttestationError, match="replica does not verify"):
            gateway.transport.handle_request(gateway.files("Bearer one"))
        with pytest.raises(AttestationError, match="replica does not verify"):
            await gateway.async_transport.handle_async_request(gateway.files("Bearer one"))
        with pytest.raises(AttestationError, match="replica does not verify"):
            gateway.transport.ensure_verified(MODEL)
        with pytest.raises(AttestationError, match="replica does not verify"):
            await gateway.async_transport.ensure_verified(MODEL)
        assert [pick.exclude for pick in gateway.picks] == [(), ("bad",)] * 4, "the gateway is asked once more"
        assert gateway.sent == [], "nothing is sent to the replica that failed verification"
        [reported] = gateway.transport.replicas()
        assert (reported.host, reported.current) == ("bad", None)
        assert isinstance(reported.last_attempt[1], AttestationError)

    @pytest.mark.parametrize(
        "request_of",
        [
            lambda: httpx.Request("GET", "https://gateway.example/v1/files", headers={"Authorization": "Bearer one"}),
            lambda: httpx.Request("POST", "https://gateway.example/v1/chat/completions", json={"messages": []}),
            lambda: httpx.Request("POST", "https://gateway.example/v1/chat/completions", json={"model": ""}),
            lambda: httpx.Request("POST", "https://gateway.example/v1/chat/completions", json={"model": 7}),
            lambda: httpx.Request("POST", "https://gateway.example/v1/chat/completions", json=["test-model"]),
            lambda: httpx.Request("GET", "https://gateway.example/v1/files", headers={MODEL_HEADER: " "}),
        ],
        ids=[
            "no body and no header",
            "a body without a model",
            "an empty model",
            "a model that is not a string",
            "a body that is not an object",
            "a blank header",
        ],
    )
    @pytest.mark.asyncio
    async def test_a_request_that_names_no_model_reaches_no_gateway(
        self, monkeypatch: pytest.MonkeyPatch, request_of: Callable[[], httpx.Request]
    ) -> None:
        gateway = SelectingGateway(monkeypatch, "first")
        with pytest.raises(ConfigurationError, match="request names no model"):
            gateway.transport.handle_request(request_of())
        with pytest.raises(ConfigurationError, match="request names no model"):
            await gateway.async_transport.handle_async_request(request_of())
        with pytest.raises(ConfigurationError, match="request names no model"):
            gateway.transport.ensure_verified("")
        with pytest.raises(ConfigurationError, match="request names no model"):
            await gateway.async_transport.ensure_verified("")
        assert gateway.picks == [], "the gateway receives nothing"
        assert gateway.sent == []

    def test_a_catalog_keeps_the_gateway_from_being_asked(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(_fetch, "_TRANSPORT", httpx.MockTransport(lambda _: pytest.fail("the gateway was asked")))
        sent: list[tuple[str, str]] = []

        def connect(host: str) -> httpx.BaseTransport:
            def handler(request: httpx.Request) -> httpx.Response:
                sent.append((request.headers.get("Authorization", ""), request.headers[SEAL_HEADER]))
                moved = request.headers.get(CACHE_HINTS_HEADER, "").startswith("v=1; p=moved")
                return seal_mismatch("c.example") if moved and host != "c.example" else response(204)

            return httpx.MockTransport(handler)

        hosts = ("a.example", "b.example", "c.example")
        seal = seal_transport(connect, catalog_entries=catalog(hosts))

        def get(authorization: str, hints: str) -> None:
            headers = {MODEL_HEADER: MODEL, CACHE_HINTS_HEADER: hints, "Authorization": authorization}
            seal.handle_request(httpx.Request("GET", "https://gateway.example/v1/files", headers=headers))

        for authorization in ("Bearer one", "Bearer two", ""):
            get(authorization, "v=1; p=a; n=1")
        taken = sent[0][1]
        assert taken in hosts
        assert sent == [("Bearer one", taken), ("Bearer two", taken), ("", taken)], (
            "a request that no replica is remembered for takes a host of the entry, which every credential then uses"
        )
        seal.ensure_verified(MODEL)

        sent.clear()
        get("Bearer one", "v=1; p=moved; n=1")
        assert sent[-1][1] == "c.example"
        moved = len(sent)
        get("Bearer one", "v=1; p=moved; n=2")
        get("Bearer one", "v=1; p=a; n=2")
        assert [host for _, host in sent[moved:]] == ["c.example", taken], (
            "a seal redirect replaces the replica that is remembered for the request, and for no other"
        )

        sent.clear()
        requests = 32  # enough for a random choice to reach more than one host
        for n in range(requests):
            get("", f"v=1; p=spread-{n}; n=1")
        assert len({host for _, host in sent}) > 1, "requests that no replica is remembered for spread over the hosts"

    def test_a_sealed_request_carries_no_expect_header(self, monkeypatch: pytest.MonkeyPatch) -> None:
        seen: list[httpx.Headers] = []
        gateway = SelectingGateway(monkeypatch, "first")
        gateway.reply = lambda label: seal_mismatch("second") if label == "first" else None

        def record(request: httpx.Request) -> httpx.Response:
            seen.append(request.headers)
            return gateway.reply(request.headers[SEAL_HEADER]) or response(204)

        monkeypatch.setattr(gateway, "answer", lambda _: httpx.MockTransport(record))
        request = httpx.Request(
            "POST",
            "https://gateway.example/v1/chat/completions",
            headers={"Content-Type": "application/json"},
            content=SPEC_BODY,
        )
        assert gateway.transport.handle_request(request).status_code == 204
        assert [headers[SEAL_HEADER] for headers in seen] == ["first", "second"]
        for headers in seen:
            assert "Expect" not in headers, "the client asks for no leave to send its body"


class TestFetchReplica:
    NONCE = b"n" * NONCE_SIZE
    KEY = "Bearer key"
    HINTS = "v=1; p=2887dac03c29918ecc3f73d87cbdcb32; n=36"
    LABEL = "0123456789abcdef0123456789abcdef"

    def test_asks_the_gateway_and_reads_its_answer(self, monkeypatch: pytest.MonkeyPatch) -> None:
        answer = {SEAL_HEADER: self.LABEL, PROJECT_HEADER: "tinfoil-inference/m"}
        recorder = Recorder(lambda _: response(200, b"document", answer))
        monkeypatch.setattr(_fetch, "_TRANSPORT", recorder.transport)
        label, entry, document = selected(
            fetch_replica(
                "https://gateway.example/mount/", "m", self.KEY, self.HINTS, self.NONCE, ["a", "b.example:8443"]
            )
        )
        asked = recorder.requests[-1]
        root = "https://gateway.example/mount/replica-attestation?nonce=" + self.NONCE.hex()
        assert str(asked.url) == root + "&exclude=a,b.example%3A8443"
        assert (asked.headers[MODEL_HEADER], asked.headers["Authorization"], asked.headers[CACHE_HINTS_HEADER]) == (
            "m",
            "Bearer key",
            self.HINTS,
        )
        for name, value in attestation_headers().items():
            assert asked.headers[name] == value
        assert label == self.LABEL
        assert entry == CatalogEntry(project="tinfoil-inference/m", hosts=(self.LABEL,))
        assert document == b"document"

        recorder.handler = lambda _: response(200, b"document", {**answer, REPO_HEADER: "tinfoilsh/m"})
        _, entry, _ = selected(fetch_replica("https://gateway.example", "m", "", "", self.NONCE, []))
        asked = recorder.requests[-1]
        assert str(asked.url) == "https://gateway.example/replica-attestation?nonce=" + self.NONCE.hex()
        assert "Authorization" not in asked.headers, "no credential is invented for a caller without one"
        assert CACHE_HINTS_HEADER not in asked.headers
        assert entry == CatalogEntry("tinfoilsh/m", (self.LABEL,), "tinfoil-inference/m")

    @pytest.mark.parametrize(
        ("answer", "message"),
        [
            (httpx.Response(200, content=b"document"), "named 0 replicas"),
            (httpx.Response(200, headers=[(SEAL_HEADER, "a"), (SEAL_HEADER, "b")], content=b"document"), "named 2"),
            (httpx.Response(200, headers={SEAL_HEADER: "a/b"}, content=b"document"), "invalid label"),
            (httpx.Response(200, headers={SEAL_HEADER: "https://a.example"}, content=b"document"), "invalid label"),
            (httpx.Response(304, headers={SEAL_HEADER: "a"}), "304"),
            (httpx.Response(600, headers={SEAL_HEADER: "a"}), "600"),
        ],
        ids=["no label", "two labels", "a path", "a URL", "a status that redirects nowhere", "an unknown status"],
    )
    def test_refuses_an_answer_that_names_no_replica(
        self, monkeypatch: pytest.MonkeyPatch, answer: httpx.Response, message: str
    ) -> None:
        monkeypatch.setattr(_fetch, "_TRANSPORT", httpx.MockTransport(lambda _: answer))
        with pytest.raises(NetworkError, match=message):
            fetch_replica("https://gateway.example/", "m", self.KEY, "", self.NONCE, [])

    @pytest.mark.parametrize(("status", "headers", "body"), REFUSALS, ids=REFUSAL_IDS)
    @pytest.mark.asyncio
    async def test_an_error_status_is_the_gateways_refusal(
        self, monkeypatch: pytest.MonkeyPatch, status: int, headers: dict[str, str], body: bytes
    ) -> None:
        """The refusal is returned as it is, a label that it carries included, for the caller to pass on."""
        refuse = httpx.MockTransport(lambda _: response(status, body, {**headers, SEAL_HEADER: self.LABEL}))
        monkeypatch.setattr(_fetch, "_TRANSPORT", refuse)
        monkeypatch.setattr(_fetch, "_ASYNC_TRANSPORT", refuse)
        assert_is_refusal(
            fetch_replica("https://gateway.example/", "m", self.KEY, "", self.NONCE, []), status, headers, body
        )
        assert_is_refusal(
            await fetch_replica_async("https://gateway.example/", "m", self.KEY, "", self.NONCE, []),
            status,
            headers,
            body,
        )

    def test_a_refusal_is_read_within_the_bounds_of_the_fetch(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(_gateway, "MAX_DOCUMENT_BYTES", 8)
        monkeypatch.setattr(_fetch, "_TRANSPORT", httpx.MockTransport(lambda _: response(503, b"x" * 9)))
        with pytest.raises(NetworkError, match="exceeds 8 bytes"):
            fetch_replica("https://gateway.example/", "m", self.KEY, "", self.NONCE, [])

    @pytest.mark.parametrize("model", ["", " ", "\t"], ids=["empty", "a space", "a tab"])
    @pytest.mark.asyncio
    async def test_a_request_that_cannot_be_made_reaches_no_gateway(
        self, monkeypatch: pytest.MonkeyPatch, model: str
    ) -> None:
        recorder = Recorder(lambda _: pytest.fail("the gateway was asked"))
        monkeypatch.setattr(_fetch, "_TRANSPORT", recorder.transport)
        monkeypatch.setattr(_fetch, "_ASYNC_TRANSPORT", recorder.async_transport)
        with pytest.raises(ConfigurationError, match="request names no model"):
            fetch_replica("https://gateway.example/", model, self.KEY, "", self.NONCE, [])
        with pytest.raises(ConfigurationError, match="request names no model"):
            await fetch_replica_async("https://gateway.example/", model, self.KEY, "", self.NONCE, [])
        with pytest.raises(ConfigurationError, match="nonce must be 32 bytes"):
            fetch_replica("https://gateway.example/", "m", self.KEY, "", self.NONCE[:8], [])
        assert recorder.requests == []

    @pytest.mark.parametrize(
        "location",
        ["https://elsewhere.example/replica-attestation", "https://gateway.example/elsewhere", "/elsewhere"],
        ids=["another origin", "the same origin", "a relative reference"],
    )
    @pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
    @pytest.mark.asyncio
    async def test_a_redirect_is_not_followed(
        self, monkeypatch: pytest.MonkeyPatch, location: str, status: int
    ) -> None:
        """The request carries the credential, so no redirect of it is followed, wherever it leads."""

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/replica-attestation":
                return response(status, headers={"Location": location})
            return response(200, b"document", {SEAL_HEADER: self.LABEL})

        recorder = Recorder(handler)
        monkeypatch.setattr(_fetch, "_TRANSPORT", recorder.transport)
        monkeypatch.setattr(_fetch, "_ASYNC_TRANSPORT", recorder.async_transport)
        with pytest.raises(NetworkError, match=str(status)):
            fetch_replica("https://gateway.example/", "m", self.KEY, self.HINTS, self.NONCE, [])
        with pytest.raises(NetworkError, match=str(status)):
            await fetch_replica_async("https://gateway.example/", "m", self.KEY, self.HINTS, self.NONCE, [])
        sent = [str(request.url.copy_with(query=None)) for request in recorder.requests]
        assert sent == ["https://gateway.example/replica-attestation"] * 2, "nothing is sent to the redirect's target"

    @pytest.mark.asyncio
    async def test_async(self, monkeypatch: pytest.MonkeyPatch) -> None:
        answer = {SEAL_HEADER: self.LABEL, PROJECT_HEADER: "tinfoil-inference/m"}
        recorder = Recorder(lambda _: response(200, b"document", answer))
        monkeypatch.setattr(_fetch, "_ASYNC_TRANSPORT", recorder.async_transport)
        label, entry, document = selected(
            await fetch_replica_async("https://gateway.example/mount", "m", self.KEY, self.HINTS, self.NONCE, ["a"])
        )
        asked = recorder.requests[-1]
        root = "https://gateway.example/mount/replica-attestation?nonce=" + self.NONCE.hex()
        assert str(asked.url) == root + "&exclude=a"
        assert (asked.headers[MODEL_HEADER], asked.headers["Authorization"], asked.headers[CACHE_HINTS_HEADER]) == (
            "m",
            "Bearer key",
            self.HINTS,
        )
        assert (label, entry, document) == (
            self.LABEL,
            CatalogEntry(project="tinfoil-inference/m", hosts=(self.LABEL,)),
            b"document",
        )
        recorder.handler = lambda _: response(200, b"document")
        with pytest.raises(NetworkError, match="named 0 replicas"):
            await fetch_replica_async("https://gateway.example/", "m", self.KEY, "", self.NONCE, [])


def test_a_memory_key_is_the_model_and_the_hints_without_the_size() -> None:
    first, later = spec_hints("pktsuc", 174), spec_hints("pktsuc", 269)
    assert memory_key(MODEL, first) == memory_key(MODEL, later) == (MODEL, first.removesuffix("; n=174"))
    assert memory_key("another-model", first) != memory_key(MODEL, first)
    assert memory_key(MODEL, spec_hints("pktsuc", 174, c="0" * 32)) != memory_key(MODEL, first)
    assert memory_key(MODEL, "") == (MODEL, ""), "a request without hints is remembered by its model alone"
    assert memory_key(MODEL, "v=1; p=a") == (MODEL, "v=1; p=a"), "hints without a size are the key as they are"
    assert memory_key(MODEL, "v=1; n=1; p=a; n=2") == (MODEL, "v=1; n=1; p=a"), "only the last member is cut"


EARLY_BODY_BYTES = 4 << 20
EARLY_SOCKET_BUFFER_BYTES = 64 << 10
"""The size of each socket buffer of the early redirect test, far under the body's, so that the body can't be handed
to the kernel whole while the gateway doesn't read it."""
EARLY_LINGER = 0.1
"""How long the gateway of the early redirect test keeps a connection that it gave up before it closes it."""
EARLY_TIMEOUT = {"connect": 5.0, "read": 5.0, "write": 5.0, "pool": 5.0}


class EarlyRedirectingGateway:
    """A loopback gateway that answers a seal mismatch as soon as it has read the request's headers and gives the
    connection up without reading the body, as a gateway does: it stops sending, and closes a moment later. A
    request sealed to any other replica is read whole and answered with 204."""

    def __init__(self) -> None:
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, EARLY_SOCKET_BUFFER_BYTES)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen()
        self.port = self.listener.getsockname()[1]
        self.heads: list[httpx.Headers] = []
        self.received: list[int] = []
        """The body bytes read from each connection."""
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self) -> None:
        while True:
            try:
                connection, _ = self.listener.accept()
            except OSError:
                return
            with connection:
                data = b""
                while b"\r\n\r\n" not in data:
                    data += connection.recv(EARLY_SOCKET_BUFFER_BYTES)
                head, _, body = data.partition(b"\r\n\r\n")
                fields = [line.partition(": ") for line in head.decode().split("\r\n")[1:]]
                headers = httpx.Headers([(name, value) for name, _, value in fields])
                self.heads.append(headers)
                if headers[SEAL_HEADER] == INITIAL:
                    reply = f"HTTP/1.1 412 Precondition Failed\r\nConnection: close\r\n{SEAL_HEADER}: next.example\r\n"
                    connection.sendall(reply.encode() + b"Content-Length: 0\r\n\r\n")
                    connection.shutdown(socket.SHUT_WR)
                    self.received.append(len(body))
                    time.sleep(EARLY_LINGER)
                    continue
                while len(body) < int(headers["Content-Length"]):
                    body += connection.recv(EARLY_SOCKET_BUFFER_BYTES)
                self.received.append(len(body))
                connection.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")

    def close(self) -> None:
        # Closing a listening socket does not wake a thread that waits in accept; shutting it down does.
        self.listener.shutdown(socket.SHUT_RDWR)
        self.listener.close()
        self.thread.join(5)


class ToLoopback(httpx.BaseTransport):
    """Sends each request to a loopback port over a real connection whose send buffer is small."""

    def __init__(self, port: int) -> None:
        self.port = port
        options = [(socket.SOL_SOCKET, socket.SO_SNDBUF, EARLY_SOCKET_BUFFER_BYTES)]
        self.inner = httpx.HTTPTransport(socket_options=options)

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        url = request.url.copy_with(scheme="http", host="127.0.0.1", port=self.port)
        return self.inner.handle_request(
            httpx.Request(
                request.method, url, headers=request.headers, stream=request.stream, extensions=request.extensions
            )
        )

    def close(self) -> None:
        self.inner.close()


@pytest.mark.skipif(
    sys.platform != "linux",
    reason="whether a response that arrived before the peer reset the connection can still be read is the "
    "platform's TCP behavior, which this test relies on as Linux has it",
)
def test_a_seal_redirect_that_arrives_while_the_body_is_sent() -> None:
    """A gateway answers a seal mismatch from the request's headers and gives the connection up, so the 412 reaches
    the client while it still sends the body. ``httpx`` reads no response before it has sent the request or failed
    to: the send fails once the gateway closes, the 412 that had arrived is read then, and the redirect is followed
    as one that arrives after the body."""
    gateway = EarlyRedirectingGateway()
    seal = seal_transport(lambda _: ToLoopback(gateway.port))
    request = httpx.Request(
        "POST",
        "https://gateway.example/v1/audio/transcriptions",
        headers={"Content-Type": "application/octet-stream", MODEL_HEADER: MODEL},
        content=b"x" * EARLY_BODY_BYTES,
        extensions={"timeout": EARLY_TIMEOUT},
    )
    try:
        reply = seal.handle_request(request)
        assert reply.status_code == 204
        reply.close()
    finally:
        seal.close()
        gateway.close()
    assert [head[SEAL_HEADER] for head in gateway.heads] == [INITIAL, "next.example"]
    given_up, whole = gateway.received
    assert whole == EARLY_BODY_BYTES, "the replica that the gateway named receives the whole body"
    assert given_up < EARLY_BODY_BYTES, "the first body is given up, not sent to its end"
    for head in gateway.heads:
        assert "Expect" not in head, "the client asks for no leave to send its body"


def test_replicas_without_network() -> None:
    entries: Catalog = {
        "pinned": CatalogEntry(project="tinfoil-inference/pinned", hosts=("a.example",)),
        "unpinned": CatalogEntry("tinfoilsh/unpinned", ("b.example",)),
        "project": CatalogEntry(project="tinfoil-inference/project", hosts=("c.example",)),
    }
    seal = GatewayTransport(
        base_url="https://gateway.example/",
        catalog=lambda: entries,
        model_pins={"pinned": ModelPin(project="tinfoil-inference/pinned@v1")},
        user_cache_secret="test-secret",
    )
    assert seal.replicas() == []
    with pytest.raises(ConfigurationError, match="is not pinned"):
        seal.ensure_verified("unpinned")


def test_a_closed_transport_asks_the_gateway_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_fetch, "_TRANSPORT", httpx.MockTransport(lambda _: pytest.fail("a closed transport asked")))
    seal = GatewayTransport(model_pins=PINS, base_url="https://gateway.example/")
    seal.close()
    with pytest.raises(ConfigurationError, match=CLIENT_CLOSED):
        seal.ensure_verified(MODEL)
    with pytest.raises(ConfigurationError, match=CLIENT_CLOSED):
        seal.handle_request(httpx.Request("GET", "https://gateway.example/v1/files", headers={MODEL_HEADER: MODEL}))


@pytest.mark.asyncio
async def test_async_gateway_transport() -> None:
    bodies: list[bytes] = []

    class AsyncFakeKeyed:
        def __init__(self, host: str) -> None:
            self.host = host
            self.verified = report_of(verification(host))

        def last_verification_attempt(self) -> VerificationAttempt:
            return (self.verified, None)

        def current_verification(self) -> VerificationReport | None:
            return self.verified

        async def ensure_verified(self) -> VerificationReport:
            return self.verified

        async def ensure_verified_with(self, document: bytes, nonce: bytes) -> VerificationReport:
            return self.verified

        async def reverify(self) -> VerificationReport:
            return self.verified

    class AsyncFakeChain(httpx.AsyncBaseTransport):
        def __init__(self, host: str) -> None:
            self.host = host

        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            bodies.append(await request.aread())
            if self.host == INITIAL:
                return seal_mismatch("next.example")
            return response(204)

    def build(replica: _Replica) -> AsyncReplicaTransport:
        return AsyncReplicaTransport(AsyncFakeKeyed(replica.host), AsyncFakeChain(replica.host))

    seal = AsyncGatewayTransport(
        base_url="https://gateway.example/",
        catalog=catalog,
        model_pins=PINS,
        user_cache_secret="test-secret",
        _build=build,
    )
    request = httpx.Request(
        "POST",
        "https://gateway.example/v1/chat/completions",
        headers={"Content-Type": "application/json", "Authorization": "Bearer test-api-key"},
        content=SPEC_BODY,
    )
    assert (await seal.handle_async_request(request)).status_code == 204
    assert len(bodies) == 2
    assert bodies[0] == bodies[1]
    assert json.loads(bodies[0]) == {**json.loads(SPEC_BODY), **SPEC_MEMBERS}
    assert facts_of(await seal.ensure_verified(MODEL)).code_tag == INITIAL
    assert [v.host for v in seal.replicas()] == [INITIAL, "next.example"]
    await seal.aclose()
    with pytest.raises(ConfigurationError, match="closed"):
        await seal.ensure_verified(MODEL)
    assert replace(_Replica("a", "r", "m"), host="b") == _Replica("b", "r", "m")


@pytest.mark.asyncio
async def test_async_gateway_selects(monkeypatch: pytest.MonkeyPatch) -> None:
    gateway = SelectingGateway(monkeypatch, "bad", "first", "second")
    gateway.broken = {"bad"}
    hints = "v=1; p=a; n=1"
    assert await gateway.request_async("Bearer one", hints) == "first"
    assert gateway.picks == [Pick(MODEL, "Bearer one", hints, ()), Pick(MODEL, "Bearer one", hints, ("bad",))]
    assert gateway.verifications == {"bad": 1, "first": 1}
    assert gateway.sent == ["first"], "nothing is sent to the replica that failed verification"
    assert await gateway.request_async("Bearer two", "v=1; p=a; n=2") == "first"
    assert len(gateway.picks) == 2, "a request whose hints differ only in the size asks for no other replica"

    gateway.reply = lambda label: seal_mismatch("moved") if label == "first" else None
    assert await gateway.request_async("Bearer one", hints) == "moved"
    gateway.reply = lambda _: None
    assert await gateway.request_async("Bearer one", hints) == "moved", "a redirect replaces the remembered replica"
    assert len(gateway.picks) == 2
    assert {key: replica.host for key, replica in gateway.async_transport._shared.memory.items()} == {
        (MODEL, "v=1; p=a"): "moved"
    }

    assert facts_of(await gateway.async_transport.ensure_verified(MODEL)).code_tag == "second"
    assert gateway.picks[2] == Pick(MODEL, "", "", ()), "a verification that no request started has no credential"
    gateway.broken = {"second"}
    gateway.answers = ["first"]
    assert facts_of(await gateway.async_transport.reverify(MODEL)).code_tag == "first", (
        "a replica that loses its verification is given up for another"
    )

    models = b'{"object":"list","data":[]}'
    listed = Recorder(lambda _: response(200, models))
    monkeypatch.setattr(_gateway, "_ASYNC_MODELS_TRANSPORT", listed.async_transport)
    asks = len(gateway.picks)
    listing = httpx.Request("GET", "https://gateway.example/v1/models", headers={"Authorization": "Bearer one"})
    reply = await gateway.async_transport.handle_async_request(listing)
    assert (reply.status_code, await reply.aread()) == (200, models)
    assert listed.requests[0].headers["Authorization"] == "Bearer one"
    assert SEAL_HEADER not in listed.requests[0].headers
    assert {name: listed.requests[0].headers[name] for name in attestation_headers()} == attestation_headers()
    assert len(gateway.picks) == asks, "the gateway is asked for no replica"

    async def streamed() -> AsyncIterator[bytes]:
        yield b"a body"

    sealed = len(gateway.sent)
    for body in (b"a body", streamed()):
        carrying = httpx.Request(
            "GET",
            "https://gateway.example/v1/models",
            headers={MODEL_HEADER: MODEL, "Authorization": "Bearer one"},
            content=body,
        )
        assert (await gateway.async_transport.handle_async_request(carrying)).status_code == 204
    assert len(listed.requests) == 1, "a request for the model list that carries a body is not sent as it is"
    assert len(gateway.sent) == sealed + 2, "it goes to a replica as any other request"

    await gateway.async_transport.aclose()
    with pytest.raises(ConfigurationError, match=CLIENT_CLOSED):
        await gateway.async_transport.handle_async_request(gateway.files())

    concurrent = SelectingGateway(monkeypatch, "first")
    answered = await asyncio.gather(*(concurrent.request_async("Bearer one") for _ in range(4)))
    assert answered == ["first"] * 4
    assert concurrent.verifications == {"first": 1}, "concurrent first requests share one verification"


@pytest.mark.asyncio
async def test_async_gateway_replaces_a_remembered_replica_that_no_longer_verifies(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    gateway = SelectingGateway(monkeypatch, "first", "second")
    gateway.lifetime = timedelta(seconds=0.2)
    assert await gateway.request_async(hints="v=1; p=a; n=1") == "first"
    gateway.broken = {"first"}
    gateway.lifetime = timedelta(hours=1)
    await asyncio.sleep(0.25)
    assert await gateway.request_async(hints="v=1; p=a; n=2") == "second", (
        "a replica whose verification ran out and fails is forgotten, and a new one asked for"
    )
    assert await gateway.request_async(hints="v=1; p=a; n=3") == "second"
    assert len(gateway.picks) == 2
    assert facts_of(await gateway.async_transport.ensure_verified(MODEL)).code_tag == "second"
    gateway.broken = {"first", "second"}
    gateway.answers = ["third"]
    assert facts_of(await gateway.async_transport.reverify(MODEL)).code_tag == "third"
    assert gateway.verifications == {"first": 3, "second": 3, "third": 2}, "a replica given up is not tried once more"


@pytest.mark.asyncio
async def test_async_gateway_keeps_a_bounded_number_of_replicas(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_gateway, "MAX_REPLICAS", 2)
    gateway = SelectingGateway(monkeypatch, "bad", "a", "b", "c", "a")
    gateway.broken = {"bad"}
    one, two, three, four, five = (f"v=1; p={n}" for n in range(5))
    memory = gateway.async_transport._shared.memory
    assert await gateway.request_async(hints=one) == "a"
    assert {v.host: v.current is not None for v in gateway.async_transport.replicas()} == {"a": True, "bad": False}, (
        "a replica that failed verification is reported, within the same bound"
    )
    assert gateway.closed == []
    assert await gateway.request_async(hints=two) == "b"
    assert gateway.closed == ["bad"], "and is given up when it is the one used least recently"
    assert await gateway.request_async(hints=one) == "a"
    assert await gateway.request_async(hints=three) == "c"
    assert gateway.closed == ["bad", "b"], "the replica used least recently is given up, and its connections closed"
    assert {key: replica.host for key, replica in memory.items()} == {(MODEL, one): "a", (MODEL, three): "c"}, (
        "with the entry that names it"
    )
    assert [v.host for v in gateway.async_transport.replicas()] == ["a", "c"]
    assert await gateway.request_async(hints=two) == "a"
    assert gateway.verifications["a"] == 1, "a replica that is kept is not verified again"
    assert await gateway.request_async(hints=four) == "a"
    assert await gateway.request_async(hints=five) == "a"
    assert len(gateway.async_transport._shared.enclaves) == 2


def test_a_catalog_client_keeps_a_bounded_number_of_replicas(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_gateway, "MAX_REPLICAS", 2)
    hosts = ("a.example", "b.example", "c.example")
    verified: list[str] = []
    closed: list[str] = []

    def connect(host: str) -> httpx.BaseTransport:
        class Connections(httpx.MockTransport):
            def handle_request(self, request: httpx.Request) -> httpx.Response:
                return unread(super().handle_request(request))

            def close(self) -> None:
                closed.append(host)

        verified.append(host)
        return Connections(fixed_response(204))

    entries = {f"model-{host}": CatalogEntry(project="tinfoil-inference/test", hosts=(host,)) for host in hosts}
    seal = seal_transport(connect, catalog_entries=entries)

    def request(host: str) -> None:
        """Sends a request for the model that ``host`` alone serves."""
        headers = {MODEL_HEADER: f"model-{host}"}
        seal.handle_request(httpx.Request("GET", "https://gateway.example/v1/files", headers=headers)).close()

    for host in hosts:
        request(host)
    assert closed == ["a.example"], "the replica used least recently is given up"
    assert [v.host for v in seal.replicas()] == ["b.example", "c.example"]
    request("a.example")
    assert verified == [*hosts, "a.example"], "a later request for it verifies it again"
    assert closed == ["a.example", "b.example"]

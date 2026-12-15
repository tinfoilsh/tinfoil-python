"""The gateway: the catalog, the pin policy, routing headers, the cache prefix and the cache salt spliced into the
body, the bound on buffered uploads, seal redirects with their single replay and bound, replica selection and
retention, the replicas that the gateway selects, and the request for the model list."""

from __future__ import annotations

import asyncio
import base64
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

from tests.client.helpers import Recorder, facts_of, fake_enclave, report_of, response, verification
from tinfoil import _cachesecret, _ehbp, _fetch, _gateway
from tinfoil._chain import ENCLAVE_URL_HEADER, replayable
from tinfoil._errors import AttestationError, ConfigurationError, NetworkError, TinfoilError, network_error
from tinfoil._gateway import (
    CACHE_PREFIX_HEADER,
    MAX_CALLER_REPLICAS,
    MAX_CALLERS,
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
    _Caller,
    _Policy,
    _Replica,
    _Routes,
    bearer_credential,
    cache_identity,
    cache_prefix,
    cache_salt,
    fetch_catalog,
    fetch_replica,
    fetch_replica_async,
    multipart_model,
    parse_catalog,
    prefix_input,
    prepare,
    rank,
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
# The vector of the client specification. Its prompt_cache_key lets a prompt under the floor carry its prefix.
SPEC_BODY = b'{"model":"test-model","prompt_cache_key":"spec","messages":[{"role":"user","content":"hello"}]}'
SPEC_SALT = "DpKycpNLBpMrAyjpNCVBx66rSpZVwsZJPz5Ty66bBy8"
SPEC_PREFIX = "bb740d0959bbedefd64313c549e35475238b35a15920b0e05745a5e7a1895ec0"
SPEC_SECRET = "test-secret"
SPEC_AUTHORIZATION = "Bearer test-api-key"
# The client specification's access tokens of the subject test-api-key: one of the type at+jwt, and one of the type
# application/AT+JWT with other claims and another signature. Then its token of the type JWT, which is no access
# token, and the salt of that token.
SPEC_ACCESS_TOKEN = "eyJhbGciOiJFUzI1NiIsInR5cCI6ImF0K2p3dCJ9.eyJzdWIiOiJ0ZXN0LWFwaS1rZXkiLCJleHAiOjF9.c2lnbmF0dXJl"
SPEC_RENEWED_ACCESS_TOKEN = (
    "eyJhbGciOiJFUzI1NiIsInR5cCI6ImFwcGxpY2F0aW9uL0FUK0pXVCJ9."
    "eyJleHAiOjIsInN1YiI6InRlc3QtYXBpLWtleSJ9.YW5vdGhlciBzaWduYXR1cmU"
)
SPEC_JWT = "eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ0ZXN0LWFwaS1rZXkifQ.c2lnbmF0dXJl"
SPEC_JWT_SALT = "wS6mF4GzU9UiBmthT1fFGDhL0PAgBaPW2pGIs1BID9k"
CHAT_PATH = "/v1/chat/completions"
# The client specification's bounds of a cache prefix: the window that the covered fields share, and the prompt
# size from which a request without a prompt_cache_key has a prefix.
PREFIX_WINDOW_BYTES = 1024
MIN_PREFIX_PROMPT_BYTES = 4096
LONG = "x" * MIN_PREFIX_PROMPT_BYTES
"""A prompt at the floor, so that a request that carries it has a cache prefix."""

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


def prefix_input_of(text: str, path: str = CHAT_PATH) -> bytes | None:
    """The bytes that the cache prefix of a request with the body ``text`` to ``path`` is the HMAC of."""
    members = _cachesecret.scan_object(text)
    assert members is not None
    return prefix_input(path, {member.key: member for member in members}, text)


def cache_scope(
    path: str, body: str, *, secret: str = SPEC_SECRET, authorization: str = SPEC_AUTHORIZATION
) -> tuple[str, str]:
    """The cache salt, and the cache prefix or "" without one, of a request with ``body`` to ``path``."""
    headers = httpx.Headers({"Content-Type": "application/json", "Authorization": authorization})
    prepared = prepare("POST", path, headers, body.encode(), secret)
    assert prepared.body is not None
    return json.loads(prepared.body)["cache_salt"], prepared.headers.get(CACHE_PREFIX_HEADER, "")


def prefix_of(path: str, body: str) -> str:
    return cache_scope(path, body)[1]


def unpadded_base64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


ACCESS_TOKEN_HEADER = b'{"typ":"at+jwt"}'
SUBJECT_CLAIMS = b'{"sub":"test-api-key"}'
SIGNATURE = unpadded_base64url(b"signature")


def token(header: bytes = ACCESS_TOKEN_HEADER, claims: bytes = SUBJECT_CLAIMS, signature: str = SIGNATURE) -> str:
    """A token of ``header`` and ``claims`` in unpadded base64url, and of ``signature`` as it is. By default an
    access token of the subject ``test-api-key``."""
    return f"{unpadded_base64url(header)}.{unpadded_base64url(claims)}.{signature}"


def salt_under(identity: str) -> str:
    """The cache salt of ``SPEC_SECRET`` under ``identity``, derived without the client."""
    key = HKDF(
        algorithm=hashes.SHA256(), length=32, salt=identity.encode(), info=b"tinfoil/client-cache-salt/v2"
    ).derive(SPEC_SECRET.encode())
    return unpadded_base64url(key)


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
    def test_spec_vector(self) -> None:
        assert cache_salt("test-secret", "test-api-key") == SPEC_SALT
        keyed = b"\x00\x00\x00\x04spec" + b"\x00\x00\x00\x00" * 2 + b"\x00\x00\x00\x09\x00\x00\x00\x05hello"
        assert prefix_input_of(SPEC_BODY.decode()) == keyed
        assert cache_prefix("test-secret", "test-api-key", keyed) == SPEC_PREFIX

    @pytest.mark.parametrize("authorization", ["Bearer test-api-key", "bearer test-api-key", " BEARER  test-api-key "])
    def test_bearer_credential(self, authorization: str) -> None:
        assert bearer_credential(authorization) == "test-api-key"

    @pytest.mark.parametrize("authorization", ["Basic test-api-key", "Bearertest-api-key", "Bearer", ""])
    def test_other_schemes_carry_no_credential(self, authorization: str) -> None:
        assert bearer_credential(authorization) == ""

    def test_prepare_sets_routing_headers_and_the_salt(self) -> None:
        for content_type in ("application/json", "application/json; charset=utf-8"):
            headers = httpx.Headers({"Content-Type": content_type, "Authorization": "Bearer test-api-key"})
            prepared = prepare("POST", "/v1/chat/completions", headers, SPEC_BODY, "test-secret")
            assert prepared.headers[MODEL_HEADER] == MODEL
            assert prepared.headers[CACHE_PREFIX_HEADER] == SPEC_PREFIX
            assert prepared.body is not None
            fields = json.loads(prepared.body)
            assert "user_cache_secret" not in fields
            assert fields["cache_salt"] == SPEC_SALT
            assert fields["messages"] == [{"role": "user", "content": "hello"}]
            assert "Authorization" not in prepared.headers or prepared.headers["Authorization"] == "Bearer test-api-key"

    def test_prepare_preserves_number_tokens_and_caller_values(self) -> None:
        body = b'{"model":"m","seed":9007199254740993,"messages":[],"cache_salt":"old"}'
        headers = httpx.Headers(
            {"Content-Type": "application/json", MODEL_HEADER: "caller", CACHE_PREFIX_HEADER: "caller"}
        )
        prepared = prepare("POST", "/v1/chat/completions", headers, body, "s")
        assert prepared.headers[MODEL_HEADER] == "caller", "a caller-set model header is kept"
        assert CACHE_PREFIX_HEADER not in prepared.headers, "the request is not keyed: the derived prefix is absent"
        assert prepared.body is not None
        assert b'"seed":9007199254740993' in prepared.body
        assert json.loads(prepared.body)["cache_salt"] == cache_salt("s", "")
        assert prepared.body.count(b"cache_salt") == 1

    @pytest.mark.parametrize(
        ("body", "want"),
        [
            (
                b'{ "messages" : [ {"role":"user","content":"hello"} ],\n\t"seed":9007199254740993 ,"model":"m",'
                b'"user_cache_secret":"s"}',
                b'{ "messages" : [ {"role":"user","content":"hello"} ],\n\t"seed":9007199254740993 ,"model":"m",'
                b'"cache_salt":%s}',
            ),
            (
                b'{"user_cache_secret":"s" , "model":"m","cache_salt" : "old","n":1.50}',
                b'{"model":"m","cache_salt" : %s,"n":1.50}',
            ),
            (b'{ "user_cache_secret" : "s" }', b'{  "cache_salt":%s}'),
            (b'{"a":1,"user_cache_secret":"s","cache_salt":"old"}', b'{"a":1,"cache_salt":%s}'),
            (b'{"a":1, "user_cache_secret":"s"}', b'{"a":1,"cache_salt":%s}'),
            (b'{"cache_salt":"old","user_cache_secret":"s","z":[ ]}', b'{"cache_salt":%s,"z":[ ]}'),
            (b'{"model":"m","n":1e3}', b'{"model":"m","n":1e3,"cache_salt":%s}'),
        ],
        ids=[
            "odd whitespace and a large integer",
            "secret first and a salt to replace",
            "the secret alone",
            "secret then salt at the end",
            "secret last after whitespace",
            "salt then secret",
            "no secret member",
        ],
    )
    def test_prepare_splices_only_the_secret_members(self, body: bytes, want: bytes) -> None:
        """Everything the caller sent other than the two members stays byte for byte: whitespace, key order and
        number spellings included."""
        headers = httpx.Headers({"Content-Type": "application/json", "Authorization": "Bearer test-api-key"})
        prepared = prepare("POST", "/v1/chat/completions", headers, body, "s")
        salt = json.dumps(cache_salt("s", "test-api-key")).encode()
        assert prepared.body == want.replace(b"%s", salt)
        assert json.loads(prepared.body)["cache_salt"] == cache_salt("s", "test-api-key")

    def test_prepare_without_a_secret_keeps_the_callers_prefix(self) -> None:
        headers = httpx.Headers({"Content-Type": "application/json", CACHE_PREFIX_HEADER: "caller"})
        prepared = prepare("POST", "/v1/chat/completions", headers, b'{"model":"m","messages":[]}', "")
        assert prepared.headers[CACHE_PREFIX_HEADER] == "caller"
        assert prepared.headers[MODEL_HEADER] == "m"
        assert prepared.body == b'{"model":"m","messages":[]}'

    def test_prepare_per_request_secret_wins(self) -> None:
        headers = httpx.Headers({"Content-Type": "application/json", "Authorization": "Bearer test-api-key"})
        prepared = prepare(
            "POST", "/v1/chat/completions", headers, b'{"model":"m","user_cache_secret":"end-user"}', "client"
        )
        assert prepared.body is not None
        assert json.loads(prepared.body)["cache_salt"] == cache_salt("end-user", "test-api-key")
        other = prepare("POST", "/v1/chat/completions", headers, b'{"model":"m"}', "client")
        assert other.body is not None
        assert json.loads(other.body)["cache_salt"] == cache_salt("client", "test-api-key")

    @pytest.mark.parametrize(
        ("path", "body", "want_model", "want_body_unchanged"),
        [
            ("/v1/embeddings", b'{"model":"m","input":"x"}', "m", True),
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
            assert CACHE_PREFIX_HEADER not in prepared.headers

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

    def test_rank(self) -> None:
        hosts = ("a.example", "b.example", "c.example")
        ordered = rank(hosts, SPEC_PREFIX, "")
        assert sorted(ordered) == sorted(hosts)
        assert rank(hosts, SPEC_PREFIX, "") == ordered, "the rendezvous order is fixed for a prefix"
        assert rank(hosts, SPEC_PREFIX, ordered[2]) == [ordered[2], ordered[0], ordered[1]]
        assert rank(hosts, SPEC_PREFIX, "other.example") == ordered
        assert sorted(rank(hosts, "", "")) == sorted(hosts)


class TestCacheIdentity:
    """The cache salt and the cache prefix are keyed on the subject of an access token, and on any other credential
    itself."""

    @staticmethod
    def scope(credential: str) -> tuple[str, str]:
        return cache_scope(CHAT_PATH, SPEC_BODY.decode(), authorization="Bearer " + credential)

    @pytest.mark.parametrize(
        "credential",
        [SPEC_ACCESS_TOKEN, SPEC_RENEWED_ACCESS_TOKEN],
        ids=["at+jwt", "application/AT+JWT with other claims and another signature"],
    )
    def test_access_token_is_keyed_on_its_subject(self, credential: str) -> None:
        assert cache_identity(credential) == "test-api-key"
        assert self.scope(credential) == (SPEC_SALT, SPEC_PREFIX)

    def test_each_subject_has_its_own_salt_and_prefix(self) -> None:
        salt, prefix = self.scope(token(claims=b'{"sub":"another-subject"}'))
        assert salt == salt_under("another-subject")
        assert prefix not in ("", SPEC_PREFIX)

    def test_token_of_another_type_is_keyed_on_itself(self) -> None:
        salt, prefix = self.scope(SPEC_JWT)
        assert salt == SPEC_JWT_SALT
        assert prefix not in ("", SPEC_PREFIX)

    @pytest.mark.parametrize(
        "credential",
        [
            f"{unpadded_base64url(ACCESS_TOKEN_HEADER)}.{unpadded_base64url(SUBJECT_CLAIMS)}",
            token() + "." + SIGNATURE,
            token(signature=""),
            token(signature="c2ln+/"),
            token(signature="c2lnbg=="),
            token(signature="c"),
            f".{unpadded_base64url(SUBJECT_CLAIMS)}.{SIGNATURE}",
            f"{base64.urlsafe_b64encode(ACCESS_TOKEN_HEADER).decode()}.{unpadded_base64url(SUBJECT_CLAIMS)}.{SIGNATURE}",
            token(header=b"not json"),
            token(header=b'{"typ":"at+jwt","n":NaN}'),
            token(header=b'["at+jwt"]'),
            token(header=b'{"alg":"ES256"}'),
            token(header=b'{"typ":["at+jwt"]}'),
            token(header=b'{"typ":"application/application/at+jwt"}'),
            f"{unpadded_base64url(ACCESS_TOKEN_HEADER)}..{SIGNATURE}",
            token(claims=b"not json"),
            token(claims=b'"test-api-key"'),
            token(claims=b'{"exp":1}'),
            token(claims=b'{"sub":""}'),
            token(claims=b'{"sub":["test-api-key"]}'),
        ],
        ids=[
            "two parts",
            "four parts",
            "an empty signature",
            "a signature in the standard alphabet",
            "a padded signature",
            "a signature of an impossible length",
            "an empty header",
            "a padded header",
            "a header that is not JSON",
            "a header with a number that is not JSON",
            "a header that is not an object",
            "a header without a type",
            "a type that is not a string",
            "a type with the prefix twice",
            "empty claims",
            "claims that are not JSON",
            "claims that are not an object",
            "no subject",
            "an empty subject",
            "a subject that is not a string",
        ],
    )
    def test_credential_that_is_no_access_token_is_keyed_on_itself(self, credential: str) -> None:
        assert cache_identity(credential) == credential
        salt, prefix = self.scope(credential)
        assert salt == salt_under(credential)
        assert salt != SPEC_SALT
        assert prefix not in ("", SPEC_PREFIX)

    def test_subject_that_utf8_cannot_encode(self) -> None:
        """A subject that JSON spells with a lone surrogate is keyed with the replacement character in its place."""
        salt, prefix = self.scope(token(claims=b'{"sub":"a\\ud800"}'))
        assert salt == salt_under("a\ufffd")
        assert prefix not in ("", SPEC_PREFIX)


def chat(tools: str, system: str, user: str, rest: str = "") -> str:
    """A chat completions body with ``tools``, a system message, a first user message and ``rest``, further
    messages."""
    return (
        '{"model":"test-model","tools":' + tools + ',"messages":[{"role":"system","content":"' + system + '"},'
        '{"role":"user","content":"' + user + '"}' + rest + "]}"
    )


TOOL = '[{"type":"function","function":{"name":"lookup","parameters":{"type":"object"}}}]'


class TestCachePrefix:
    """A prefix covers the ``prompt_cache_key``, the tools, the system message and the first user message, as the
    model router's routing key does."""

    def test_input_vectors(self) -> None:
        keyed = prefix_input_of(SPEC_BODY.decode())
        assert keyed == lp("spec") + lp("") + lp("") + lp(lp("hello"))
        assert keyed is not None
        assert len(keyed) == 29
        tools = lp("n") + lp("1.5") + lp("name") + lp("f") + lp("strict") + lp("true")
        assert len(tools) == 43
        assert prefix_input_of(
            '{"prompt_cache_key":"k","tools":[{"strict":true,"name":"f","n":1.5}],'
            '"messages":[{"role":"system","content":"sys"}]}'
        ) == lp("k") + lp(tools) + lp(lp("sys")) + lp(""), "object members go by name, each name and scalar framed"
        numbers = prefix_input_of('{"prompt_cache_key":"k","tools":[{"n":1.50e0,"big":12345678901234567890}]}')
        assert numbers is not None
        assert lp("big") + lp("12345678901234567890") + lp("n") + lp("1.50e0") in numbers, (
            "a number is its token in the body"
        )

    @pytest.mark.parametrize(
        ("path", "body", "keyed"),
        [
            (
                CHAT_PATH,
                '{"model":"test-model","messages":[{"role":"user","content":"' + LONG + '"}]}',
                lp("") + lp("") + lp("") + lp(lp("x" * (PREFIX_WINDOW_BYTES - 4))),
            ),
            (
                "/v1/responses",
                '{"model":"test-model","instructions":"be brief","input":"' + LONG + '"}',
                lp("") + lp("") + lp(lp("be brief")) + lp(lp("x" * (PREFIX_WINDOW_BYTES - 16))),
            ),
            (
                "/v1/completions",
                '{"model":"test-model","prompt":["' + LONG + '","end"]}',
                lp("") + lp("") + lp("") + lp(lp("x" * (PREFIX_WINDOW_BYTES - 4))),
            ),
        ],
        ids=["chat", "responses", "completions"],
    )
    def test_header_is_the_hmac_of_the_input(self, path: str, body: str, keyed: bytes) -> None:
        headers = httpx.Headers({"Content-Type": "application/json", "Authorization": SPEC_AUTHORIZATION})
        prepared = prepare("POST", path, headers, body.encode(), SPEC_SECRET)
        route_key = HKDF(
            algorithm=hashes.SHA256(), length=32, salt=b"test-api-key", info=b"tinfoil/client-cache-route/v3"
        ).derive(SPEC_SECRET.encode())
        assert prepared.headers[CACHE_PREFIX_HEADER] == hmac.new(route_key, keyed, hashlib.sha256).hexdigest()
        assert prepared.headers[MODEL_HEADER] == MODEL
        assert prepared.body is not None
        fields = json.loads(prepared.body)
        assert fields["cache_salt"] == SPEC_SALT
        assert "user_cache_secret" not in fields

    def test_covers_what_the_router_keys_on(self) -> None:
        body = chat(TOOL, "be brief", "first question " + LONG)
        salt, base = cache_scope(CHAT_PATH, body)
        assert base
        later = ',{"role":"assistant","content":"an answer"},{"role":"user","content":"a second question"}'
        reordered = '[{"function":{"parameters":{"type":"object"},"name":"lookup"},"type":"function"}]'
        same = {
            "later turns of a conversation keep its prefix": chat(TOOL, "be brief", "first question " + LONG, later),
            "the order of an object's members changes nothing": chat(reordered, "be brief", "first question " + LONG),
            "either role names the system message": body.replace('"role":"system"', '"role":"developer"', 1),
            "what is not prompt is not covered": body.replace(
                '"model":"test-model"', '"model":"another-model","temperature":0.5', 1
            ),
        }
        for why, unchanged in same.items():
            assert prefix_of(CHAT_PATH, unchanged) == base, why
        keyed = '{"prompt_cache_key":"tenant-a",' + body[1:]
        different = {
            "another first user message": chat(TOOL, "be brief", "another question " + LONG),
            "another system message": chat(TOOL, "be thorough", "first question " + LONG),
            "other tools": chat('[{"type":"function","function":{"name":"search"}}]', "be brief", "first " + LONG),
            "a prompt_cache_key": keyed,
        }
        for change, changed in different.items():
            assert prefix_of(CHAT_PATH, changed) not in ("", base), change
        assert prefix_of(CHAT_PATH, keyed) != prefix_of(CHAT_PATH, keyed.replace("tenant-a", "tenant-b"))
        for scoped in (
            cache_scope(CHAT_PATH, '{"user_cache_secret":"another-secret",' + body[1:]),
            cache_scope(CHAT_PATH, body, authorization="Bearer another-api-key"),
        ):
            assert scoped[0] != salt, "another secret or API key has its own salt"
            assert scoped[1] not in ("", base), "and its own prefix"

    def test_the_fields_share_one_window(self) -> None:
        """A system message that fills the window leaves the first user message out, so the conversations of one
        application share a prefix."""
        fills = "s" * PREFIX_WINDOW_BYTES
        assert prefix_of(CHAT_PATH, chat("null", fills, "one question " + LONG)) == prefix_of(
            CHAT_PATH, chat("null", fills, "another question " + LONG)
        )
        half = fills[: PREFIX_WINDOW_BYTES // 2]
        assert prefix_of(CHAT_PATH, chat("null", half, "one question " + LONG)) != prefix_of(
            CHAT_PATH, chat("null", half, "another question " + LONG)
        )
        assert prefix_of(CHAT_PATH, chat("null", "be brief", "same start " + LONG + " one end")) == prefix_of(
            CHAT_PATH, chat("null", "be brief", "same start " + LONG + " another end")
        ), "what lies past the window changes nothing"
        keyed = prefix_input_of(chat("null", fills, "one question " + LONG))
        assert keyed == lp("") + lp("") + lp(lp("s" * (PREFIX_WINDOW_BYTES - 4))) + lp("")

    @pytest.mark.parametrize(
        ("path", "body", "other"),
        [
            (
                "/v1/responses",
                '{"model":"test-model","instructions":"be brief","input":[{"role":"user","content":"first '
                + LONG
                + '"}]}',
                '{"model":"test-model","instructions":"be brief","input":[{"role":"user","content":"other '
                + LONG
                + '"}]}',
            ),
            (
                "/v1/responses",
                '{"model":"test-model","input":"first ' + LONG + '"}',
                '{"model":"test-model","input":"other ' + LONG + '"}',
            ),
            (
                "/v1/completions",
                '{"model":"test-model","prompt":"first ' + LONG + '"}',
                '{"model":"test-model","prompt":"other ' + LONG + '"}',
            ),
        ],
        ids=["responses: instructions and the first user input", "responses: a text input", "completions: the prompt"],
    )
    def test_each_endpoint(self, path: str, body: str, other: str) -> None:
        assert prefix_of(path, body)
        assert prefix_of(path, body) != prefix_of(path, other)
        assert prefix_of(path, body) == prefix_of(path, '{"max_tokens":5,' + body[1:])

    def test_responses_fields(self) -> None:
        body = (
            '{"prompt_cache_key":"k","instructions":"ins",'
            '"input":[{"role":"assistant","content":"a"},7,{"role":"user","content":"u"}%s]}'
        )
        keyed = prefix_input_of(body % "", "/v1/responses")
        assert keyed == lp("k") + lp("") + lp(lp("ins")) + lp(lp("u")), (
            "instructions is the system field, and the first user item of input the user field"
        )
        later = ',{"role":"assistant","content":"answer"},{"role":"user","content":"again"}'
        assert prefix_input_of(body % later, "/v1/responses") == keyed, "later input items keep the prefix"

    @pytest.mark.parametrize(
        ("path", "body", "counted"),
        [
            (
                CHAT_PATH,
                '{"model":"test-model","messages":[{"role":"system","content":"sys"},{"role":"user","content":"%s"}]}',
                len("sys"),
            ),
            (
                CHAT_PATH,
                '{"model":"test-model","tools":[{"type":"function","function":{"name":"f"}}],'
                '"messages":[{"role":"user","content":[{"type":"text","text":"%s"}]}]}',
                len("function") + len("f") + len("text"),
            ),
            ("/v1/completions", '{"model":"test-model","prompt":["%s","end"]}', len("end")),
            (
                "/v1/responses",
                '{"model":"test-model","instructions":"ins","input":[{"role":"user","content":"%s"}]}',
                len("ins"),
            ),
            ("/mount/v1/responses", '{"model":"test-model","input":"%s"}', 0),
        ],
        ids=[
            "chat",
            "chat with tools and content parts",
            "completions",
            "responses",
            "responses with a text input, under a mounted gateway",
        ],
    )
    def test_needs_a_prompt_at_the_floor(self, path: str, body: str, counted: int) -> None:
        """The floor applies to the router's measure of an endpoint's prompt: the string bytes of tools and of
        every message's content. ``body`` measures ``counted`` bytes more than what fills it."""

        def scope(text: str) -> str:
            salt, prefix = cache_scope(path, text)
            assert salt == SPEC_SALT, "the floor leaves the cache salt"
            return prefix

        under = body % ("x" * (MIN_PREFIX_PROMPT_BYTES - counted - 1))
        assert scope(under) == "", "a prompt under the floor carries no prefix"
        assert scope(body % ("x" * (MIN_PREFIX_PROMPT_BYTES - counted))), "a prompt at the floor carries one"
        assert scope('{"prompt_cache_key":"key",' + under[1:]), "and so does a request with a prompt_cache_key"
        assert scope('{"prompt_cache_key":"",' + under[1:]) == "", "unless the key is empty"

    def test_other_members_are_not_part_of_the_prompt(self) -> None:
        body = (
            '{"model":"test-model","prompt":"' + LONG + '","input":"' + LONG + '",'
            '"messages":[{"role":"user","content":"hello"}]}'
        )
        assert prefix_of(CHAT_PATH, body) == "", "members of another endpoint's request are not measured"
        assert prefix_input_of('{"tools":"' + LONG + '","messages":[]}') == lp("") + lp(
            lp("x" * (PREFIX_WINDOW_BYTES - 4))
        ) + lp("") + lp(""), "tools alone can key a request"
        assert prefix_input_of('{"messages":[{"role":"assistant","content":"' + LONG + '"}]}') is None, (
            "a prompt at the floor without tools, a system message or a user message has no covered field"
        )

    def test_values_that_are_not_text(self) -> None:
        assert prefix_input_of('{"prompt_cache_key":7,"messages":[{"role":"user","content":"hi"}]}') is None, (
            "a prompt_cache_key that is not a string is no key"
        )
        keyed = prefix_input_of(
            '{"prompt_cache_key":"k","messages":[{"role":"user","content":[null,true,false,{"b":2,"a":"\\ud800"}]}]}'
        )
        user = lp("true") + lp("false") + lp("a") + lp("\ufffd") + lp("b") + lp("2")
        assert keyed == lp("k") + lp("") + lp("") + lp(user), "a lone surrogate is the replacement character"
        nested = "[" * 2000 + '"deep"' + "]" * 2000
        deep = prefix_input_of('{"prompt_cache_key":"k","tools":' + nested + "}")
        assert deep is not None, "nesting deeper than the interpreter's call stack is not an error"
        assert deep.startswith(lp("k"))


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
        prefixes: list[str] = []

        def connect(host: str) -> httpx.BaseTransport:
            def handler(request: httpx.Request) -> httpx.Response:
                bodies.append(request.read())
                assert request.headers[MODEL_HEADER] == MODEL
                assert request.headers[SEAL_HEADER] == host
                prefixes.append(request.headers[CACHE_PREFIX_HEADER])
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
        fields = json.loads(bodies[0])
        assert "user_cache_secret" not in fields
        assert fields["cache_salt"] == SPEC_SALT
        assert prefixes == [SPEC_PREFIX, SPEC_PREFIX]
        for name in (MODEL_HEADER, CACHE_PREFIX_HEADER, SEAL_HEADER):
            assert name not in request.headers, "the caller's request is not mutated"

    def test_falls_over_to_a_replica_that_verifies(self) -> None:
        hosts = ("a.example", "b.example", "c.example")
        order = rank(hosts, SPEC_PREFIX, "")
        verified: list[str] = []
        sent: list[str] = []

        def connect(host: str) -> httpx.BaseTransport:
            verified.append(host)
            if host != order[2]:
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
        assert verified == order, "replicas are verified in rank order until one passes"
        assert sent == [order[2]], "the request is sealed only to a replica that verified"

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

    def test_cache_scope_per_request_and_bearer(self) -> None:
        def scope(client_secret: str, authorization: str, body: bytes) -> tuple[str, str]:
            fields: dict[str, object] = {}
            prefix = ""

            def connect(_: str) -> httpx.BaseTransport:
                def handler(request: httpx.Request) -> httpx.Response:
                    nonlocal prefix
                    fields.update(json.loads(request.read()))
                    prefix = request.headers.get(CACHE_PREFIX_HEADER, "")
                    return response(204)

                return httpx.MockTransport(handler)

            seal = seal_transport(connect, secret=client_secret)
            headers = {"Content-Type": "application/json"}
            if authorization:
                headers["Authorization"] = authorization
            seal.handle_request(
                httpx.Request("POST", "https://gateway.example/v1/chat/completions", headers=headers, content=body)
            )
            assert "user_cache_secret" not in fields, "the secret never leaves the client"
            return str(fields["cache_salt"]), prefix

        got = scope("client-secret", "Bearer test-api-key", b'{"model":"test-model","user_cache_secret":"end-user"}')
        assert got == scope("end-user", "Bearer test-api-key", b'{"model":"test-model"}')
        assert scope("client-secret", "Bearer test-api-key", b'{"model":"test-model"}')[0] != got[0]
        assert scope("test-secret", "Bearer test-api-key", SPEC_BODY) == (SPEC_SALT, SPEC_PREFIX)
        assert scope("test-secret", "Bearer " + SPEC_ACCESS_TOKEN, SPEC_BODY) == (SPEC_SALT, SPEC_PREFIX), (
            "an access token is keyed on its subject"
        )
        no_key = scope("test-secret", "", SPEC_BODY)
        assert scope("test-secret", "Basic test-api-key", SPEC_BODY) == no_key
        other = scope("test-secret", "Bearer other-api-key", SPEC_BODY)
        assert no_key != other != (SPEC_SALT, SPEC_PREFIX), "each API key scopes its own cache"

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
        assert CACHE_PREFIX_HEADER not in seen[0]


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
        order = rank(hosts, MODEL, "")
        attempts: list[str] = []

        def connect(host: str) -> httpx.BaseTransport:
            attempts.append(host)
            if host != order[2]:
                raise network_error("verification failed")
            return httpx.MockTransport(fixed_response(204))

        seal = seal_transport(connect, catalog_entries=catalog(hosts))
        verified = facts_of(seal.ensure_verified(MODEL))
        assert verified.code_tag == order[2]
        assert attempts == order, "replicas are tried in the model's fixed order until one verifies"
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
    prefix: str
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
                request.headers.get(CACHE_PREFIX_HEADER, ""),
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

    def files(self, authorization: str = "", prefix: str = "") -> httpx.Request:
        """A request for ``MODEL`` with the credential and the cache prefix."""
        headers = {MODEL_HEADER: MODEL}
        if authorization:
            headers["Authorization"] = authorization
        if prefix:
            headers[CACHE_PREFIX_HEADER] = prefix
        return httpx.Request("GET", "https://gateway.example/v1/files", headers=headers)

    def request(self, authorization: str = "", prefix: str = "") -> str:
        """Sends ``files``, reads the answer to its end, and returns the label of the replica that answered it."""
        reply = self.transport.handle_request(self.files(authorization, prefix))
        reply.close()
        assert reply.status_code == 204
        return self.sent[-1]

    async def request_async(self, authorization: str = "", prefix: str = "") -> str:
        reply = await self.async_transport.handle_async_request(self.files(authorization, prefix))
        await reply.aclose()
        assert reply.status_code == 204
        return self.sent[-1]


class TestGatewaySelects:
    def test_the_gateway_names_a_callers_first_replica(self, monkeypatch: pytest.MonkeyPatch) -> None:
        gateway = SelectingGateway(monkeypatch, "first")
        assert gateway.request("Bearer one", "prefix") == "first"
        assert gateway.picks == [Pick(MODEL, "Bearer one", "prefix", ())], (
            "the gateway is asked with what it routes a request by"
        )
        for name, value in attestation_headers().items():
            assert gateway.asked[0].headers[name] == value
        assert len(bytes.fromhex(gateway.asked[0].url.params["nonce"])) == NONCE_SIZE
        assert gateway.verifications == {"first": 1}, "the replica is verified from the answer, before the request"

        for prefix in ("prefix", "another prefix", ""):
            assert gateway.request("Bearer one", prefix) == "first"
        assert len(gateway.picks) == 1, "a caller with a replica asks for no other"

        assert gateway.request("Bearer two", "prefix") == "first"
        assert gateway.picks[1] == Pick(MODEL, "Bearer two", "prefix", ()), "each credential has its own replicas"
        assert gateway.verifications == {"first": 1}, "a replica that already verified is not verified again"

        gateway.transport.ensure_verified(MODEL)
        assert gateway.picks[2] == Pick(MODEL, "", "", ()), "a verification that no request started has no caller"
        for name in ("Authorization", CACHE_PREFIX_HEADER):
            assert name not in gateway.asked[2].headers, "no credential or prefix is invented"
        assert len({asked.url.params["nonce"] for asked in gateway.asked}) == 3, "each ask has a fresh nonce"
        assert [(v.host, v.reference, v.pinned_model) for v in gateway.transport.replicas()] == [
            ("first", "tinfoil-inference/test", MODEL)
        ]

    def test_a_client_keeps_the_replicas_the_gateway_moves_it_to(self, monkeypatch: pytest.MonkeyPatch) -> None:
        gateway = SelectingGateway(monkeypatch, "first")
        gateway.reply = lambda label: seal_mismatch("second") if label == "first" else None
        assert gateway.request("Bearer one", "moved") == "second"
        assert gateway.sent == ["first", "second"], "the request is sealed again to the replica the gateway names"

        gateway.reply = lambda _: None
        assert gateway.request("Bearer one", "moved") == "second", "a prefix stays on the replica it was moved to"
        for prefix in ("p1", "p2", "p3", "p4", "p5", "p6", "p7", "p8"):
            assert gateway.request("Bearer one", prefix) == rank(("first", "second"), prefix, "")[0], (
                "another prefix goes to its own first of the replicas known"
            )
        assert len(gateway.picks) == 1, "replicas learnt from the gateway's answers need no new ask"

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
        routes = gateway.transport._shared.routes
        assert routes is not None
        assert [replica.host for replica in routes.of(_Caller.of(MODEL, "Bearer one"))] == ["good"], (
            "a replica that failed verification is never one of the caller's"
        )

        never = SelectingGateway(monkeypatch, "bad")
        never.broken = {"bad"}
        with pytest.raises(AttestationError, match="replica does not verify"):
            never.transport.handle_request(never.files())
        assert len(never.picks) == MAX_PICK_ATTEMPTS, "the gateway is asked a bounded number of times"
        assert never.sent == []
        [reported] = never.transport.replicas()
        assert (reported.host, reported.current) == ("bad", None)

    def test_a_known_replica_that_no_longer_verifies_is_replaced(self, monkeypatch: pytest.MonkeyPatch) -> None:
        gateway = SelectingGateway(monkeypatch, "first", "second")
        gateway.lifetime = timedelta(seconds=0.2)
        assert gateway.request("Bearer one", "prefix") == "first"
        gateway.broken = {"first"}
        gateway.lifetime = timedelta(hours=1)
        assert gateway.request("Bearer one", "prefix") == "first", "a valid verification is not made again"

        time.sleep(0.25)
        assert gateway.request("Bearer one", "prefix") == "second", (
            "a replica whose verification ran out and fails is given up for a new one"
        )
        assert len(gateway.picks) == 2
        assert gateway.request("Bearer one", "prefix") == "second"
        assert len(gateway.picks) == 2, "the replica given up is not asked about again"
        tried = {v.host: v.current for v in gateway.transport.replicas()}
        assert sorted(tried) == ["first", "second"], "it is still reported, with its failed attempt"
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
                for headers in ({"Authorization": "Bearer one"}, {}):
                    reply = transport.handle_request(httpx.Request("GET", target, headers=headers))
                    assert (reply.status_code, reply.read()) == (200, models), "the gateway's answer is returned"
                    sent = listed.requests[-1]
                    assert str(sent.url) == target
                    assert sent.headers.get("Authorization") == headers.get("Authorization")
                    for name in (SEAL_HEADER, MODEL_HEADER, CACHE_PREFIX_HEADER, ENCLAVE_URL_HEADER):
                        assert name not in sent.headers, "nothing is sealed, so no replica is named"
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
        routes = gateway.transport._shared.routes
        assert routes is not None
        assert gateway.request("Bearer one") == "a"
        assert gateway.request("Bearer two") == "a"
        assert gateway.request("Bearer three") == "b"
        assert gateway.closed == []

        assert gateway.request("Bearer four") == "c"
        assert gateway.closed == ["a"], "the replica used least recently is given up, and its connections closed"
        assert [v.host for v in gateway.transport.replicas()] == ["b", "c"]
        for authorization in ("Bearer one", "Bearer two"):
            assert routes.of(_Caller.of(MODEL, authorization)) == (), "it is gone from every caller"

        assert gateway.request("Bearer one") == "a"
        assert len(gateway.picks) == 5, "a caller whose replica was given up asks the gateway again"
        assert gateway.verifications["a"] == 2, "and a replica that was given up is verified again"
        assert gateway.closed == ["a", "b"]

        assert gateway.request("Bearer four") == "c"
        assert gateway.request("Bearer five") == "d"
        assert gateway.closed == ["a", "b", "a"], "a replica that was used since stays, and the other is given up"
        assert gateway.request("Bearer three") == "d"
        assert gateway.closed == ["a", "b", "a"], "a replica that is already kept takes no other's place"
        assert len(gateway.picks) == 7

    def test_the_replicas_kept_do_not_grow_past_the_bound(self, monkeypatch: pytest.MonkeyPatch) -> None:
        bound = 4
        monkeypatch.setattr(_gateway, "MAX_REPLICAS", bound)
        labels = [f"replica-{n}" for n in range(20)]
        gateway = SelectingGateway(monkeypatch, *labels)
        for n, label in enumerate(labels):
            assert gateway.request(f"Bearer {n}") == label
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

    def test_a_redirect_to_a_replica_that_fails_verification_is_not_added_to_the_caller(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        gateway = SelectingGateway(monkeypatch, "first")
        gateway.broken = {"bogus"}
        gateway.reply = lambda label: seal_mismatch("bogus") if label == "first" else None
        with pytest.raises(AttestationError, match="following gateway route to enclave bogus"):
            gateway.transport.handle_request(gateway.files("Bearer one"))
        assert gateway.sent == ["first"], "nothing is sent to the replica that failed verification"
        routes = gateway.transport._shared.routes
        assert routes is not None
        assert [replica.host for replica in routes.of(_Caller.of(MODEL, "Bearer one"))] == ["first"]
        assert {v.host: v.current is not None for v in gateway.transport.replicas()} == {
            "bogus": False,
            "first": True,
        }, "the replica that failed is reported, and is not one of the caller's"

    def test_keeps_no_credential(self, monkeypatch: pytest.MonkeyPatch) -> None:
        gateway = SelectingGateway(monkeypatch, "first")
        gateway.reply = lambda label: seal_mismatch("second") if label == "first" else None
        for authorization in ("Bearer one", "Bearer two"):
            assert gateway.request(authorization, "prefix") == "second"
        gateway.transport.ensure_verified(MODEL)
        assert [pick.authorization for pick in gateway.picks] == ["Bearer one", "Bearer two", ""], (
            "the header is sent on its own request for a replica"
        )
        routes = gateway.transport._shared.routes
        assert routes is not None
        assert set(routes._known) == {
            _Caller(MODEL, hashlib.sha256(header).digest()) for header in (b"Bearer one", b"Bearer two", b"")
        }, "callers are kept by the digest of their header"
        kept = list(kept_text(gateway.transport))
        assert hashlib.sha256(b"Bearer one").digest() in kept, "the client's whole state is looked through"
        for text in kept:
            assert b"Bearer" not in (text if isinstance(text, bytes) else text.encode()), (
                "and the header itself is not kept after the request that carried it"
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

        # Two answers to concurrent first requests leave a caller with both replicas of the label.
        gateway = SelectingGateway(monkeypatch, "label")
        gateway.entries = [{PROJECT_HEADER: first}]
        gateway.lifetime = timedelta(seconds=0.2)
        assert gateway.transport.handle_request(unpinned).status_code == 204
        caller = _Caller.of("unpinned", "Bearer one")
        routes = gateway.transport._shared.routes
        assert routes is not None
        routes.learn(caller, _Replica("label", second, "unpinned"))
        gateway.lifetime = timedelta(hours=1)
        gateway.broken = {("label", first)}
        time.sleep(0.25)
        assert gateway.transport.handle_request(unpinned).status_code == 204
        assert gateway.verified.count(("label", second)) == 1, "the caller's other replica of the label is tried"
        assert len(gateway.picks) == 1, "before the gateway is asked again"
        assert routes.of(caller) == (_Replica("label", second, "unpinned"),)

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
                return response(204)

            return httpx.MockTransport(handler)

        hosts = ("a.example", "b.example", "c.example")
        seal = seal_transport(connect, catalog_entries=catalog(hosts))
        for authorization in ("Bearer one", "Bearer two", ""):
            headers = {MODEL_HEADER: MODEL, CACHE_PREFIX_HEADER: "prefix", "Authorization": authorization}
            seal.handle_request(httpx.Request("GET", "https://gateway.example/v1/files", headers=headers))
        first = rank(hosts, "prefix", "")[0]
        assert sent == [("Bearer one", first), ("Bearer two", first), ("", first)], (
            "every credential's replicas are the entry's hosts"
        )
        seal.ensure_verified(MODEL)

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
            content=b'{"model":"test-model","messages":[{"role":"user","content":"' + LONG.encode() + b'"}]}',
        )
        assert gateway.transport.handle_request(request).status_code == 204
        assert [headers[SEAL_HEADER] for headers in seen] == ["first", "second"]
        for headers in seen:
            assert "Expect" not in headers, "the client asks for no leave to send its body"


class TestFetchReplica:
    NONCE = b"n" * NONCE_SIZE
    KEY = "Bearer key"
    LABEL = "0123456789abcdef0123456789abcdef"

    def test_asks_the_gateway_and_reads_its_answer(self, monkeypatch: pytest.MonkeyPatch) -> None:
        answer = {SEAL_HEADER: self.LABEL, PROJECT_HEADER: "tinfoil-inference/m"}
        recorder = Recorder(lambda _: response(200, b"document", answer))
        monkeypatch.setattr(_fetch, "_TRANSPORT", recorder.transport)
        label, entry, document = selected(
            fetch_replica(
                "https://gateway.example/mount/", "m", self.KEY, "prefix", self.NONCE, ["a", "b.example:8443"]
            )
        )
        asked = recorder.requests[-1]
        root = "https://gateway.example/mount/replica-attestation?nonce=" + self.NONCE.hex()
        assert str(asked.url) == root + "&exclude=a,b.example%3A8443"
        assert (asked.headers[MODEL_HEADER], asked.headers["Authorization"], asked.headers[CACHE_PREFIX_HEADER]) == (
            "m",
            "Bearer key",
            "prefix",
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
        assert CACHE_PREFIX_HEADER not in asked.headers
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
            fetch_replica("https://gateway.example/", "m", self.KEY, "prefix", self.NONCE, [])
        with pytest.raises(NetworkError, match=str(status)):
            await fetch_replica_async("https://gateway.example/", "m", self.KEY, "prefix", self.NONCE, [])
        sent = [str(request.url.copy_with(query=None)) for request in recorder.requests]
        assert sent == ["https://gateway.example/replica-attestation"] * 2, "nothing is sent to the redirect's target"

    @pytest.mark.asyncio
    async def test_async(self, monkeypatch: pytest.MonkeyPatch) -> None:
        answer = {SEAL_HEADER: self.LABEL, PROJECT_HEADER: "tinfoil-inference/m"}
        recorder = Recorder(lambda _: response(200, b"document", answer))
        monkeypatch.setattr(_fetch, "_ASYNC_TRANSPORT", recorder.async_transport)
        label, entry, document = selected(
            await fetch_replica_async("https://gateway.example/mount", "m", self.KEY, "prefix", self.NONCE, ["a"])
        )
        asked = recorder.requests[-1]
        root = "https://gateway.example/mount/replica-attestation?nonce=" + self.NONCE.hex()
        assert str(asked.url) == root + "&exclude=a"
        assert (asked.headers[MODEL_HEADER], asked.headers["Authorization"], asked.headers[CACHE_PREFIX_HEADER]) == (
            "m",
            "Bearer key",
            "prefix",
        )
        assert (label, entry, document) == (
            self.LABEL,
            CatalogEntry(project="tinfoil-inference/m", hosts=(self.LABEL,)),
            b"document",
        )
        recorder.handler = lambda _: response(200, b"document")
        with pytest.raises(NetworkError, match="named 0 replicas"):
            await fetch_replica_async("https://gateway.example/", "m", self.KEY, "", self.NONCE, [])


def test_routes_keep_a_bounded_number_of_callers_and_replicas() -> None:
    routes = _Routes()
    caller = _Caller.of("m")
    for i in range(MAX_CALLER_REPLICAS + 1):
        routes.learn(caller, _Replica("r" * (i + 1), "ref", "m"))
    routes.learn(caller, _Replica("rr", "ref", "m"))
    known = routes.of(caller)
    assert len(known) == MAX_CALLER_REPLICAS
    assert _Replica("r", "ref", "m") not in known, "a full list gives up its oldest replica"
    routes.forget(caller, _Replica("rr", "ref", "m"))
    assert _Replica("rr", "ref", "m") not in routes.of(caller)
    only = _Caller.of("one")
    routes.learn(only, _Replica("r", "ref", "one"))
    routes.forget(only, _Replica("r", "ref", "one"))
    assert only not in routes._known, "a caller without a replica left takes no place in the table"

    for i in range(MAX_CALLERS):
        routes.learn(_Caller.of("m", "k" * (i + 1)), _Replica("r", "ref", "m"))
    assert len(routes._known) == MAX_CALLERS, "a new caller takes the place of one other, not of all"
    assert routes.of(caller) == (), "the caller that has been known the longest is the one given up"
    assert routes.of(_Caller.of("m", "k")) != ()

    routes.learn(_Caller.of("m", "k"), _Replica("other", "ref", "m"))
    routes.forget_everywhere(_Replica("r", "ref", "m"))
    assert routes._known == {_Caller.of("m", "k"): (_Replica("other", "ref", "m"),)}, (
        "a replica that is given up is gone from every caller, and a caller without one from the table"
    )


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


def test_prompts_under_the_floor_are_not_kept_on_one_replica() -> None:
    """A prompt under the floor goes to any replica, as a request without a prefix does; a prompt at the floor
    goes to its prefix's replica."""
    hosts = ("a.example", "b.example", "c.example", "d.example")
    requests = 32  # enough for a random choice to reach more than one replica

    def sealed_to(prompt: str) -> tuple[str, str]:
        """The replica that a new client seals a chat request with ``prompt`` to, and the request's prefix."""
        sealed: list[tuple[str, str]] = []

        def connect(host: str) -> httpx.BaseTransport:
            def handler(request: httpx.Request) -> httpx.Response:
                sealed.append((host, request.headers.get(CACHE_PREFIX_HEADER, "")))
                return response(204)

            return httpx.MockTransport(handler)

        seal = seal_transport(connect, catalog_entries=catalog(hosts), secret=SPEC_SECRET)
        body = '{"model":"test-model","messages":[{"role":"user","content":"' + prompt + '"}]}'
        seal.handle_request(
            httpx.Request(
                "POST",
                "https://gateway.example/v1/chat/completions",
                headers={"Content-Type": "application/json"},
                content=body.encode(),
            )
        )
        return sealed[0]

    assert len({sealed_to("hello")[0] for _ in range(requests)}) > 1, "a short prompt reaches more than one replica"
    for _ in range(requests):
        host, prefix = sealed_to(LONG)
        assert host == rank(hosts, prefix, "")[0], "a long prompt is sent to its prefix's replica"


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
    assert json.loads(bodies[0])["cache_salt"] == SPEC_SALT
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
    assert await gateway.request_async("Bearer one", "prefix") == "first"
    assert gateway.picks == [Pick(MODEL, "Bearer one", "prefix", ()), Pick(MODEL, "Bearer one", "prefix", ("bad",))]
    assert gateway.verifications == {"bad": 1, "first": 1}
    assert gateway.sent == ["first"], "nothing is sent to the replica that failed verification"
    assert await gateway.request_async("Bearer one", "another prefix") == "first"
    assert len(gateway.picks) == 2, "a caller with a replica asks for no other"

    gateway.reply = lambda label: seal_mismatch("moved") if label == "first" else None
    assert await gateway.request_async("Bearer one", "prefix") == "moved"
    gateway.reply = lambda _: None
    assert await gateway.request_async("Bearer one", "prefix") == "moved", "a prefix stays where it was moved to"
    assert len(gateway.picks) == 2, "a replica learnt from a redirect needs no new ask"

    assert facts_of(await gateway.async_transport.ensure_verified(MODEL)).code_tag == "second"
    assert gateway.picks[2] == Pick(MODEL, "", "", ()), "a verification that no request started has no caller"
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
async def test_async_gateway_keeps_a_bounded_number_of_replicas(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_gateway, "MAX_REPLICAS", 2)
    gateway = SelectingGateway(monkeypatch, "bad", "a", "b", "c", "a")
    gateway.broken = {"bad"}
    routes = gateway.async_transport._shared.routes
    assert routes is not None
    assert await gateway.request_async("Bearer one") == "a"
    assert {v.host: v.current is not None for v in gateway.async_transport.replicas()} == {"a": True, "bad": False}, (
        "a replica that failed verification is reported, within the same bound"
    )
    assert gateway.closed == []
    assert await gateway.request_async("Bearer two") == "b"
    assert gateway.closed == ["bad"], "and is given up when it is the one used least recently"
    assert await gateway.request_async("Bearer one") == "a"
    assert await gateway.request_async("Bearer three") == "c"
    assert gateway.closed == ["bad", "b"], "the replica used least recently is given up, and its connections closed"
    assert routes.of(_Caller.of(MODEL, "Bearer two")) == (), "it is gone from its caller"
    assert [v.host for v in gateway.async_transport.replicas()] == ["a", "c"]
    assert await gateway.request_async("Bearer two") == "a"
    assert gateway.verifications["a"] == 1, "a replica that is kept is not verified again"
    assert await gateway.request_async("Bearer four") == "a"
    assert await gateway.request_async("Bearer five") == "a"
    assert len(gateway.async_transport._shared.enclaves) == 2
    assert "Bearer" not in repr(routes._known), "callers are kept without their header"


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

    seal = seal_transport(connect, catalog_entries=catalog(hosts))
    prefixes = {rank(hosts, f"prefix-{n}", "")[0]: f"prefix-{n}" for n in range(64)}

    def request(host: str) -> None:
        """Sends a request whose prefix puts ``host`` first."""
        headers = {MODEL_HEADER: MODEL, CACHE_PREFIX_HEADER: prefixes[host]}
        seal.handle_request(httpx.Request("GET", "https://gateway.example/v1/files", headers=headers)).close()

    for host in hosts:
        request(host)
    assert closed == ["a.example"], "the replica used least recently is given up"
    assert [v.host for v in seal.replicas()] == ["b.example", "c.example"]
    request("a.example")
    assert verified == [*hosts, "a.example"], "a later request for it verifies it again"
    assert closed == ["a.example", "b.example"]

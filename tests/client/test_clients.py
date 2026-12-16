"""The HTTP clients end to end over a mocked network: option checks before any I/O, verification before the
constructor returns, the chain every request goes through, origin binding, closing, and the router and gateway
routes."""

from __future__ import annotations

import asyncio
import dataclasses
import hashlib
import json
import pickle
import re
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PublicKey
from ehbp import ServerIdentity
from ehbp.protocol import ENCAPSULATED_KEY_HEADER, KEYS_MEDIA_TYPE, KEYS_PATH

from tests import document_builder
from tests.client.helpers import (
    SPEC_MEMBERS,
    SPEC_SECRET,
    EHBPServer,
    facts_of,
    last_error,
    last_facts,
    report_of,
    requires_mlkem,
    response,
    verification,
)
from tinfoil import _cachesecret, _ehbp, _fetch, _gateway, _router, _transport
from tinfoil._chain import ENCLAVE_URL_HEADER
from tinfoil._clients import (
    GATEWAY_URL_INVALID,
    AsyncEnclaveHTTPClient,
    AsyncGatewayHTTPClient,
    AsyncRouterHTTPClient,
    EnclaveHTTPClient,
    GatewayHTTPClient,
    RouterHTTPClient,
)
from tinfoil._ehbp import NO_HYBRID_KEM
from tinfoil._errors import AttestationError, ConfigurationError, NetworkError, TinfoilError
from tinfoil._gateway import (
    CACHE_HINTS_HEADER,
    MAX_PICK_ATTEMPTS,
    MODEL_HEADER,
    PROJECT_HEADER,
    REPO_HEADER,
    SEAL_HEADER,
    Catalog,
    CatalogEntry,
    ModelPin,
    ReplicaVerification,
)
from tinfoil._keys import is_key_rejection
from tinfoil._sdkinfo import attestation_headers
from tinfoil._tls import PinnedTransport
from tinfoil._transport import CLIENT_CLOSED
from tinfoil._trust import AuthorizedBy, EitherPin, EmbeddedConfig, ProjectPin, RepoPin, SignedBy, Trust
from tinfoil._types import EHBP
from tinfoil.verifier import (
    CRYPTO_MATERIAL_ID_HPKE_PQ,
    KEY_MLKEM768_X25519_HPKE_V1_FORMAT,
    KEY_X25519_HPKE_V1_FORMAT,
    LAYER_PROVENANCE,
    CryptoMaterialItem,
    EndorsedArtifacts,
    Pin,
    Policy,
    VerificationError,
    VerificationReport,
    VerifiedFacts,
    Verifier,
)
from tinfoil.verifier._document.collateral.collateral import FORMAT_V2, FORMAT_V3

Handler = Callable[[httpx.Request], httpx.Response]
ATTESTATION_PATH = "/.well-known/tinfoil-attestation"
REPLICA_ATTESTATION_PATH = "/replica-attestation"
PINS = {"m": ModelPin(project="tinfoil-inference/m")}
"""Pins the model that the gateway tests' catalogs list."""
REPO_PIN_DEPRECATED = pytest.mark.filterwarnings("ignore:ModelPin.repo is deprecated:DeprecationWarning")
"""Marks a test of the deprecated repository pins."""
REJECT = b"reject:"
"""Begins the document that the router endpoint serves for a router whose verification fails."""


class Network:
    """The network every client reaches: attestation documents are JSON ``{"key": ..., "deadline": ...}`` that
    the patched verifier turns into a verification; Tinfoil's router endpoint proposes the first of ``routers``
    that the request does not exclude, with its document, which the verifier rejects with the router's entry in
    ``documents`` when that is an exception, and answers 503 when none is left; a gateway selects the first of
    ``replicas`` that the request does not exclude, in the same way, names ``entry`` to verify it against, and
    answers 404 when none is left; everything else, including a request for a replica while ``replicas`` is
    empty, is answered by ``handler``."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.requests: list[httpx.Request] = []
        self.documents: dict[str, VerifiedFacts | Exception] = {}
        self.pins: list[Pin] = []
        self.nonces: list[bytes] = []
        self.routers: list[str] = []
        self.replicas: list[str] = []
        self.entry: dict[str, str] = {PROJECT_HEADER: "tinfoil-inference/m"}
        self.handler: Handler = lambda _: response(200, b"ok")
        self.ehbp = EHBPServer()
        for module, name in (
            (_fetch, "_TRANSPORT"),
            (_fetch, "_ASYNC_TRANSPORT"),
            (_ehbp, "_INNER_TRANSPORT"),
            (_ehbp, "_ASYNC_INNER_TRANSPORT"),
            (_gateway, "_MODELS_TRANSPORT"),
            (_gateway, "_ASYNC_MODELS_TRANSPORT"),
        ):
            monkeypatch.setattr(module, name, httpx.MockTransport(self.handle))
        monkeypatch.setattr(Verifier, "verify_v3", self.verify)

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.url.path.endswith(ATTESTATION_PATH):
            host = request.url.params.get("enclave", request.url.netloc.decode())
            document = self.documents.get(host, NetworkError("no network in this test"))
            if isinstance(document, Exception):
                raise document
            return response(200, document.code_tag.encode())
        if request.url.host == "atc.tinfoil.sh" and request.url.path == "/router-attestation":
            excluded = request.url.params.get("exclude", "").split(",")
            for host in self.routers:
                if host not in excluded:
                    served = self.documents.get(host)
                    body = served.code_tag.encode() if isinstance(served, VerifiedFacts) else REJECT + host.encode()
                    return response(200, body, {_router.HOST_HEADER: host})
            return response(503)
        if request.url.path.endswith(REPLICA_ATTESTATION_PATH) and self.replicas:
            excluded = request.url.params.get("exclude", "").split(",")
            for label in self.replicas:
                if label not in excluded:
                    served = self.documents.get(label)
                    body = served.code_tag.encode() if isinstance(served, VerifiedFacts) else REJECT + label.encode()
                    return response(200, body, {SEAL_HEADER: label, **self.entry})
            return response(404)
        return self.handler(request)

    def verify(self, doc: bytes, nonce: bytes, pin: Pin) -> VerificationReport:
        self.pins.append(pin)
        self.nonces.append(nonce)
        if doc.startswith(REJECT):
            rejection = self.documents.get(doc[len(REJECT) :].decode())
            raise rejection if isinstance(rejection, Exception) else AttestationError("document fails verification")
        for document in self.documents.values():
            if isinstance(document, VerifiedFacts) and document.code_tag.encode() == doc:
                return report_of(document)
        raise AssertionError("unknown document")

    def hosts(self) -> list[str]:
        seen = [r.url.host for r in self.requests]
        self.requests = []
        return seen

    def serve(
        self, host: str, *, tag: str | None = None, hpke: str | None = None, deadline: datetime | str | None = "default"
    ) -> VerifiedFacts:
        document = verification(
            "key",
            tls="ab" * 32,
            hpke=hpke or self.ehbp.public_key_hex,
            tag=host if tag is None else tag,
            deadline=deadline,
        )
        self.documents[host] = document
        return document


@pytest.fixture
def network(monkeypatch: pytest.MonkeyPatch) -> Network:
    return Network(monkeypatch)


def bad_policy() -> Policy:
    """A policy that the verifier refuses: an explicit freshness key set that is empty."""
    return Policy(artifacts=EndorsedArtifacts(freshness_keys=[]))


class TestEnclaveClient:
    @pytest.mark.parametrize(
        ("name", "args"),
        [
            ("no host", ("", RepoPin("org/repo"), {})),
            ("transport of another type", ("enclave.example", RepoPin("org/repo"), {"transport": "ehbp"})),
            ("transport class, not a value", ("enclave.example", RepoPin("org/repo"), {"transport": EHBP})),
            ("proxy URL of another type", ("enclave.example", RepoPin("org/repo"), {"transport": EHBP(b"x")})),  # type: ignore[arg-type]
            (
                "plaintext remote proxy",
                (
                    "enclave.example",
                    RepoPin("org/repo"),
                    {"transport": EHBP("http://proxy.example/v1/")},
                ),
            ),
            ("relative proxy URL", ("enclave.example", RepoPin("org/repo"), {"transport": EHBP("/v1/")})),
            ("ftp proxy URL", ("enclave.example", RepoPin("org/repo"), {"transport": EHBP("ftp://proxy.example")})),
            (
                "unspecified address as a proxy",
                ("enclave.example", RepoPin("org/repo"), {"transport": EHBP("http://0.0.0.0:8080/relay")}),
            ),
            (
                "proxy on the enclave's own origin",
                ("enclave.example", RepoPin("org/repo"), {"transport": EHBP("https://enclave.example/relay")}),
            ),
            (
                "proxy on the enclave's own origin with the default port",
                ("enclave.example", RepoPin("org/repo"), {"transport": EHBP("https://enclave.example:443")}),
            ),
            ("invalid repository", ("enclave.example", RepoPin("not a reference"), {})),
            ("empty repository", ("enclave.example", RepoPin(""), {})),
            ("empty project", ("enclave.example", ProjectPin(""), {})),
            ("empty registry IDs", ("enclave.example", ProjectPin("org/project", registry_ids=[]), {})),
            ("a string of registry IDs", ("enclave.example", ProjectPin("org/project", registry_ids="r"), {})),
            ("malformed registry ID", ("enclave.example", ProjectPin("org/project", registry_ids=[""]), {})),
            ("EitherPin without a project", ("enclave.example", EitherPin("org/repo", ""), {})),
            ("EitherPin without a repository", ("enclave.example", EitherPin("", "org/project"), {})),
            ("SignedBy without keys", ("enclave.example", SignedBy([]), {})),
            ("AuthorizedBy that is not callable", ("enclave.example", AuthorizedBy("allow"), {})),  # type: ignore[arg-type]
            ("EmbeddedConfig without bytes", ("enclave.example", EmbeddedConfig(b""), {})),
            ("invalid policy", ("enclave.example", RepoPin("org/repo"), {"policy": bad_policy()})),
            ("policy of another type", ("enclave.example", RepoPin("org/repo"), {"policy": "strict"})),
            ("invalid project", ("enclave.example", EitherPin("org/repo", "not a reference"), {})),
            (
                "userinfo in the proxy URL",
                (
                    "enclave.example",
                    RepoPin("org/repo"),
                    {"transport": EHBP("https://u:p@proxy.example/v1/")},
                ),
            ),
            (
                "query in the proxy URL",
                (
                    "enclave.example",
                    RepoPin("org/repo"),
                    {"transport": EHBP("https://proxy.example/v1/?x=1")},
                ),
            ),
            (
                "fragment in the proxy URL",
                ("enclave.example", RepoPin("org/repo"), {"transport": EHBP("https://proxy.example/v1/#f")}),
            ),
            (
                "empty query in the proxy URL",
                ("enclave.example", RepoPin("org/repo"), {"transport": EHBP("https://proxy.example/v1?")}),
            ),
        ],
    )
    def test_rejects_invalid_options_before_any_io(
        self, network: Network, name: str, args: tuple[str, Trust, dict[str, object]]
    ) -> None:
        """Every option is checked before the enclave is contacted."""
        host, trust, options = args
        with pytest.raises(ConfigurationError) as err:
            EnclaveHTTPClient(host, trust, **options)  # type: ignore[arg-type]
        assert network.requests == [], name
        assert ":p@" not in str(err.value)

    @pytest.mark.parametrize("not_a_trust", ["org/repo", "", None, Pin(repo="org/repo"), RepoPin, {"repo": "org/repo"}])
    def test_rejects_anything_but_a_trust_before_any_io(self, network: Network, not_a_trust: object) -> None:
        """A bare reference string or a verifier pin is refused rather than read as an empty trust."""
        network.serve("enclave.example")
        with pytest.raises(ConfigurationError, match="trust must be a RepoPin, ProjectPin, SignedBy, AuthorizedBy"):
            EnclaveHTTPClient("enclave.example", not_a_trust, transport=EHBP())  # type: ignore[arg-type]
        assert network.requests == []
        assert network.pins == []

    @pytest.mark.parametrize("not_a_reference", [123, b"org/repo"])
    def test_rejects_a_reference_of_another_type_before_any_io(self, network: Network, not_a_reference: object) -> None:
        network.serve("enclave.example")
        for trust in (RepoPin(not_a_reference), ProjectPin(not_a_reference)):  # type: ignore[arg-type]
            with pytest.raises(ConfigurationError, match="must be a string or None"):
                EnclaveHTTPClient("enclave.example", trust, transport=EHBP())
        assert network.requests == []

    def test_verifies_before_returning(self, network: Network) -> None:
        with pytest.raises(NetworkError, match="no network"):
            EnclaveHTTPClient("enclave.example", RepoPin("org/repo"))
        assert network.hosts() == ["enclave.example", "enclave.example"], (
            "the enclave is verified before the client is returned, once more after a failure"
        )
        document = network.serve("enclave.example")
        client = EnclaveHTTPClient("enclave.example", RepoPin("org/repo"), transport=EHBP())
        assert last_facts(client) is document
        assert facts_of(client.ensure_verified()) is document
        assert network.hosts() == ["enclave.example"]
        assert facts_of(client.reverify()) is document
        assert network.hosts() == ["enclave.example"]
        client.close()

    def test_reports_its_enclave_trust_and_base_url(self, network: Network) -> None:
        trust = EitherPin("org/repo@v1@sha256:" + "a" * 64, "org/project@v2")
        network.serve("enclave.example:8443")
        client = EnclaveHTTPClient("enclave.example:8443", trust, transport=EHBP("https://proxy.example/v1"))
        assert client.enclave == "enclave.example:8443", "the enclave, not the proxy"
        assert client.trust == trust
        assert network.pins == [Pin(repo=trust.repo, project=trust.project)], (
            "the verifier receives each pin in its own namespace"
        )
        assert client.base_url == "https://proxy.example/v1/"
        client.close()
        network.serve("enclave.example")
        with EnclaveHTTPClient("enclave.example", RepoPin("org/repo"), transport=EHBP()) as repository:
            assert repository.trust == RepoPin("org/repo")
            assert network.pins[-1] == Pin(repo="org/repo"), "a repository pin never doubles as a project pin"
        network.serve("enclave.example")
        with EnclaveHTTPClient("enclave.example", ProjectPin("org/project"), transport=EHBP()) as registry:
            assert registry.trust == ProjectPin("org/project")
            assert network.pins[-1] == Pin(project="org/project")
            assert registry.base_url == "https://enclave.example/"

    def test_requests_go_through_every_layer(self, network: Network) -> None:
        network.serve("enclave.example")
        network.ehbp.reply = lambda request, body: (
            200,
            json.dumps(
                {
                    "path": request.url.path,
                    "body": body.decode(),
                    "enclave": request.headers.get(ENCLAVE_URL_HEADER, ""),
                }
            ).encode(),
        )
        network.handler = network.ehbp.handle
        client = EnclaveHTTPClient(
            "enclave.example",
            RepoPin("org/repo"),
            transport=EHBP("https://proxy.example/v1/"),
        )
        reply = client.http_client.post("https://proxy.example/v1/chat/completions", json={"model": "m"}).json()
        assert reply["path"] == "/v1/chat/completions"
        assert json.loads(reply["body"]) == {"model": "m"}, "the enclave client adds no cache secret"
        reply = client.http_client.post(
            "https://proxy.example/v1/chat/completions", json={"model": "m", "user_cache_secret": ""}
        ).json()
        assert json.loads(reply["body"]) == {"model": "m", "user_cache_secret": ""}, "nor changes one"
        assert reply["enclave"] == "https://enclave.example"
        assert network.ehbp.requests[-1].read() != b'{"model":"m"}', "the body was sealed"
        for target in (
            "https://elsewhere.example/v1/models",
            "http://enclave.example/v1/models",
            "https://proxy.example:8443/v1/",
        ):
            with pytest.raises(ConfigurationError, match="refusing to send request"):
                client.http_client.get(target)
        client.close()

    def test_key_rotation_is_recovered_once(self, network: Network) -> None:
        first = network.serve("enclave.example", tag="first")
        network.handler = network.ehbp.handle
        client = EnclaveHTTPClient("enclave.example", RepoPin("org/repo"), transport=EHBP())
        assert last_facts(client) is first
        assert client.http_client.post("https://enclave.example/v1/x", content=b"hello").content == b"echo:hello"
        network.ehbp.rotated = True
        rotated = EHBPServer()
        second = network.serve("enclave.example", tag="second", hpke=rotated.public_key_hex)
        sealed = 0

        def dispatch(request: httpx.Request) -> httpx.Response:
            # The first sealed attempt reaches the rotated server, which refuses it; the replay reaches the new one.
            nonlocal sealed
            sealed += 1
            return network.ehbp.handle(request) if sealed == 1 else rotated.handle(request)

        network.handler = dispatch
        assert (
            client.http_client.post("https://enclave.example/v1/x", content=iter([b"again"])).content == b"echo:again"
        )
        assert last_facts(client) is second, "the rejection re-verified and the replay went out under the new key"
        assert len(rotated.plaintexts) == 1
        assert rotated.plaintexts[0] == b"again"
        client.close()

    def test_tls_mode_refuses_plaintext_and_ehbp_refuses_upgrades_before_verifying(self, network: Network) -> None:
        network.serve("enclave.example")
        sealed = EnclaveHTTPClient("enclave.example", RepoPin("org/repo"), transport=EHBP())
        network.requests = []
        with pytest.raises(ConfigurationError, match="EHBP seals only"):
            sealed.http_client.get("https://enclave.example/v1/realtime", headers={"Upgrade": "websocket"})
        assert network.requests == [], "EHBP refuses an upgrade before verifying"
        sealed.close()
        pinned = EnclaveHTTPClient("enclave.example", RepoPin("org/repo"))
        with pytest.raises(ConfigurationError, match="refusing to send request"):
            pinned.http_client.get("http://enclave.example/v1/models")
        pinned.close()

    def test_no_cache_secret_is_resolved(self, network: Network, monkeypatch: pytest.MonkeyPatch) -> None:
        def resolve(explicit: str | None) -> str:
            raise AssertionError("an enclave client uses only the option")

        monkeypatch.setattr(_cachesecret, "resolve", resolve)
        network.serve("enclave.example")
        EnclaveHTTPClient("enclave.example", RepoPin("org/repo"), transport=EHBP()).close()

    def test_closed_client_refuses(self, network: Network) -> None:
        network.serve("enclave.example")
        client = EnclaveHTTPClient("enclave.example", RepoPin("org/repo"), transport=EHBP())
        client.close()
        assert last_facts(client) is not None, "closing keeps the last attempt, which needs no I/O to read"
        with pytest.raises(ConfigurationError, match=CLIENT_CLOSED):
            client.ensure_verified()
        with pytest.raises(RuntimeError, match="closed"):
            client.http_client.get("https://enclave.example/v1/models")

    @pytest.mark.parametrize("recovers", [True, False], ids=["recovers", "still-fails"])
    def test_failed_reverify_discards_the_cached_verification(self, network: Network, recovers: bool) -> None:
        network.serve("enclave.example", tag="first")
        network.handler = network.ehbp.handle
        client = EnclaveHTTPClient("enclave.example", RepoPin("org/repo"), transport=EHBP())
        network.documents["enclave.example"] = AttestationError("document fails verification")
        with pytest.raises(AttestationError, match="fails verification"):
            client.reverify()
        assert last_facts(client) is None, "the last verification is the failure, not the earlier success"
        assert isinstance(last_error(client), AttestationError)
        network.requests = []
        if recovers:
            second = network.serve("enclave.example", tag="second")
            assert client.http_client.post("https://enclave.example/v1/x", content=b"hi").content == b"echo:hi"
            assert last_facts(client) is second, "the request verified again first"
        else:
            with pytest.raises(AttestationError, match="fails verification"):
                client.http_client.post("https://enclave.example/v1/x", content=b"hi")
            assert {r.url.path for r in network.requests} == {ATTESTATION_PATH}, "nothing was sent"
            assert last_facts(client) is None, "the failed attempt is the last one"
        client.close()

    def test_failed_reverify_keeps_the_cached_verification_on_a_network_error(self, network: Network) -> None:
        first = network.serve("enclave.example", tag="first")
        network.handler = network.ehbp.handle
        client = EnclaveHTTPClient("enclave.example", RepoPin("org/repo"), transport=EHBP())
        network.documents["enclave.example"] = NetworkError("attestation source unreachable")
        with pytest.raises(NetworkError, match="unreachable"):
            client.reverify()
        assert last_facts(client) is None, "the failed attempt is the last one, though it keeps the cached one"
        assert isinstance(last_error(client), NetworkError)
        assert facts_of(client.ensure_verified()) is first
        network.requests = []
        assert client.http_client.post("https://enclave.example/v1/x", content=b"hi").content == b"echo:hi"
        assert ATTESTATION_PATH not in {r.url.path for r in network.requests}, "no new verification was needed"
        client.close()

    def test_expired_document_is_rejected(self, network: Network) -> None:
        network.serve("enclave.example", deadline=datetime.now(UTC) - timedelta(seconds=1))
        with pytest.raises(AttestationError, match="expired"):
            EnclaveHTTPClient("enclave.example", RepoPin("org/repo"), transport=EHBP())

    def test_verification_check_rejection(self, network: Network) -> None:
        network.serve("enclave.example")
        seen: list[str] = []

        def check(v: VerifiedFacts) -> None:
            seen.append(v.code_tag)
            raise RuntimeError("rejected by the test")

        with pytest.raises(AttestationError, match="rejected by the test"):
            EnclaveHTTPClient("enclave.example", RepoPin("org/repo"), transport=EHBP(), verification_check=check)
        assert seen == ["enclave.example"], "a rejection isn't retried"


class TestRouterClient:
    @pytest.mark.parametrize(
        "options",
        [
            {"transport": "quic"},
            {"transport": EHBP("http://proxy.example/v1/")},
            {"transport": EHBP("https://u:p@proxy.example/v1/")},
            {"transport": EHBP("https://proxy.example/v1/?x=1")},
            {"policy": bad_policy()},
        ],
    )
    def test_rejects_invalid_options_before_discovery(self, network: Network, options: dict[str, object]) -> None:
        with pytest.raises(ConfigurationError):
            RouterHTTPClient(**options)  # type: ignore[arg-type]
        assert network.requests == []

    def test_names_the_transport_it_takes(self, network: Network) -> None:
        with pytest.raises(ConfigurationError, match="transport must be a TLS or EHBP value, not str"):
            RouterHTTPClient(transport="ehbp")  # type: ignore[arg-type]

    def test_discovers_and_verifies_the_fallback(self, network: Network) -> None:
        with pytest.raises(NetworkError):
            RouterHTTPClient(transport=EHBP())
        assert network.hosts() == ["atc.tinfoil.sh", _router.FALLBACK_HOST, _router.FALLBACK_HOST], (
            "the fallback's verification has one retry"
        )

    def test_keeps_the_first_router_that_verifies(self, network: Network) -> None:
        network.routers = ["a.example", "b.example"]
        chosen = network.serve("b.example")
        client = RouterHTTPClient(transport=EHBP("http://localhost:8080/v1/"), user_cache_secret="s")
        assert client.enclave == "b.example"
        assert not hasattr(client, "trust"), "a router's trust is fixed, not the caller's"
        assert not hasattr(client, "pin")
        assert set(network.pins) == {Pin(repo=_router.DEFAULT_ROUTER_NAME, project=_router.DEFAULT_ROUTER_NAME)}, (
            "every candidate is verified against the router's name in both namespaces"
        )
        assert last_facts(client) is chosen
        assert client.base_url == "http://localhost:8080/v1/"
        assert network.hosts() == ["atc.tinfoil.sh", "atc.tinfoil.sh"], (
            "each candidate's document comes with it, and the chosen one is not verified again"
        )
        for target in (
            "https://localhost:8080/v1/models",
            "http://localhost:8081/v1/models",
            "http://127.0.0.1:8080/v1/models",
            "http://b.example/v1/models",
        ):
            with pytest.raises(ConfigurationError, match="refusing to send request"):
                client.http_client.get(target)
        client.close()

    def test_failed_reverify_verifies_the_same_router_again(self, network: Network) -> None:
        network.routers = ["a.example", "b.example"]
        network.handler = network.ehbp.handle
        network.serve("b.example", tag="first")
        client = RouterHTTPClient(transport=EHBP(), user_cache_secret="s")
        assert client.enclave == "b.example"
        network.documents["b.example"] = AttestationError("document fails verification")
        with pytest.raises(AttestationError, match="fails verification"):
            client.reverify()
        assert last_facts(client) is None
        network.hosts()
        second = network.serve("b.example", tag="second")
        assert client.http_client.post("https://b.example/v1/x", content=b"hi").content == b"echo:hi"
        assert facts_of(client.ensure_verified()) is second
        assert network.hosts() == ["b.example", "b.example"], "the same router verified again, without discovery"
        client.close()


class TestGatewayClient:
    @pytest.mark.parametrize(
        "options",
        [
            {"url": "http://gateway.example/v1/"},
            {"url": "https://:443/v1/"},
            {"url": "https://u:hunter2@gateway.example/v1/"},
            {"url": "https://gateway.example/v1/?x=1"},
            {"url": "https://gateway.example/v1/#f"},
            {"url": "/v1/"},
            {"model_pins": {"m": ModelPin(project="acme/m")}},
            {"model_pins": {"m": ModelPin(project="tinfoilsh/m")}},
            {"model_pins": {"m": ModelPin(project="tinfoil-inference/m@")}},
            {"model_pins": {"m": ModelPin()}},
            {"policy": bad_policy()},
            {"policy": "strict"},
            {"model_pins": {"m": ModelPin(project="tinfoil-inference/m", policy=bad_policy())}},
            {"model_pins": {"m": "tinfoil-inference/m"}},
            {"model_pins": {"m": ModelPin(project="tinfoil-inference/m", policy=Policy())}, "policy": bad_policy()},
        ],
    )
    def test_rejects_invalid_options(self, network: Network, options: dict[str, object]) -> None:
        with pytest.raises(ConfigurationError) as err:
            GatewayHTTPClient(**{"catalog": dict, "model_pins": PINS, **options})  # type: ignore[arg-type]
        assert network.requests == []
        assert "hunter2" not in str(err.value), "a refused gateway URL is never echoed"

    def test_refused_gateway_url_is_not_echoed(self, network: Network) -> None:
        with pytest.raises(ConfigurationError) as err:
            GatewayHTTPClient(model_pins=PINS, url="https://u:hunter2@gateway.example/v1/", catalog=dict)
        assert str(err.value) == GATEWAY_URL_INVALID

    @pytest.mark.parametrize("url", ["https://gateway.example/v1/?", "https://gateway.example/v1/#"])
    def test_refuses_a_bare_query_or_fragment_delimiter(self, network: Network, url: str) -> None:
        with pytest.raises(ConfigurationError) as err:
            GatewayHTTPClient(model_pins=PINS, url=url, catalog=dict)
        assert str(err.value) == GATEWAY_URL_INVALID
        assert network.requests == []

    def test_does_no_network_io_before_returning(self, network: Network) -> None:
        def unreachable(_: httpx.Request) -> httpx.Response:
            raise NetworkError("gateway unreachable")

        network.handler = unreachable
        client = GatewayHTTPClient(model_pins=PINS, url="https://gateway.example")
        assert network.requests == [], "a gateway client is built without network I/O"
        assert client.base_url == "https://gateway.example/"
        assert client.replicas() == []
        with pytest.raises(NetworkError, match="gateway unreachable"):
            client.ensure_verified("m")
        assert network.hosts() == ["gateway.example"], "an unreachable gateway fails a model's first use"
        client.close()
        GatewayHTTPClient(model_pins=PINS, url="https://gateway.example", catalog=dict).close()
        assert network.requests == [], "and so is one with a catalog"

    @pytest.mark.parametrize(
        ("url", "root"),
        [
            (None, "https://inference-gateway.tinfoil.sh/"),
            ("https://gateway.example", "https://gateway.example/"),
            ("https://gateway.example/", "https://gateway.example/"),
            ("https://gateway.example/mount", "https://gateway.example/mount/"),
            ("https://gateway.example/mount/", "https://gateway.example/mount/"),
            ("https://gateway.example:8443/a/b", "https://gateway.example:8443/a/b/"),
        ],
    )
    def test_joins_its_endpoints_under_its_url(
        self, network: Network, monkeypatch: pytest.MonkeyPatch, url: str | None, root: str
    ) -> None:
        """The gateway's URL is its origin or the URL that it is mounted under: the request for a replica, the
        attestation relay, the model list and an OpenAI client's requests all join under it, as under an ``EHBP``
        proxy URL, whether or not it has a path and ends with a slash."""
        from tinfoil import OpenAIClient

        models = b'{"object": "list", "data": [{"id": "m", "object": "model", "created": 0, "owned_by": "tinfoil"}]}'

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path.endswith("/models"):
                return response(200, models, {"Content-Type": "application/json"})
            raise NetworkError("the gateway names no replica")

        network.handler = handler
        client = GatewayHTTPClient(model_pins=PINS, url=url, user_cache_secret="s")
        assert network.requests == [], "a gateway client is built without network I/O"
        assert client.base_url == root
        sent: list[str] = []
        handle = client._transport.handle_request

        def record(request: httpx.Request) -> httpx.Response:
            sent.append(str(request.url))
            return handle(request)

        monkeypatch.setattr(client._transport, "handle_request", record)
        openai_client = OpenAIClient(client, api_key="k", max_retries=0)
        assert openai_client.base_url == root + "v1/"
        with pytest.raises(NetworkError, match="the gateway names no replica"):
            openai_client.chat.completions.create(model="m", messages=[{"role": "user", "content": "hello"}])
        assert sent == [root + "v1/chat/completions"], "the request joins the API path under the gateway's URL"
        [asked] = network.requests
        assert str(asked.url).startswith(root + "replica-attestation?nonce="), "a replica is asked for under the URL"

        network.requests = []
        assert [model.id for model in openai_client.models.list()] == ["m"], "the model list is the gateway's answer"
        assert [str(r.url) for r in network.requests] == [root + "v1/models"], "and is asked for as it is"

        network.requests = []
        network.replicas = ["replica-1"]
        network.serve("replica-1")
        client.ensure_verified("m")
        client.reverify("m")
        selected, relayed = (str(r.url) for r in network.requests)
        assert selected.startswith(root + "replica-attestation?nonce=")
        assert relayed.startswith(root + ".well-known/tinfoil-attestation?nonce="), (
            "a named replica's attestation is relayed under the URL"
        )
        assert relayed.endswith("&enclave=replica-1"), "with its label as the enclave"
        openai_client.close()

    def test_serves_pinned_models_without_network(self, network: Network) -> None:
        entries: Catalog = {
            "pinned": CatalogEntry(project="tinfoil-inference/pinned", hosts=("a.example",)),
            "unpinned": CatalogEntry("tinfoilsh/unpinned", ("b.example",)),
            "project": CatalogEntry(project="tinfoil-inference/project", hosts=("c.example",)),
        }
        client = GatewayHTTPClient(
            catalog=lambda: entries,
            model_pins={
                "pinned": ModelPin(project="tinfoil-inference/pinned@v1"),
                "absent": ModelPin(project="tinfoil-inference/absent"),
            },
            user_cache_secret="test-secret",
        )
        assert client.base_url == "https://inference-gateway.tinfoil.sh/"
        assert client.replicas() == [], "a model's replicas are verified on its first request"
        with pytest.raises(ConfigurationError, match='model "unpinned" is not pinned'):
            client.ensure_verified("unpinned")
        with pytest.raises(ConfigurationError, match='model "unpinned" is not pinned'):
            client.http_client.post(client.base_url + "chat/completions", json={"model": "unpinned"})
        assert client.replicas() == [], "no replica is verified for an unpinned model"
        assert network.requests == [], "no replica is contacted for an unpinned model"
        with pytest.raises(ConfigurationError, match="refusing to send request"):
            client.http_client.get("https://elsewhere.example/v1/models")
        client.close()

    def test_verifies_a_replica_through_the_gateway(self, network: Network) -> None:
        entries: Catalog = {"m": CatalogEntry(project="tinfoil-inference/m", hosts=("replica.example",))}
        network.serve("replica.example")
        client = GatewayHTTPClient(
            model_pins=PINS, url="https://gateway.example/", catalog=lambda: entries, user_cache_secret="s"
        )
        verified = facts_of(client.ensure_verified("m"))
        assert verified.code_tag == "replica.example"
        assert network.pins == [Pin(project="tinfoil-inference/m")], "a model pin names its project only"
        assert [v.reference for v in client.replicas()] == ["tinfoil-inference/m"]
        fetched = network.requests[-1]
        assert fetched.url.host == "gateway.example", "attestation is fetched through the gateway"
        assert fetched.url.params["enclave"] == "replica.example"
        assert [v.host for v in client.replicas()] == ["replica.example"]
        client.close()
        with pytest.raises(ConfigurationError, match="closed"):
            client.ensure_verified("m")

    @REPO_PIN_DEPRECATED
    @pytest.mark.parametrize(
        ("collateral", "want"),
        [
            # A registry project named like the pinned repository has an unrelated owner.
            (FORMAT_V3, "only a GitHub repository is pinned"),
            # The pinned repository's own collateral satisfies the pin and reaches its reference values, which
            # this document lacks.
            (FORMAT_V2, "sigstore-code/v1 reference-values entry"),
        ],
    )
    def test_a_pinned_model_is_verified_against_its_repository_only(
        self, network: Network, monkeypatch: pytest.MonkeyPatch, collateral: str, want: str
    ) -> None:
        def verify(self: Verifier, doc: bytes, nonce: bytes, pin: Pin) -> VerificationReport:
            network.pins.append(pin)
            _, document = document_builder.build(nonce, collateral_format=collateral, collateral_entries=[])
            return _REAL_VERIFY(Verifier(), document, nonce, pin)

        monkeypatch.setattr(Verifier, "verify_v3", verify)
        entries: Catalog = {"m": CatalogEntry("tinfoilsh/m", ("replica.example",), "tinfoil-inference/m")}
        network.serve("replica.example")
        client = GatewayHTTPClient(
            model_pins={"m": ModelPin("tinfoilsh/m")},
            url="https://gateway.example/",
            catalog=lambda: entries,
            user_cache_secret="s",
        )
        with pytest.raises(AttestationError) as rejected:
            client.http_client.post(client.base_url + "chat/completions", json={"model": "m"})
        assert isinstance(rejected.value.__cause__, VerificationError)
        assert rejected.value.__cause__.layer == LAYER_PROVENANCE
        assert re.search(want, str(rejected.value.__cause__)), rejected.value.__cause__
        assert set(network.pins) == {Pin(repo="tinfoilsh/m")}, "every attempt pins the repository only"
        assert not any(r.url.path.endswith("/chat/completions") for r in network.requests), "the body is not sent"
        client.close()

    @pytest.mark.parametrize(
        ("collateral", "want"),
        [
            # A GitHub repository named like the pinned project has an unrelated owner.
            (FORMAT_V2, "only a registry project is pinned"),
            # The pinned project's own collateral satisfies the pin and reaches its config, which this document
            # lacks.
            (FORMAT_V3, "no 'tinfoil-config' reference-values entry"),
        ],
    )
    def test_a_project_pin_is_verified_against_its_project_only(
        self, network: Network, monkeypatch: pytest.MonkeyPatch, collateral: str, want: str
    ) -> None:
        def verify(self: Verifier, doc: bytes, nonce: bytes, pin: Pin) -> VerificationReport:
            network.pins.append(pin)
            _, document = document_builder.build(nonce, collateral_format=collateral, collateral_entries=[])
            return _REAL_VERIFY(Verifier(), document, nonce, pin)

        monkeypatch.setattr(Verifier, "verify_v3", verify)
        entries: Catalog = {"m": CatalogEntry("tinfoil-inference/m", ("replica.example",), "tinfoil-inference/m")}
        network.serve("replica.example")
        client = GatewayHTTPClient(
            model_pins=PINS, url="https://gateway.example/", catalog=lambda: entries, user_cache_secret="s"
        )
        with pytest.raises(AttestationError) as rejected:
            client.http_client.post(client.base_url + "chat/completions", json={"model": "m"})
        assert isinstance(rejected.value.__cause__, VerificationError)
        assert rejected.value.__cause__.layer == LAYER_PROVENANCE
        assert re.search(want, str(rejected.value.__cause__)), rejected.value.__cause__
        assert set(network.pins) == {Pin(project="tinfoil-inference/m")}, "every attempt pins the project only"
        assert not any(r.url.path.endswith("/chat/completions") for r in network.requests), "the body is not sent"
        client.close()

    def test_a_project_pin_is_verified_against_its_complete_reference(
        self, network: Network, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The verifier receives the pinned revision and digest; one that the replica's config doesn't match fails
        verification, and the request body is not sent."""
        pinned = "tinfoil-inference/m@v1@sha256:" + "ab" * 32
        served = {"replica.example": pinned}

        def verify(self: Verifier, doc: bytes, nonce: bytes, pin: Pin) -> VerificationReport:
            if pin.project != served[doc.decode()]:
                network.pins.append(pin)
                raise VerificationError(LAYER_PROVENANCE, "config revision or digest differs from the pin")
            return network.verify(doc, nonce, pin)

        monkeypatch.setattr(Verifier, "verify_v3", verify)
        entries: Catalog = {"m": CatalogEntry(project="tinfoil-inference/m", hosts=("replica.example",))}
        network.serve("replica.example")
        policy = Policy(freshness_max_age=timedelta(hours=1))
        client = GatewayHTTPClient(
            model_pins={"m": ModelPin(project=pinned, policy=policy)},
            url="https://gateway.example/",
            catalog=lambda: entries,
            user_cache_secret="s",
        )
        client.ensure_verified("m")
        assert network.pins == [Pin(project=pinned)], "the complete reference is pinned"
        [replica] = client.replicas()
        assert replica.reference == pinned
        client.close()

        network.pins, network.requests = [], []
        served["replica.example"] = "tinfoil-inference/m@v2@sha256:" + "cd" * 32
        client = GatewayHTTPClient(
            model_pins={"m": ModelPin(project=pinned)},
            url="https://gateway.example/",
            catalog=lambda: entries,
            user_cache_secret="s",
        )
        with pytest.raises(AttestationError, match="differs from the pin"):
            client.http_client.post(client.base_url + "chat/completions", json={"model": "m"})
        assert set(network.pins) == {Pin(project=pinned)}
        assert not any(r.url.path.endswith("/chat/completions") for r in network.requests), "the body is not sent"
        client.close()

    def test_a_project_pin_whose_entry_names_only_a_repository_contacts_nothing(self, network: Network) -> None:
        entries: Catalog = {"m": CatalogEntry("tinfoilsh/m", ("replica.example",))}
        network.serve("replica.example")
        client = GatewayHTTPClient(
            model_pins=PINS, url="https://gateway.example/", catalog=lambda: entries, user_cache_secret="s"
        )
        with pytest.raises(ConfigurationError, match='model "m" has no valid bare tinfoil-inference/ project'):
            client.http_client.post(client.base_url + "chat/completions", json={"model": "m"})
        with pytest.raises(ConfigurationError, match='model "m" has no valid bare tinfoil-inference/ project'):
            client.ensure_verified("m")
        assert network.requests == [], "no replica is contacted"
        assert client.replicas() == []
        client.close()

    def test_a_catalog_project_that_differs_from_the_pin_uses_no_cached_replica(self, network: Network) -> None:
        entries: Catalog = {"m": CatalogEntry(project="tinfoil-inference/m", hosts=("replica.example",))}
        network.serve("replica.example")
        client = GatewayHTTPClient(
            model_pins=PINS, url="https://gateway.example/", catalog=lambda: entries, user_cache_secret="s"
        )
        network.handler = network.ehbp.handle
        client.http_client.post(client.base_url + "chat/completions", json={"model": "m"})
        assert [v.host for v in client.replicas()] == ["replica.example"], "the replica is cached"
        entries = {"m": CatalogEntry(project="tinfoil-inference/other", hosts=("replica.example",))}
        network.requests = []
        want = 'model "m": expected project "tinfoil-inference/m", gateway offered "tinfoil-inference/other"'
        with pytest.raises(AttestationError, match=want):
            client.http_client.post(client.base_url + "chat/completions", json={"model": "m"})
        with pytest.raises(AttestationError, match=want):
            client.ensure_verified("m")
        assert network.requests == [], "no evidence is fetched and no body is sent"
        client.close()

    def test_a_project_pin_and_an_unpinned_model_of_one_project_are_verified_independently(
        self, network: Network
    ) -> None:
        entries: Catalog = {
            "pinned": CatalogEntry(project="tinfoil-inference/m", hosts=("replica.example",)),
            "unpinned": CatalogEntry(project="tinfoil-inference/m", hosts=("replica.example",)),
        }
        network.serve("replica.example")
        client = GatewayHTTPClient(
            model_pins={
                "pinned": ModelPin(project="tinfoil-inference/m", policy=Policy(freshness_max_age=timedelta(hours=1)))
            },
            url="https://gateway.example/",
            catalog=lambda: entries,
            user_cache_secret="s",
        )
        client.ensure_verified("pinned")
        client.ensure_verified("unpinned")
        assert network.pins == [Pin(project="tinfoil-inference/m")] * 2, "each is verified on its own"
        assert sorted((v.host, v.reference, v.pinned_model) for v in client.replicas()) == [
            ("replica.example", "tinfoil-inference/m", "pinned"),
            ("replica.example", "tinfoil-inference/m", "unpinned"),
        ]
        client.close()

    @REPO_PIN_DEPRECATED
    def test_a_repository_pin_still_serves_its_model(self, network: Network) -> None:
        entries: Catalog = {"m": CatalogEntry("tinfoilsh/m", ("replica.example",), "tinfoil-inference/m")}
        network.serve("replica.example")
        client = GatewayHTTPClient(
            model_pins={"m": ModelPin("tinfoilsh/m")},
            url="https://gateway.example/",
            catalog=lambda: entries,
            user_cache_secret="s",
        )
        network.handler = network.ehbp.handle
        client.http_client.post(client.base_url + "chat/completions", json={"model": "m"})
        assert network.pins == [Pin(repo="tinfoilsh/m")], "the entry's project is not used"
        assert [v.reference for v in client.replicas()] == ["tinfoilsh/m"]
        entries = {"m": CatalogEntry("tinfoilsh/other", ("replica.example",))}
        network.requests = []
        with pytest.raises(AttestationError, match='expected repository "tinfoilsh/m", gateway offered'):
            client.http_client.post(client.base_url + "chat/completions", json={"model": "m"})
        assert network.requests == [], "no evidence is fetched and no body is sent"
        client.close()

    def test_verifies_an_unpinned_model_against_its_catalog_project(self, network: Network) -> None:
        entries: Catalog = {"m": CatalogEntry(project="tinfoil-inference/m", hosts=("replica.example",))}
        network.serve("replica.example")
        client = GatewayHTTPClient(url="https://gateway.example/", catalog=lambda: entries, user_cache_secret="s")
        client.ensure_verified("m")
        assert network.pins == [Pin(project="tinfoil-inference/m")], "the project is the only pin"
        assert [v.reference for v in client.replicas()] == ["tinfoil-inference/m"]
        client.close()

    def test_failed_refresh_discards_the_replicas_verification(self, network: Network) -> None:
        entries: Catalog = {"m": CatalogEntry(project="tinfoil-inference/m", hosts=("replica.example",))}
        first = network.serve("replica.example", deadline=datetime.now(UTC) + timedelta(seconds=0.2))
        client = GatewayHTTPClient(
            model_pins=PINS, url="https://gateway.example/", catalog=lambda: entries, user_cache_secret="s"
        )
        client.ensure_verified("m")
        [entry] = client.replicas()
        assert entry.host == "replica.example"
        assert facts_of(entry.last_attempt[0]) is first
        assert entry.current is entry.last_attempt[0], "the fresh verification is the replica's current one"
        time.sleep(0.25)
        network.documents["replica.example"] = AttestationError("document fails verification")
        with pytest.raises(AttestationError, match="fails verification") as failed:
            client.ensure_verified("m")
        [entry] = client.replicas()
        assert entry.last_attempt == (None, failed.value), (
            "the replica's earlier success is not kept once a later attempt fails"
        )
        assert entry.current is None, "the attestation failure discarded the replica's verification"
        network.serve("replica.example", tag="second")
        assert facts_of(client.ensure_verified("m")).code_tag == "second"
        client.close()


CHAT = "https://gateway.example/v1/chat/completions"
KEYED = {"model": "m", "prompt_cache_key": "k", "messages": [{"role": "user", "content": "hello"}]}
"""A chat request that carries a cache prefix."""


def fixed_status(status: int) -> Handler:
    return lambda _: response(status)


def paths(network: Network) -> list[str]:
    """The paths of the requests that the network received, which it then forgets."""
    seen = [request.url.path for request in network.requests]
    network.requests = []
    return seen


class TestGatewaySelects:
    """A gateway client without a catalog: the gateway selects a caller's replica, and the client verifies it."""

    def test_a_request_without_a_remembered_replica_asks_the_gateway_for_one(self, network: Network) -> None:
        network.replicas = ["replica-1"]
        network.serve("replica-1")
        network.handler = network.ehbp.handle
        client = GatewayHTTPClient(model_pins=PINS, url="https://gateway.example/", user_cache_secret=SPEC_SECRET)
        reply = client.http_client.post(CHAT, json=KEYED, headers={"Authorization": "Bearer one"})
        assert reply.content.startswith(b"echo:")
        asked, sealed = network.requests
        assert asked.url.path == REPLICA_ATTESTATION_PATH
        assert list(asked.url.params.keys()) == ["nonce"]
        hints = sealed.headers[CACHE_HINTS_HEADER]
        assert hints.startswith("v=1; p=2887dac03c29918ecc3f73d87cbdcb32; k="), "the specification's partition token"
        assert (asked.headers[MODEL_HEADER], asked.headers["Authorization"], asked.headers[CACHE_HINTS_HEADER]) == (
            "m",
            "Bearer one",
            hints,
        )
        for request in (asked, sealed):
            assert {name: request.headers[name] for name in attestation_headers()} == attestation_headers(), (
                "every request to the gateway carries the SDK's name and version"
            )
        assert network.nonces == [bytes.fromhex(asked.url.params["nonce"])], (
            "the answer's document is verified as one fetched for the request's nonce"
        )
        assert network.pins == [Pin(project="tinfoil-inference/m")]
        assert str(sealed.url) == CHAT
        assert sealed.headers[SEAL_HEADER] == "replica-1"
        assert sealed.headers[ENCLAVE_URL_HEADER] == "https://replica-1"
        assert ENCAPSULATED_KEY_HEADER in sealed.headers
        assert json.loads(network.ehbp.plaintexts[-1]) == {**KEYED, **SPEC_MEMBERS}, (
            "the replica's key opens the body, which carries the values derived from the secret"
        )
        assert network.hosts() == ["gateway.example"] * 2, "the label is never resolved or connected to"

        later = {**KEYED, "messages": [*KEYED["messages"], {"role": "assistant", "content": "hi"}]}
        for authorization in ("Bearer one", "Bearer two"):
            client.http_client.post(CHAT, json=later, headers={"Authorization": authorization})
        grown = network.requests[0].headers[CACHE_HINTS_HEADER]
        assert grown != hints
        assert grown.partition("; n=")[0] == hints.partition("; n=")[0]
        assert paths(network) == ["/v1/chat/completions"] * 2, (
            "a later turn, whose hints differ only in the size, goes to the remembered replica under any credential"
        )

        for other in ({**KEYED, "prompt_cache_key": "another"}, {"model": "m", "messages": []}):
            client.http_client.post(CHAT, json=other, headers={"Authorization": "Bearer one"})
            assert network.requests[0].headers[CACHE_HINTS_HEADER] == network.requests[1].headers[CACHE_HINTS_HEADER]
            assert paths(network) == [REPLICA_ATTESTATION_PATH, "/v1/chat/completions"], "other hints ask the gateway"
        assert len(network.pins) == 1, "a replica that is already verified is not verified again"

        client.http_client.post("https://gateway.example/v1/embeddings", json={"model": "m", "input": "x"})
        asked = network.requests[0]
        assert asked.url.path == REPLICA_ATTESTATION_PATH
        for name in ("Authorization", CACHE_HINTS_HEADER):
            assert name not in asked.headers, "a request without a credential or hints asks without them"
        client.http_client.post("https://gateway.example/v1/embeddings", json={"model": "m", "input": "y"})
        assert paths(network)[2:] == ["/v1/embeddings"], "and is remembered by its model alone"
        assert [(v.host, v.models) for v in client.replicas()] == [("replica-1", ("m",))]
        client.close()

    def test_remembers_a_bounded_number_of_requests(self, network: Network, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(_gateway, "MAX_REMEMBERED", 2)
        network.replicas = ["replica-1"]
        network.serve("replica-1")
        network.handler = network.ehbp.handle
        client = GatewayHTTPClient(model_pins=PINS, url="https://gateway.example/", user_cache_secret="s")

        def asks(key: str) -> bool:
            """Whether a request with the ``prompt_cache_key`` ``key`` asks the gateway for a replica."""
            client.http_client.post(CHAT, json={**KEYED, "prompt_cache_key": key})
            return paths(network)[0] == REPLICA_ATTESTATION_PATH

        assert [asks(key) for key in ("a", "b", "a", "c")] == [True, True, False, True]
        assert not asks("a"), "an entry that was used since is kept"
        assert asks("b"), "and the one that was used least recently was given up for the new one"
        client.close()

    def test_a_replica_that_fails_verification_is_excluded(self, network: Network) -> None:
        network.replicas = ["bad", "good"]
        network.documents["bad"] = AttestationError("document fails verification")
        network.serve("good")
        network.handler = network.ehbp.handle
        client = GatewayHTTPClient(url="https://gateway.example/", user_cache_secret="s")
        assert client.http_client.post(CHAT, json={"model": "m"}).content.startswith(b"echo:")
        first, second, sealed = network.requests
        assert "exclude" not in first.url.params
        assert second.url.params["exclude"] == "bad"
        assert first.url.params["nonce"] != second.url.params["nonce"], "each request for a replica has a fresh nonce"
        assert sealed.headers[SEAL_HEADER] == "good", "nothing is sealed to the replica that failed"
        by_host = {v.host: v for v in client.replicas()}
        assert by_host["bad"].current is None
        assert isinstance(by_host["bad"].last_attempt[1], AttestationError)
        assert by_host["good"].reference == "tinfoil-inference/m", "an unpinned model's replica is verified against it"
        client.close()

        network.requests = []
        network.replicas = ["bad", "worse", "worst", "good"]
        for label in ("worse", "worst"):
            network.documents[label] = AttestationError(f"{label} fails verification")
        client = GatewayHTTPClient(url="https://gateway.example/", user_cache_secret="s")
        with pytest.raises(AttestationError, match="worst fails verification"):
            client.http_client.post(CHAT, json={"model": "m"})
        assert paths(network) == [REPLICA_ATTESTATION_PATH] * MAX_PICK_ATTEMPTS, "the gateway is asked a bounded number"
        client.close()

    def test_a_seal_redirect_replaces_the_remembered_replica(self, network: Network) -> None:
        network.replicas = ["replica-1"]
        network.serve("replica-1")
        network.serve("replica-2")

        def handler(request: httpx.Request) -> httpx.Response:
            if request.headers.get(SEAL_HEADER) == "replica-1":
                return response(412, headers={SEAL_HEADER: "replica-2"})
            return network.ehbp.handle(request)

        network.handler = handler
        client = GatewayHTTPClient(model_pins=PINS, url="https://gateway.example/", user_cache_secret="s")
        headers = {"Authorization": "Bearer one"}
        assert client.http_client.post(CHAT, json=KEYED, headers=headers).content.startswith(b"echo:")
        _, first, relayed, second = network.requests
        sealed = "/v1/chat/completions"
        assert paths(network) == [REPLICA_ATTESTATION_PATH, sealed, ATTESTATION_PATH, sealed]
        assert relayed.url.host == "gateway.example"
        assert relayed.url.params["enclave"] == "replica-2", "the named replica's document is relayed by its label"
        assert "Authorization" not in relayed.headers, "a relayed fetch carries nothing that identifies the caller"
        assert (first.headers[SEAL_HEADER], second.headers[SEAL_HEADER]) == ("replica-1", "replica-2")
        assert str(second.url) == CHAT, "the re-sealed request goes to the same URL"
        for request in (first, relayed, second):
            assert {name: request.headers[name] for name in attestation_headers()} == attestation_headers()

        client.http_client.post(CHAT, json={**KEYED, "temperature": 0.5}, headers={"Authorization": "Bearer two"})
        [direct] = network.requests
        assert direct.headers[SEAL_HEADER] == "replica-2", "later requests with these hints seal there directly"
        assert [v.host for v in client.replicas()] == ["replica-1", "replica-2"]
        client.close()

    @pytest.mark.parametrize(
        ("entry", "error", "message"),
        [
            ({}, ConfigurationError, 'model "m" has no valid bare tinfoil-inference/ project'),
            (
                {REPO_HEADER: "tinfoilsh/m"},
                ConfigurationError,
                'model "m" has no valid bare tinfoil-inference/ project',
            ),
            (
                {PROJECT_HEADER: "tinfoil-inference/other"},
                AttestationError,
                'model "m": expected project "tinfoil-inference/m", gateway offered "tinfoil-inference/other"',
            ),
        ],
        ids=["no entry", "a repository alone", "another project"],
    )
    def test_an_answer_that_the_pin_refuses_is_not_verified(
        self, network: Network, entry: dict[str, str], error: type[TinfoilError], message: str
    ) -> None:
        network.replicas = ["replica-1"]
        network.serve("replica-1")
        network.entry = entry
        client = GatewayHTTPClient(model_pins=PINS, url="https://gateway.example/", user_cache_secret="s")
        with pytest.raises(error, match=message):
            client.http_client.post(CHAT, json={"model": "m"})
        assert paths(network) == [REPLICA_ATTESTATION_PATH], "nothing is sealed"
        assert network.pins == [], "the answer's document is not verified"
        assert client.replicas() == []
        client.close()

    @pytest.mark.parametrize(
        ("status", "headers", "body"),
        [
            (404, {"Content-Type": "application/json"}, b'{"error":{"message":"model not found"}}'),
            (503, {"Content-Type": "application/json", "Retry-After": "7"}, b'{"error":{"message":"no replica"}}'),
        ],
        ids=["a model that the gateway does not serve", "a model without a healthy replica"],
    )
    @pytest.mark.asyncio
    async def test_the_gateways_refusal_to_select_a_replica_is_the_requests_response(
        self, network: Network, status: int, headers: dict[str, str], body: bytes
    ) -> None:
        """The gateway answered the request before any replica was chosen for it, so its answer is returned as an
        API error is, and the client raises nothing."""
        network.handler = lambda _: response(status, body, headers)
        client = GatewayHTTPClient(url="https://gateway.example/", user_cache_secret="s")
        async_client = await AsyncGatewayHTTPClient.create(url="https://gateway.example/", user_cache_secret="s")
        credential = {"Authorization": "Bearer one"}
        replies = [
            client.http_client.post(CHAT, json={**KEYED, "model": "absent"}, headers=credential),
            await async_client.http_client.post(CHAT, json={**KEYED, "model": "absent"}, headers=credential),
        ]
        for reply in replies:
            assert reply.status_code == status
            assert {name: reply.headers[name] for name in headers} == headers
            assert reply.content == body
            assert reply.elapsed >= timedelta(0), "the response is complete, as one that a connection returned"
        for asked in network.requests:
            assert (asked.headers[MODEL_HEADER], asked.headers["Authorization"]) == ("absent", "Bearer one")
            assert asked.headers[CACHE_HINTS_HEADER]
        assert paths(network) == [REPLICA_ATTESTATION_PATH] * 2, "nothing is sealed, and no replica is contacted"
        assert network.pins == [], "nothing is verified"
        assert client.replicas() == [] == async_client.replicas()

        with client.http_client.stream("POST", CHAT, json={"model": "absent"}) as streamed:
            assert (streamed.status_code, b"".join(streamed.iter_bytes())) == (status, body)
        client.close()
        await async_client.close()

    @pytest.mark.asyncio
    async def test_a_refusal_fails_a_verification_that_no_request_started(self, network: Network) -> None:
        client = GatewayHTTPClient(url="https://gateway.example/")
        async_client = await AsyncGatewayHTTPClient.create(url="https://gateway.example/")
        network.handler = lambda _: response(404, b'{"error":{"message":"model not found"}}')
        with pytest.raises(ConfigurationError, match='model "absent" is not served by the gateway'):
            client.ensure_verified("absent")
        with pytest.raises(ConfigurationError, match='model "absent" is not served by the gateway'):
            await async_client.ensure_verified("absent")
        for status in (401, 500, 503):
            network.handler = fixed_status(status)
            with pytest.raises(NetworkError, match=f"gateway refused to select a replica.*{status}"):
                client.ensure_verified("absent")
            with pytest.raises(NetworkError, match=f"gateway refused to select a replica.*{status}"):
                await async_client.reverify("absent")
        assert set(paths(network)) == {REPLICA_ATTESTATION_PATH}
        client.close()
        await async_client.close()

    @pytest.mark.asyncio
    async def test_a_refusal_does_not_replace_a_replicas_failed_verification(self, network: Network) -> None:
        """The gateway has no replica left for the request once the client excludes the one that failed, and
        answers 404."""
        network.replicas = ["bad"]
        network.documents["bad"] = AttestationError("document fails verification")
        client = GatewayHTTPClient(url="https://gateway.example/", user_cache_secret="s")
        async_client = await AsyncGatewayHTTPClient.create(url="https://gateway.example/", user_cache_secret="s")
        with pytest.raises(AttestationError, match="document fails verification"):
            client.http_client.post(CHAT, json={"model": "m"})
        with pytest.raises(AttestationError, match="document fails verification"):
            await async_client.http_client.post(CHAT, json={"model": "m"})
        for first, second in (network.requests[:2], network.requests[2:]):
            assert "exclude" not in first.url.params
            assert second.url.params["exclude"] == "bad"
        assert paths(network) == [REPLICA_ATTESTATION_PATH] * 4, "nothing is sealed"
        [reported] = client.replicas()
        assert (reported.host, reported.current) == ("bad", None)
        assert isinstance(reported.last_attempt[1], AttestationError)
        client.close()
        await async_client.close()

    @pytest.mark.parametrize(
        "body",
        [{"messages": []}, {"model": "", "messages": []}, {"model": None}, ["m"]],
        ids=["no model", "an empty model", "a model that is not a string", "a body that is not an object"],
    )
    @pytest.mark.asyncio
    async def test_a_request_that_names_no_model_reaches_no_gateway(self, network: Network, body: object) -> None:
        client = GatewayHTTPClient(model_pins=PINS, url="https://gateway.example/", user_cache_secret="s")
        async_client = await AsyncGatewayHTTPClient.create(
            model_pins=PINS, url="https://gateway.example/", user_cache_secret="s"
        )
        with pytest.raises(ConfigurationError, match="request names no model"):
            client.http_client.post(CHAT, json=body, headers={"Authorization": "Bearer one"})
        with pytest.raises(ConfigurationError, match="request names no model"):
            await async_client.http_client.post(CHAT, json=body, headers={"Authorization": "Bearer one"})
        with pytest.raises(ConfigurationError, match="request names no model"):
            client.http_client.get("https://gateway.example/v1/files")
        assert network.requests == [], "the gateway receives nothing"
        client.close()
        await async_client.close()

    @pytest.mark.parametrize(
        "location", ["https://elsewhere.example/replica-attestation", "https://gateway.example/elsewhere"]
    )
    def test_a_redirect_of_the_request_for_a_replica_is_not_followed(self, network: Network, location: str) -> None:
        """The request for a replica carries the credential, so a redirect in answer to it fails the request."""

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == REPLICA_ATTESTATION_PATH:
                return response(307, headers={"Location": location})
            return response(200, b"replica-1", {SEAL_HEADER: "replica-1", PROJECT_HEADER: "tinfoil-inference/m"})

        network.serve("replica-1")
        network.handler = handler
        client = GatewayHTTPClient(model_pins=PINS, url="https://gateway.example/", user_cache_secret="s")
        with pytest.raises(NetworkError, match="307"):
            client.http_client.post(CHAT, json=KEYED, headers={"Authorization": "Bearer one"})
        with pytest.raises(NetworkError, match="307"):
            client.ensure_verified("m")
        assert paths(network) == [REPLICA_ATTESTATION_PATH] * 2, "nothing is sent to the redirect's target"
        assert network.pins == [], "and nothing is verified or sealed"
        client.close()

    def test_a_model_list_request_with_a_body_is_sealed(self, network: Network) -> None:
        network.replicas = ["replica-1"]
        network.serve("replica-1")
        network.handler = network.ehbp.handle
        client = GatewayHTTPClient(model_pins=PINS, url="https://gateway.example/", user_cache_secret="s")
        models = "https://gateway.example/v1/models"
        reply = client.http_client.request("GET", models, headers={MODEL_HEADER: "m"}, content=b"a private body")
        assert reply.content == b"echo:a private body"
        asked, sealed = network.requests
        assert asked.url.path == REPLICA_ATTESTATION_PATH, "it is handled as any other request"
        assert sealed.headers[SEAL_HEADER] == "replica-1"
        assert ENCAPSULATED_KEY_HEADER in sealed.headers
        assert network.ehbp.plaintexts[-1] == b"a private body", "the replica's key opens the body"
        assert b"a private body" not in sealed.read(), "and the body is not sent unsealed"

        network.requests = []
        assert client.http_client.get(models).content == b"echo:", "without a body it goes to the gateway as it is"
        [listing] = network.requests
        assert SEAL_HEADER not in listing.headers
        assert ENCAPSULATED_KEY_HEADER not in listing.headers
        assert {name: listing.headers[name] for name in attestation_headers()} == attestation_headers()
        client.close()

    def test_keeps_a_bounded_number_of_replicas(self, network: Network, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(_gateway, "MAX_REPLICAS", 1)
        network.replicas = ["replica-1"]
        network.serve("replica-1")
        network.serve("replica-2")
        moved = True

        def handler(request: httpx.Request) -> httpx.Response:
            if moved and request.headers.get(SEAL_HEADER) == "replica-1":
                return response(412, headers={SEAL_HEADER: "replica-2"})
            return network.ehbp.handle(request)

        network.handler = handler
        client = GatewayHTTPClient(model_pins=PINS, url="https://gateway.example/", user_cache_secret="s")
        headers = {"Authorization": "Bearer one"}
        assert client.http_client.post(CHAT, json=KEYED, headers=headers).content.startswith(b"echo:")
        assert [v.host for v in client.replicas()] == ["replica-2"], "the replica used least recently is given up"
        sealed = "/v1/chat/completions"
        assert paths(network) == [REPLICA_ATTESTATION_PATH, sealed, ATTESTATION_PATH, sealed]

        moved = False
        client.http_client.post(CHAT, json=KEYED, headers=headers)
        assert paths(network) == [sealed], "the request is remembered with the replica that it was moved to"
        client.http_client.post(CHAT, json={**KEYED, "prompt_cache_key": "another"}, headers=headers)
        assert paths(network) == [REPLICA_ATTESTATION_PATH, sealed], "other hints ask the gateway"
        assert [v.host for v in client.replicas()] == ["replica-1"], "whose replica takes the place of the one kept"
        client.http_client.post(CHAT, json=KEYED, headers=headers)
        assert paths(network) == [REPLICA_ATTESTATION_PATH, sealed], (
            "a replica is given up with the entry that names it, so its request asks the gateway again"
        )
        assert len(network.pins) == 3, "and a replica that was given up is verified again"
        client.close()

    @pytest.mark.parametrize("location", ["http://gateway.example/v1/models", "https://elsewhere.example/v1/models"])
    def test_a_model_list_request_is_not_followed_off_the_gateway(self, network: Network, location: str) -> None:
        """A request for the model list is not sealed, so the client's origin binding alone keeps it, and the
        credential that it carries, on the gateway."""
        network.handler = lambda _: response(302, headers={"Location": location})
        client = GatewayHTTPClient(url="https://gateway.example/")
        models = "https://gateway.example/v1/models"
        headers = {"Authorization": "Bearer key"}
        assert client.http_client.get(models, headers=headers).status_code == 302, "a redirect is the caller's to read"
        with pytest.raises(ConfigurationError, match="refusing to send request"):
            client.http_client.get(models, headers=headers, follow_redirects=True)
        assert [str(request.url) for request in network.requests] == [models] * 2, "the redirect is not followed"
        for request in network.requests:
            assert SEAL_HEADER not in request.headers
            assert ENCAPSULATED_KEY_HEADER not in request.headers
        client.close()


@pytest.mark.asyncio
async def test_async_gateway_selects(network: Network) -> None:
    network.replicas = ["bad", "replica-1"]
    network.documents["bad"] = AttestationError("document fails verification")
    network.serve("replica-1")
    network.serve("replica-2")
    moved = False

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/models"):
            return response(302, headers={"Location": "https://elsewhere.example/v1/models"})
        if moved and request.headers.get(SEAL_HEADER) == "replica-1":
            return response(412, headers={SEAL_HEADER: "replica-2"})
        return network.ehbp.handle(request)

    network.handler = handler
    gateway = await AsyncGatewayHTTPClient.create(
        model_pins=PINS, url="https://gateway.example/", user_cache_secret="s"
    )
    assert network.requests == [], "a gateway client is built without network I/O"
    headers = {"Authorization": "Bearer one"}
    assert (await gateway.http_client.post(CHAT, json=KEYED, headers=headers)).content.startswith(b"echo:")
    first, second, sealed = network.requests
    assert paths(network) == [REPLICA_ATTESTATION_PATH] * 2 + ["/v1/chat/completions"]
    assert "exclude" not in first.url.params
    assert second.url.params["exclude"] == "bad"
    assert (second.headers[MODEL_HEADER], second.headers["Authorization"]) == ("m", "Bearer one")
    assert second.headers[CACHE_HINTS_HEADER] == sealed.headers[CACHE_HINTS_HEADER]
    assert network.nonces[-1] == bytes.fromhex(second.url.params["nonce"])
    assert sealed.headers[SEAL_HEADER] == "replica-1"

    await gateway.http_client.post(CHAT, json=KEYED, headers=headers)
    assert paths(network) == ["/v1/chat/completions"], "a caller with a replica asks for no other"
    moved = True
    await gateway.http_client.post(CHAT, json=KEYED, headers=headers)
    assert paths(network) == ["/v1/chat/completions", ATTESTATION_PATH, "/v1/chat/completions"]
    await gateway.http_client.post(CHAT, json=KEYED, headers=headers)
    [direct] = network.requests
    assert direct.headers[SEAL_HEADER] == "replica-2", "later requests with the prefix seal there directly"

    network.requests = []
    models = "https://gateway.example/v1/models"
    with pytest.raises(ConfigurationError, match="refusing to send request"):
        await gateway.http_client.get(models, headers=headers, follow_redirects=True)
    [listing] = network.requests
    assert str(listing.url) == models
    assert listing.headers["Authorization"] == "Bearer one"
    assert SEAL_HEADER not in listing.headers
    await gateway.close()


@pytest.mark.asyncio
async def test_async_clients(network: Network) -> None:
    for cls in (AsyncEnclaveHTTPClient, AsyncRouterHTTPClient, AsyncGatewayHTTPClient):
        with pytest.raises(ConfigurationError, match="create"):
            cls()
    with pytest.raises(ConfigurationError):
        await AsyncEnclaveHTTPClient.create("", RepoPin("org/repo"))
    for not_a_trust in ("org/repo", None):
        with pytest.raises(ConfigurationError, match="trust must be a RepoPin"):
            await AsyncEnclaveHTTPClient.create("enclave.example", not_a_trust)  # type: ignore[arg-type]
    assert network.requests == []
    network.serve("enclave.example")
    network.handler = network.ehbp.handle
    async with await AsyncEnclaveHTTPClient.create("enclave.example", RepoPin("org/repo"), transport=EHBP()) as client:
        assert client.enclave == "enclave.example"
        assert client.trust == RepoPin("org/repo")
        assert last_facts(client) is not None
        assert facts_of(await client.ensure_verified()) is last_facts(client)
        assert (await client.http_client.post("https://enclave.example/v1/x", content=b"hi")).content == b"echo:hi"
        with pytest.raises(ConfigurationError, match="refusing"):
            await client.http_client.get("https://elsewhere.example/")
    with pytest.raises(ConfigurationError, match=CLIENT_CLOSED):
        await client.ensure_verified()

    first = network.serve("enclave.example", tag="first")
    client = await AsyncEnclaveHTTPClient.create("enclave.example", RepoPin("org/repo"), transport=EHBP())
    assert facts_of(client.current_verification()) is first
    network.documents["enclave.example"] = NetworkError("attestation source unreachable")
    with pytest.raises(NetworkError):
        await client.reverify()
    assert facts_of(client.current_verification()) is first, "a network failure keeps the cached verification"
    assert facts_of(await client.ensure_verified()) is first
    network.documents["enclave.example"] = AttestationError("document fails verification")
    with pytest.raises(AttestationError, match="fails verification"):
        await client.reverify()
    assert last_facts(client) is None, "an attestation failure discards it, and is the last verification"
    assert client.current_verification() is None
    with pytest.raises(AttestationError, match="fails verification"):
        await client.http_client.post("https://enclave.example/v1/x", content=b"hi")
    assert isinstance(last_error(client), AttestationError)
    second = network.serve("enclave.example", tag="second")
    assert (await client.http_client.post("https://enclave.example/v1/x", content=b"hi")).content == b"echo:hi"
    assert facts_of(await client.ensure_verified()) is second
    await client.close()

    network.routers = ["router.example"]
    network.serve("router.example")
    router = await AsyncRouterHTTPClient.create(transport=EHBP(), user_cache_secret="s")
    assert router.enclave == "router.example"
    await router.close()

    entries: Catalog = {"m": CatalogEntry(project="tinfoil-inference/m", hosts=("replica.example",))}
    network.serve("replica.example")
    entries = {**entries, "unpinned": CatalogEntry("tinfoilsh/unpinned", ("unpinned.example",))}
    requests = len(network.requests)
    gateway = await AsyncGatewayHTTPClient.create(
        model_pins=PINS, url="https://gateway.example/", catalog=lambda: entries, user_cache_secret="s"
    )
    with pytest.raises(ConfigurationError, match='model "unpinned" is not pinned'):
        await gateway.ensure_verified("unpinned")
    with pytest.raises(ConfigurationError, match='model "unpinned" is not pinned'):
        await gateway.http_client.post(gateway.base_url + "chat/completions", json={"model": "unpinned"})
    assert len(network.requests) == requests, "an unpinned model contacts nothing"
    assert facts_of(await gateway.ensure_verified("m")).code_tag == "replica.example"
    assert [v.host for v in gateway.replicas()] == ["replica.example"]
    await gateway.close()


class Attempts:
    """An ``on_verification_attempt`` callback that records every call, and optionally runs ``during`` inside it."""

    def __init__(self, during: Callable[[], None] | None = None) -> None:
        self.calls: list[tuple[str, VerificationReport | None, TinfoilError | None]] = []
        self.during = during

    def __call__(self, host: str, report: VerificationReport | None, error: TinfoilError | None) -> None:
        self.calls.append((host, report, error))
        if self.during is not None:
            self.during()

    @property
    def hosts(self) -> list[str]:
        return [host for host, _, _ in self.calls]


_REAL_VERIFY = Verifier.verify_v3
"""The verifier's own ``verify_v3``, which the ``network`` fixture replaces."""


def real_rejection(doc: bytes, nonce: bytes, pin: Pin) -> VerificationReport:
    """A real rejection: the verifier appraises a nonce-bound document without collateral, which the provenance
    step rejects after the envelope passed."""
    _, rejected = document_builder.build(nonce, collateral_entries=[])
    return _REAL_VERIFY(Verifier(), rejected, nonce, Pin(repo="org/repo"))


def rejecting_verifier(monkeypatch: pytest.MonkeyPatch) -> None:
    """Makes every verification a real rejection."""
    monkeypatch.setattr(Verifier, "verify_v3", lambda self, doc, nonce, pin: real_rejection(doc, nonce, pin))


class TestVerificationReports:
    """The verification report conformance cases: what ``last_verification_attempt`` returns and
    ``on_verification_attempt`` receives for every kind of attempt."""

    def test_initial_verification(self, network: Network) -> None:
        document = network.serve("enclave.example")
        attempts = Attempts()
        client = EnclaveHTTPClient(
            "enclave.example", RepoPin("org/repo"), transport=EHBP(), on_verification_attempt=attempts
        )
        report, error = client.last_verification_attempt()
        assert error is None
        assert facts_of(report) is document
        assert attempts.calls == [("enclave.example", report, None)], "called once, with the same report"
        assert client.current_verification() is report
        assert client.ensure_verified() is report
        assert len(attempts.calls) == 1, "a valid verification is not an attempt"
        client.close()

    def test_a_rejected_document_reaches_the_caller_with_its_report(
        self, network: Network, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        network.serve("enclave.example")
        attempts = Attempts()
        client = EnclaveHTTPClient(
            "enclave.example", RepoPin("org/repo"), transport=EHBP(), on_verification_attempt=attempts
        )
        rejecting_verifier(monkeypatch)
        with pytest.raises(AttestationError) as raised:
            client.reverify()
        err = raised.value
        rejected = err.__cause__
        assert isinstance(rejected, VerificationError), "the verifier's error is the cause, not a subtype"
        report = rejected.report
        assert report is not None
        assert report.verified_facts is None
        failed = report.failed_step
        assert failed is not None
        assert failed.layer == LAYER_PROVENANCE
        assert report.partial_facts is not None
        measured = report.partial_facts.measured
        assert measured is not None
        assert measured.tls_public_key_fp == document_builder.TLS_KEY.hex()
        assert measured.hpke_public_key_fp == hashlib.sha256(document_builder.HPKE_KEY).hexdigest()
        assert client.last_verification_attempt() == (None, err), "the same error, and no report"
        assert client.current_verification() is None, "the rejection discarded the verification"
        assert attempts.calls[-1] == ("enclave.example", None, err)
        assert len(attempts.calls) == 3, "the first verification, then the rejection and its retry"
        client.close()

    def test_a_failed_fetch_has_no_report(self, network: Network) -> None:
        network.serve("enclave.example")
        attempts = Attempts()
        client = EnclaveHTTPClient(
            "enclave.example", RepoPin("org/repo"), transport=EHBP(), on_verification_attempt=attempts
        )
        network.documents["enclave.example"] = NetworkError("attestation source unreachable")
        with pytest.raises(NetworkError) as raised:
            client.reverify()
        assert client.last_verification_attempt() == (None, raised.value)
        assert raised.value.__cause__ is None or not isinstance(raised.value.__cause__, VerificationError)
        assert attempts.calls[-1] == ("enclave.example", None, raised.value)
        client.close()

    def test_a_failed_reverification_replaces_the_earlier_success(self, network: Network) -> None:
        network.serve("enclave.example")
        client = EnclaveHTTPClient("enclave.example", RepoPin("org/repo"), transport=EHBP())
        assert client.last_verification_attempt()[0] is not None
        network.documents["enclave.example"] = AttestationError("document fails verification")
        with pytest.raises(AttestationError) as raised:
            client.reverify()
        assert client.last_verification_attempt() == (None, raised.value)
        client.close()

    def test_a_retried_failure_and_its_retry_are_two_attempts(
        self, network: Network, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        document = network.serve("enclave.example")
        calls = 0

        def first_rejected(self: Verifier, doc: bytes, nonce: bytes, pin: Pin) -> VerificationReport:
            nonlocal calls
            calls += 1
            return (real_rejection if calls == 1 else network.verify)(doc, nonce, pin)

        monkeypatch.setattr(Verifier, "verify_v3", first_rejected)
        attempts = Attempts()
        client = EnclaveHTTPClient(
            "enclave.example", RepoPin("org/repo"), transport=EHBP(), on_verification_attempt=attempts
        )
        assert attempts.hosts == ["enclave.example", "enclave.example"], "the rejection and its retry"
        _, first_report, first_error = attempts.calls[0]
        assert first_report is None
        assert isinstance(first_error, AttestationError)
        assert isinstance(first_error.__cause__, VerificationError)
        _, second_report, second_error = attempts.calls[1]
        assert second_error is None
        assert client.last_verification_attempt() == (second_report, None), "the last verification is the retry"
        assert client.current_verification() is second_report
        assert facts_of(second_report) is document
        client.close()

    def test_a_key_rotation_reverifies_the_same_host(self, network: Network) -> None:
        network.serve("enclave.example", tag="first")
        network.handler = network.ehbp.handle
        attempts = Attempts()
        client = EnclaveHTTPClient(
            "enclave.example", RepoPin("org/repo"), transport=EHBP(), on_verification_attempt=attempts
        )
        network.ehbp.rotated = True
        rotated = EHBPServer()
        second = network.serve("enclave.example", tag="second", hpke=rotated.public_key_hex)
        sealed = 0

        def dispatch(request: httpx.Request) -> httpx.Response:
            nonlocal sealed
            sealed += 1
            return network.ehbp.handle(request) if sealed == 1 else rotated.handle(request)

        network.handler = dispatch
        assert client.http_client.post("https://enclave.example/v1/x", content=b"hi").content == b"echo:hi"
        assert attempts.hosts == ["enclave.example", "enclave.example"], "the re-verification is an attempt"
        assert facts_of(attempts.calls[1][1]) is second
        assert last_facts(client) is second
        client.close()

    def test_concurrent_requests_share_one_attempt(self, network: Network, monkeypatch: pytest.MonkeyPatch) -> None:
        network.serve("enclave.example", deadline=datetime.now(UTC) + timedelta(seconds=0.3))
        attempts = Attempts()
        client = EnclaveHTTPClient(
            "enclave.example", RepoPin("org/repo"), transport=EHBP(), on_verification_attempt=attempts
        )
        time.sleep(0.35)
        network.serve("enclave.example")
        release = threading.Event()
        verified: list[VerificationReport] = []

        def slow(self: Verifier, doc: bytes, nonce: bytes, pin: Pin) -> VerificationReport:
            release.wait(5)
            return network.verify(doc, nonce, pin)

        monkeypatch.setattr(Verifier, "verify_v3", slow)
        threads = [threading.Thread(target=lambda: verified.append(client.ensure_verified())) for _ in range(8)]
        for thread in threads:
            thread.start()
        time.sleep(0.05)
        release.set()
        for thread in threads:
            thread.join(5)
        assert len(verified) == 8
        assert all(report is verified[0] for report in verified)
        assert len(attempts.calls) == 2, "the first verification, then one refresh that every caller shared"
        client.close()

    def test_router_discovery_reports_each_router(self, network: Network) -> None:
        network.routers = ["a.example", "b.example"]
        network.documents["a.example"] = NetworkError("a.example is down")
        chosen = network.serve("b.example")
        attempts = Attempts()
        client = RouterHTTPClient(transport=EHBP(), user_cache_secret="s", on_verification_attempt=attempts)
        assert attempts.hosts == ["a.example", "b.example"], "the skipped router and the chosen one, each with its own"
        assert attempts.calls[0][1] is None
        assert isinstance(attempts.calls[0][2], NetworkError)
        assert last_facts(client) is chosen, "the last verification describes the chosen router"
        assert facts_of(client.current_verification()) is chosen, "and so does the current one"
        client.close()

    def test_a_gateway_keeps_each_replicas_last_attempt(self, network: Network) -> None:
        entries: Catalog = {"m": CatalogEntry(project="tinfoil-inference/m", hosts=("a.example", "b.example"))}
        network.documents["a.example"] = NetworkError("a.example is down")
        network.documents["b.example"] = NetworkError("b.example is down")
        attempts = Attempts()
        client = GatewayHTTPClient(
            model_pins=PINS,
            url="https://gateway.example/",
            catalog=lambda: entries,
            user_cache_secret="s",
            on_verification_attempt=attempts,
        )
        order = ["a.example", "b.example"]
        good = network.serve(order[1])
        assert facts_of(client.ensure_verified("m")) is good
        entries_by_host = {entry.host: entry for entry in client.replicas()}
        assert entries_by_host[order[0]].last_attempt[0] is None
        assert isinstance(entries_by_host[order[0]].last_attempt[1], NetworkError)
        assert entries_by_host[order[0]].current is None, "the failed replica has no current verification"
        assert facts_of(entries_by_host[order[1]].last_attempt[0]) is good
        assert entries_by_host[order[1]].last_attempt[1] is None
        assert entries_by_host[order[1]].current is entries_by_host[order[1]].last_attempt[0]
        assert attempts.hosts == [order[0], order[0], order[1]], "the failed replica and its retry, then the good one"
        client.close()

    def test_the_verification_check_sees_only_verified_facts(
        self, network: Network, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        network.serve("enclave.example")
        checked: list[object] = []
        attempts = Attempts()
        client = EnclaveHTTPClient(
            "enclave.example",
            RepoPin("org/repo"),
            transport=EHBP(),
            verification_check=checked.append,
            on_verification_attempt=attempts,
        )
        assert len(checked) == 1
        assert isinstance(checked[0], VerifiedFacts)
        rejecting_verifier(monkeypatch)
        with pytest.raises(AttestationError):
            client.reverify()
        assert len(checked) == 1, "a failed verification never reaches the check"

        def reject(_: VerifiedFacts) -> None:
            raise RuntimeError("not this enclave")

        monkeypatch.setattr(Verifier, "verify_v3", network.verify)
        network.serve("enclave.example")
        refused = EnclaveHTTPClient("enclave.example", RepoPin("org/repo"), transport=EHBP())
        refused._attested.keyed.enclave._check = reject
        with pytest.raises(AttestationError, match="not this enclave") as raised:
            refused.reverify()
        assert refused.last_verification_attempt() == (None, raised.value), "a check's rejection has no report"
        assert not isinstance(raised.value.__cause__, VerificationError)
        client.close()
        refused.close()

    def test_the_callback_can_call_the_client(self, network: Network) -> None:
        network.serve("enclave.example")
        seen: list[tuple[VerificationReport | None, TinfoilError | None]] = []
        reverified: list[VerificationReport] = []
        holder: list[EnclaveHTTPClient] = []

        def during() -> None:
            if not holder:
                return
            seen.append(holder[0].last_verification_attempt())
            if len(seen) == 1:
                reverified.append(holder[0].reverify())

        attempts = Attempts(during)
        client = EnclaveHTTPClient(
            "enclave.example", RepoPin("org/repo"), transport=EHBP(), on_verification_attempt=attempts
        )
        holder.append(client)
        done = threading.Event()

        def run() -> None:
            client.reverify()
            done.set()

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        assert done.wait(5), "the callback ran without the client's lock, so calling the client did not deadlock"
        assert seen[0][0] is attempts.calls[1][1], "the callback sees the attempt that it was called for"
        assert reverified[0] is attempts.calls[2][1], "a verification that the callback starts is its own attempt"
        client.close()

    def test_a_caller_cannot_change_a_returned_report(self, network: Network) -> None:
        document = network.serve("enclave.example")
        client = EnclaveHTTPClient("enclave.example", RepoPin("org/repo"), transport=EHBP())
        report = client.ensure_verified()
        with pytest.raises(dataclasses.FrozenInstanceError):
            report.verified_facts = None  # type: ignore[misc]
        with pytest.raises(dataclasses.FrozenInstanceError):
            facts_of(report).code_tag = "changed"  # type: ignore[misc]
        with pytest.raises(AttributeError):
            report.steps.append(report.steps[0])  # type: ignore[attr-defined]
        assert facts_of(client.ensure_verified()) is document
        assert facts_of(client.last_verification_attempt()[0]).code_tag == document.code_tag
        client.close()


@pytest.mark.asyncio
async def test_async_clients_report_every_attempt(network: Network, monkeypatch: pytest.MonkeyPatch) -> None:
    network.serve("enclave.example")
    attempts = Attempts()
    client = await AsyncEnclaveHTTPClient.create(
        "enclave.example", RepoPin("org/repo"), transport=EHBP(), on_verification_attempt=attempts
    )
    report, error = client.last_verification_attempt()
    assert error is None
    assert attempts.calls == [("enclave.example", report, None)]
    rejecting_verifier(monkeypatch)
    with pytest.raises(AttestationError) as raised:
        await client.reverify()
    assert isinstance(raised.value.__cause__, VerificationError)
    assert raised.value.__cause__.report is not None
    assert client.last_verification_attempt() == (None, raised.value)
    assert attempts.calls[-1] == ("enclave.example", None, raised.value)
    assert len(attempts.calls) == 3
    monkeypatch.setattr(Verifier, "verify_v3", network.verify)
    network.serve("enclave.example")
    waiters = [asyncio.create_task(client.ensure_verified()) for _ in range(4)]
    reports = await asyncio.gather(*waiters)
    assert all(got is reports[0] for got in reports), "concurrent callers share one attempt"
    assert len(attempts.calls) == 4
    await client.close()

    network.routers = ["a.example", "b.example"]
    network.documents["a.example"] = NetworkError("a.example is down")
    chosen = network.serve("b.example")
    routers = Attempts()
    router = await AsyncRouterHTTPClient.create(
        transport=EHBP(), user_cache_secret="s", on_verification_attempt=routers
    )
    assert routers.hosts == ["a.example", "b.example"]
    assert last_facts(router) is chosen
    await router.close()

    entries: Catalog = {"m": CatalogEntry(project="tinfoil-inference/m", hosts=("replica.example",))}
    network.serve("replica.example")
    replicas = Attempts()
    gateway = await AsyncGatewayHTTPClient.create(
        model_pins=PINS,
        url="https://gateway.example/",
        catalog=lambda: entries,
        user_cache_secret="s",
        on_verification_attempt=replicas,
    )
    verified = await gateway.ensure_verified("m")
    assert replicas.calls == [("replica.example", verified, None)]
    [entry] = gateway.replicas()
    assert entry.last_attempt == (verified, None)
    assert entry.current is verified
    await gateway.close()


def test_a_raising_callback_changes_no_outcome(network: Network, caplog: pytest.LogCaptureFixture) -> None:
    """An exception from ``on_verification_attempt`` is logged, and neither fails the verification nor makes discovery
    skip a router that verified."""

    def boom(host: str, report: VerificationReport | None, error: TinfoilError | None) -> None:
        raise NetworkError("the callback failed")

    document = network.serve("enclave.example")
    client = EnclaveHTTPClient("enclave.example", RepoPin("org/repo"), transport=EHBP(), on_verification_attempt=boom)
    assert last_facts(client) is document
    assert "on_verification_attempt callback for enclave.example raised" in caplog.text
    client.close()
    network.routers = ["a.example"]
    chosen = network.serve("a.example")
    router = RouterHTTPClient(transport=EHBP(), user_cache_secret="s", on_verification_attempt=boom)
    assert router.enclave == "a.example", "the router that verified is kept"
    assert last_facts(router) is chosen
    router.close()


def attestation_fetches(network: Network) -> list[str]:
    """The hosts whose attestation documents were fetched since the last call, in order."""
    fetched = [
        r.url.params.get("enclave", r.url.host) for r in network.requests if r.url.path.endswith(ATTESTATION_PATH)
    ]
    network.requests = []
    return fetched


class TestGatewayReverify:
    """The gateway client's ``reverify(model)`` conformance cases: it verifies again the replica that
    ``ensure_verified(model)`` would return, in the same order, and each replica's entry follows the
    ``current_verification`` rule."""

    HOSTS = ("a.example", "b.example")

    def gateway(self, network: Network) -> tuple[GatewayHTTPClient, list[str]]:
        entries: Catalog = {
            "m": CatalogEntry(project="tinfoil-inference/m", hosts=self.HOSTS),
            "other": CatalogEntry("tinfoilsh/o", ("o",)),
        }
        order = list(self.HOSTS)
        for host in order:
            network.serve(host, tag=f"{host}#1")
        client = GatewayHTTPClient(
            model_pins=PINS, url="https://gateway.example/", catalog=lambda: entries, user_cache_secret="s"
        )
        assert facts_of(client.ensure_verified("m")).code_tag == f"{order[0]}#1"
        assert attestation_fetches(network) == [order[0]]
        return client, order

    def entry(self, client: GatewayHTTPClient, host: str) -> ReplicaVerification:
        return {entry.host: entry for entry in client.replicas()}[host]

    def test_verifies_the_replica_in_use_again(self, network: Network) -> None:
        client, order = self.gateway(network)
        second = network.serve(order[0], tag=f"{order[0]}#2")
        reverified = client.reverify("m")
        assert facts_of(reverified) is second
        assert attestation_fetches(network) == [order[0]], "no other replica is verified"
        entry = self.entry(client, order[0])
        assert entry.current is reverified
        assert entry.last_attempt == (reverified, None)
        assert client.ensure_verified("m") is reverified
        client.close()

    def test_reports_a_failure_that_keeps_the_verification(self, network: Network) -> None:
        client, order = self.gateway(network)
        first = client.ensure_verified("m")
        network.documents[order[0]] = NetworkError(f"{order[0]} is unreachable")
        with pytest.raises(NetworkError, match="unreachable") as raised:
            client.reverify("m")
        assert attestation_fetches(network) == [order[0], order[0]], "the replica and its retry, and no other"
        entry = self.entry(client, order[0])
        assert entry.current is first, "the replica keeps its fresh verification"
        assert entry.last_attempt == (None, raised.value)
        assert client.ensure_verified("m") is first, "requests for the model still go to the replica"
        client.close()

    def test_moves_on_after_a_discard(self, network: Network) -> None:
        client, order = self.gateway(network)
        network.documents[order[0]] = AttestationError("document fails verification")
        reverified = client.reverify("m")
        assert facts_of(reverified).code_tag == f"{order[1]}#1", "the next replica that passes"
        assert self.entry(client, order[0]).current is None, "the failure discarded the replica's verification"
        assert self.entry(client, order[1]).current is reverified
        assert client.ensure_verified("m") is reverified, "which ensure_verified then returns"
        client.close()

    def test_raises_the_last_failure_when_nothing_passes(self, network: Network) -> None:
        client, order = self.gateway(network)
        network.documents[order[0]] = AttestationError("document fails verification")
        network.documents[order[1]] = NetworkError(f"{order[1]} is unreachable")
        with pytest.raises(NetworkError, match="unreachable"):
            client.reverify("m")
        assert [entry.current for entry in client.replicas()] == [None, None]
        client.close()

    def test_refuses_an_unpinned_model(self, network: Network) -> None:
        client, _ = self.gateway(network)
        with pytest.raises(ConfigurationError, match='model "other" is not pinned'):
            client.reverify("other")
        assert attestation_fetches(network) == [], "nothing is verified"
        client.close()

    def test_a_replicas_current_verification_expires(self, network: Network) -> None:
        entries: Catalog = {"m": CatalogEntry(project="tinfoil-inference/m", hosts=("replica.example",))}
        first = network.serve("replica.example", deadline=datetime.now(UTC) + timedelta(seconds=0.1))
        client = GatewayHTTPClient(
            model_pins=PINS, url="https://gateway.example/", catalog=lambda: entries, user_cache_secret="s"
        )
        ensured = client.ensure_verified("m")
        assert facts_of(ensured) is first
        assert self.entry(client, "replica.example").current is ensured
        time.sleep(0.15)
        [entry] = client.replicas()
        assert entry.current is None, "the replica's verification has expired"
        assert entry.last_attempt == (ensured, None), "the last attempt is still the success"
        client.close()


@pytest.mark.asyncio
async def test_async_gateway_reverify(network: Network) -> None:
    hosts = ("a.example", "b.example")
    entries: Catalog = {"m": CatalogEntry(project="tinfoil-inference/m", hosts=hosts)}
    order = list(hosts)
    for host in order:
        network.serve(host, tag=f"{host}#1")
    gateway = await AsyncGatewayHTTPClient.create(
        model_pins=PINS, url="https://gateway.example/", catalog=lambda: entries, user_cache_secret="s"
    )
    first = await gateway.ensure_verified("m")
    second = network.serve(order[0], tag=f"{order[0]}#2")
    attestation_fetches(network)
    assert facts_of(await gateway.reverify("m")) is second
    assert attestation_fetches(network) == [order[0]]
    network.documents[order[0]] = NetworkError("unreachable")
    with pytest.raises(NetworkError):
        await gateway.reverify("m")
    [entry] = gateway.replicas()
    assert facts_of(entry.current) is second, "a network failure keeps the replica's verification"
    assert isinstance(entry.last_attempt[1], NetworkError)
    network.documents[order[0]] = AttestationError("document fails verification")
    moved = await gateway.reverify("m")
    assert facts_of(moved).code_tag == f"{order[1]}#1"
    by_host = {entry.host: entry for entry in gateway.replicas()}
    assert by_host[order[0]].current is None
    assert by_host[order[1]].current is moved
    assert await gateway.ensure_verified("m") is moved
    assert first is not moved
    with pytest.raises(ConfigurationError, match="not pinned"):
        await gateway.reverify("unpinned")
    await gateway.close()


def assert_names_host(report: VerificationReport | None, host: str) -> None:
    """``report`` names ``host`` in its metadata and in its JSON form."""
    assert report is not None
    assert report.metadata.host == host
    assert json.loads(report.to_json())["metadata"]["host"] == host


def rejected_report(err: TinfoilError | None) -> VerificationReport | None:
    """The report of the verifier's ``VerificationError`` that ``err`` was raised from."""
    assert err is not None
    assert isinstance(err.__cause__, VerificationError)
    return err.__cause__.report


class TestReportHost:
    """Every report that a client hands out names the host that it contacted, since the verifier doesn't know it."""

    def test_an_enclave_clients_reports_name_its_host(self, network: Network) -> None:
        document = network.serve("enclave.example")
        unnamed = network.verify(document.code_tag.encode(), b"", Pin(repo="org/repo"))
        assert unnamed.metadata.host is None, "the verifier names no host"
        assert "host" not in json.loads(unnamed.to_json())["metadata"]
        attempts = Attempts()
        client = EnclaveHTTPClient(
            "enclave.example", RepoPin("org/repo"), transport=EHBP(), on_verification_attempt=attempts
        )
        assert_names_host(client.ensure_verified(), "enclave.example")
        assert_names_host(client.reverify(), "enclave.example")
        assert_names_host(client.current_verification(), "enclave.example")
        assert_names_host(client.last_verification_attempt()[0], "enclave.example")
        assert len(attempts.calls) == 2
        for _, report, _ in attempts.calls:
            assert_names_host(report, "enclave.example")
        client.close()

    def test_a_rejections_report_names_the_host(self, network: Network, monkeypatch: pytest.MonkeyPatch) -> None:
        network.serve("enclave.example")
        attempts = Attempts()
        client = EnclaveHTTPClient(
            "enclave.example", RepoPin("org/repo"), transport=EHBP(), on_verification_attempt=attempts
        )
        rejecting_verifier(monkeypatch)
        with pytest.raises(AttestationError) as raised:
            client.reverify()
        assert_names_host(rejected_report(raised.value), "enclave.example")
        assert_names_host(rejected_report(client.last_verification_attempt()[1]), "enclave.example")
        for _, _, error in attempts.calls[1:]:
            assert_names_host(rejected_report(error), "enclave.example")
        clone = pickle.loads(pickle.dumps(raised.value.__cause__))
        assert_names_host(clone.report, "enclave.example")
        client.close()

    def test_router_discovery_names_each_router(self, network: Network, monkeypatch: pytest.MonkeyPatch) -> None:
        network.routers = ["a.example", "b.example"]
        network.serve("a.example")
        network.serve("b.example")

        def reject_a(self: Verifier, doc: bytes, nonce: bytes, pin: Pin) -> VerificationReport:
            return (real_rejection if doc == b"a.example" else network.verify)(doc, nonce, pin)

        monkeypatch.setattr(Verifier, "verify_v3", reject_a)
        attempts = Attempts()
        client = RouterHTTPClient(transport=EHBP(), user_cache_secret="s", on_verification_attempt=attempts)
        assert attempts.hosts == ["a.example", "b.example"]
        assert_names_host(rejected_report(attempts.calls[0][2]), "a.example")
        assert_names_host(attempts.calls[1][1], "b.example")
        assert_names_host(client.current_verification(), "b.example")
        assert_names_host(client.last_verification_attempt()[0], "b.example")
        assert_names_host(client.ensure_verified(), "b.example")
        client.close()

    def test_a_gateways_reports_name_each_replica(self, network: Network) -> None:
        entries: Catalog = {"m": CatalogEntry(project="tinfoil-inference/m", hosts=("a.example", "b.example"))}
        order = ["a.example", "b.example"]
        network.documents[order[0]] = AttestationError("document fails verification")
        network.serve(order[1])
        client = GatewayHTTPClient(
            model_pins=PINS, url="https://gateway.example/", catalog=lambda: entries, user_cache_secret="s"
        )
        assert_names_host(client.ensure_verified("m"), order[1])
        assert_names_host(client.reverify("m"), order[1])
        entry = {entry.host: entry for entry in client.replicas()}[order[1]]
        assert_names_host(entry.current, order[1])
        assert_names_host(entry.last_attempt[0], order[1])
        client.close()


@pytest.mark.asyncio
async def test_async_clients_name_the_host(network: Network, monkeypatch: pytest.MonkeyPatch) -> None:
    network.serve("enclave.example")
    attempts = Attempts()
    client = await AsyncEnclaveHTTPClient.create(
        "enclave.example", RepoPin("org/repo"), transport=EHBP(), on_verification_attempt=attempts
    )
    assert_names_host(await client.ensure_verified(), "enclave.example")
    assert_names_host(client.current_verification(), "enclave.example")
    assert_names_host(attempts.calls[0][1], "enclave.example")
    rejecting_verifier(monkeypatch)
    with pytest.raises(AttestationError) as raised:
        await client.reverify()
    assert_names_host(rejected_report(raised.value), "enclave.example")
    assert_names_host(rejected_report(client.last_verification_attempt()[1]), "enclave.example")
    await client.close()


@pytest.mark.asyncio
async def test_async_gateway_joins_its_endpoints_under_its_url(network: Network) -> None:
    from tinfoil import AsyncOpenAIClient

    root = "https://gateway.example/mount/"
    network.replicas = ["replica-1"]
    network.serve("replica-1")
    gateway = await AsyncGatewayHTTPClient.create(model_pins=PINS, url="https://gateway.example/mount")
    assert network.requests == [], "a gateway client is built without network I/O"
    assert gateway.base_url == root
    await gateway.ensure_verified("m")
    await gateway.reverify("m")
    listed = await gateway.http_client.get(root + "v1/models")
    assert listed.content == b"ok", "the model list is the gateway's answer"
    asked, relayed, models = (str(r.url) for r in network.requests)
    assert asked.startswith(root + "replica-attestation?nonce=")
    assert relayed.startswith(root + ".well-known/tinfoil-attestation?nonce=")
    assert relayed.endswith("&enclave=replica-1")
    assert models == root + "v1/models"
    assert AsyncOpenAIClient(gateway, api_key="k").base_url == root + "v1/"
    await gateway.close()


class TestHPKEKeyFormats:
    """The ``hpke`` item's format names the KEM that EHBP seals with; the enclave's key discovery is never
    consulted."""

    @staticmethod
    def serve_hybrid(network: Network) -> EHBPServer:
        """Serves a document whose ``hpke`` item is a hybrid key, and makes the enclave that key's server. The
        server also answers key discovery, with an X25519 config, so that a client that consulted it would seal
        with X25519 and the hybrid server would fail to open the body."""
        hybrid = EHBPServer(hybrid=True)
        legacy = EHBPServer()
        network.serve("enclave.example", hpke=hybrid.public_key_hex)
        config = ServerIdentity.from_public_key_hex(legacy.public_key_hex).marshal_public_config()

        def handle(request: httpx.Request) -> httpx.Response:
            if request.url.path == KEYS_PATH:
                return response(200, config, {"Content-Type": KEYS_MEDIA_TYPE})
            return hybrid.handle(request)

        network.handler = handle
        return hybrid

    def test_x25519_item_seals_with_x25519(self, network: Network) -> None:
        network.serve("enclave.example")
        network.handler = network.ehbp.handle
        with EnclaveHTTPClient("enclave.example", RepoPin("org/repo"), transport=EHBP()) as client:
            assert client.http_client.post("https://enclave.example/v1/x", content=b"hi").content == b"echo:hi"
        assert [len(enc) for enc in network.ehbp.encapsulated_keys] == [32]

    @requires_mlkem
    def test_hybrid_item_seals_with_mlkem768_x25519_without_consulting_discovery(self, network: Network) -> None:
        hybrid = self.serve_hybrid(network)
        with EnclaveHTTPClient("enclave.example", RepoPin("org/repo"), transport=EHBP()) as client:
            facts = facts_of(client.ensure_verified())
            assert facts.hpke_public_key == hybrid.public_key_hex
            assert facts.hpke_public_key_format == KEY_MLKEM768_X25519_HPKE_V1_FORMAT
            assert client.http_client.post("https://enclave.example/v1/x", content=b"hi").content == b"echo:hi"
        assert [len(enc) for enc in hybrid.encapsulated_keys] == [1120], "kem_id 0x647a: a 1120-byte encapsulated key"
        assert hybrid.plaintexts == [b"hi"]
        assert all(r.url.path != KEYS_PATH for r in network.requests), "key discovery is not consulted"

    @requires_mlkem
    @pytest.mark.asyncio
    async def test_async_hybrid_item_seals_with_mlkem768_x25519(self, network: Network) -> None:
        hybrid = self.serve_hybrid(network)
        async with await AsyncEnclaveHTTPClient.create(
            "enclave.example", RepoPin("org/repo"), transport=EHBP()
        ) as client:
            assert (await client.http_client.post("https://enclave.example/v1/x", content=b"hi")).content == b"echo:hi"
        assert [len(enc) for enc in hybrid.encapsulated_keys] == [1120]
        assert all(r.url.path != KEYS_PATH for r in network.requests)

    @pytest.mark.parametrize("transport", [None, EHBP()], ids=["tls", "ehbp"])
    def test_hpke_item_in_an_unknown_format_is_an_attestation_error(
        self, network: Network, transport: EHBP | None
    ) -> None:
        network.documents["enclave.example"] = verification(
            "key", tls="ab" * 32, hpke="01" * 32, hpke_format="https://example.com/key/v9", tag="enclave.example"
        )
        with pytest.raises(AttestationError, match=re.escape('"hpke" has format "https://example.com/key/v9"')):
            EnclaveHTTPClient("enclave.example", RepoPin("org/repo"), transport=transport)

    @requires_mlkem
    def test_hybrid_key_failing_the_mlkem_check_is_an_attestation_error_and_nothing_is_sent(
        self, network: Network
    ) -> None:
        raw = bytearray(bytes.fromhex(EHBPServer(hybrid=True).public_key_hex))
        raw[1150] |= 0xF0  # the last ML-KEM-768 coefficient becomes 4095, at or above q = 3329
        raw[1151] = 0xFF
        network.serve("enclave.example", hpke=raw.hex())
        with pytest.raises(AttestationError, match="HPKE public key"):
            EnclaveHTTPClient("enclave.example", RepoPin("org/repo"), transport=EHBP())
        assert {r.url.path for r in network.requests} == {ATTESTATION_PATH}, "only attestation was fetched"

    def test_extra_item_in_an_unknown_format_is_preserved(self, network: Network) -> None:
        document = network.serve("enclave.example")
        extra = CryptoMaterialItem("extra", "https://example.com/key/v9", "abcd")
        document = dataclasses.replace(document, crypto_material=(*document.crypto_material, extra))
        network.documents["enclave.example"] = document
        with EnclaveHTTPClient("enclave.example", RepoPin("org/repo"), transport=EHBP()) as client:
            report = client.ensure_verified()
        assert facts_of(report).crypto_material[-1] == extra
        assert {"id": "extra", "format": extra.format, "data": "abcd"} in report.to_dict()["verified_facts"][
            "crypto_material"
        ]

    @requires_mlkem
    def test_hybrid_item_without_mlkem768_x25519(self, network: Network, monkeypatch: pytest.MonkeyPatch) -> None:
        """Without ML-KEM, the document verifies and the TLS transport works; an EHBP request is a
        ConfigurationError, nothing is sent and the enclave isn't verified again."""
        monkeypatch.setattr(_transport, "hybrid_kem_supported", lambda: False)
        hybrid = self.serve_hybrid(network)
        with EnclaveHTTPClient("enclave.example", RepoPin("org/repo")) as tls:
            facts = facts_of(tls.ensure_verified())
        assert isinstance(_transport.TLSMode().new_transport(facts), PinnedTransport)
        network.requests = []
        client = EnclaveHTTPClient("enclave.example", RepoPin("org/repo"), transport=EHBP())
        assert network.hosts() == ["enclave.example"], "the document verifies"
        for _ in range(2):
            with pytest.raises(ConfigurationError, match=re.escape(NO_HYBRID_KEM)):
                client.http_client.post("https://enclave.example/v1/x", content=b"hi")
        assert network.requests == [], "nothing is sent and the enclave isn't verified again"
        assert hybrid.plaintexts == []
        assert client.current_verification() is not None
        client.close()


class TestHPKEPQItem:
    """The optional ``hpke-pq`` item: EHBP seals to it where MLKEM768-X25519 is available and to the ``hpke`` key
    otherwise, and an ``hpke-pq`` key that fails its checks never falls back to the ``hpke`` key."""

    @staticmethod
    def serve_both(network: Network, pq_key: str | None = None) -> tuple[EHBPServer, EHBPServer | None]:
        """Serves a document with an X25519 ``hpke`` item and an ``hpke-pq`` item, and makes the enclave a server
        that holds both keys and opens a body sealed to either, choosing the key by the length of the encapsulated
        key. ``pq_key`` replaces the ``hpke-pq`` key, and the enclave then holds only the X25519 key. The enclave
        also answers key discovery with an X25519 config, which a client must not consult."""
        legacy = network.ehbp
        hybrid = EHBPServer(hybrid=True) if pq_key is None else None
        document = network.serve("enclave.example", hpke=legacy.public_key_hex)
        pq = hybrid.public_key_hex if hybrid is not None else pq_key
        assert pq is not None
        item = CryptoMaterialItem(CRYPTO_MATERIAL_ID_HPKE_PQ, KEY_MLKEM768_X25519_HPKE_V1_FORMAT, pq)
        network.documents["enclave.example"] = dataclasses.replace(
            document, crypto_material=(*document.crypto_material, item)
        )
        config = ServerIdentity.from_public_key_hex(legacy.public_key_hex).marshal_public_config()

        def handle(request: httpx.Request) -> httpx.Response:
            if request.url.path == KEYS_PATH:
                return response(200, config, {"Content-Type": KEYS_MEDIA_TYPE})
            enc = request.headers.get(ENCAPSULATED_KEY_HEADER, "")
            if hybrid is not None and len(enc) == 2 * 1120:
                return hybrid.handle(request)
            return legacy.handle(request)

        network.handler = handle
        return legacy, hybrid

    @requires_mlkem
    def test_both_items_seal_to_the_hpke_pq_key(self, network: Network) -> None:
        legacy, hybrid = self.serve_both(network)
        assert hybrid is not None
        with EnclaveHTTPClient("enclave.example", RepoPin("org/repo"), transport=EHBP()) as client:
            facts = facts_of(client.ensure_verified())
            assert facts.hpke_pq_public_key == hybrid.public_key_hex
            assert facts.hpke_public_key == legacy.public_key_hex
            assert client.http_client.post("https://enclave.example/v1/x", content=b"hi").content == b"echo:hi"
        assert [len(enc) for enc in hybrid.encapsulated_keys] == [1120], "kem_id 0x647a: sealed to the hpke-pq key"
        assert legacy.encapsulated_keys == []
        assert all(r.url.path != KEYS_PATH for r in network.requests), "key discovery is not consulted"

    @requires_mlkem
    @pytest.mark.asyncio
    async def test_async_both_items_seal_to_the_hpke_pq_key(self, network: Network) -> None:
        legacy, hybrid = self.serve_both(network)
        assert hybrid is not None
        async with await AsyncEnclaveHTTPClient.create(
            "enclave.example", RepoPin("org/repo"), transport=EHBP()
        ) as client:
            assert (await client.http_client.post("https://enclave.example/v1/x", content=b"hi")).content == b"echo:hi"
        assert [len(enc) for enc in hybrid.encapsulated_keys] == [1120]
        assert legacy.encapsulated_keys == []

    def test_without_mlkem768_x25519_both_items_seal_to_the_hpke_key(
        self, network: Network, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Without ML-KEM, the hpke-pq key is ignored, not checked, and the X25519 hpke key is used. The hpke-pq
        key here is arbitrary bytes, which a client that sealed to it or checked it would refuse."""
        monkeypatch.setattr(_transport, "hybrid_kem_supported", lambda: False)
        legacy, _ = self.serve_both(network, pq_key="ff" * 1216)
        with EnclaveHTTPClient("enclave.example", RepoPin("org/repo"), transport=EHBP()) as client:
            assert client.http_client.post("https://enclave.example/v1/x", content=b"hi").content == b"echo:hi"
            assert facts_of(client.ensure_verified()).hpke_pq_public_key == "ff" * 1216, "the item is preserved"
        assert [len(enc) for enc in legacy.encapsulated_keys] == [32], "kem_id 0x0020: sealed to the hpke key"
        assert all(r.url.path != KEYS_PATH for r in network.requests)

    @requires_mlkem
    def test_hpke_pq_key_failing_the_mlkem_check_doesnt_fall_back(self, network: Network) -> None:
        raw = bytearray(bytes.fromhex(EHBPServer(hybrid=True).public_key_hex))
        raw[1150] |= 0xF0  # the last ML-KEM-768 coefficient becomes 4095, at or above q = 3329
        raw[1151] = 0xFF
        legacy, _ = self.serve_both(network, pq_key=raw.hex())
        with pytest.raises(AttestationError, match="HPKE public key"):
            EnclaveHTTPClient("enclave.example", RepoPin("org/repo"), transport=EHBP())
        assert {r.url.path for r in network.requests} == {ATTESTATION_PATH}, "only attestation was fetched"
        assert legacy.encapsulated_keys == [], "nothing was sealed to the hpke key instead"

    @pytest.mark.parametrize("transport", [None, EHBP()], ids=["tls", "ehbp"])
    @pytest.mark.parametrize(
        ("pq_format", "pq_key", "message"),
        [
            (KEY_X25519_HPKE_V1_FORMAT, "01" * 32, '"hpke-pq" has format "https://tinfoil.sh/key/x25519-hpke/v1"'),
            ("https://example.com/key/v9", "01" * 32, '"hpke-pq" has format "https://example.com/key/v9"'),
        ],
        ids=["x25519", "unknown"],
    )
    def test_hpke_pq_item_in_another_format_is_an_attestation_error(
        self, network: Network, transport: EHBP | None, pq_format: str, pq_key: str, message: str
    ) -> None:
        document = network.serve("enclave.example")
        item = CryptoMaterialItem(CRYPTO_MATERIAL_ID_HPKE_PQ, pq_format, pq_key)
        network.documents["enclave.example"] = dataclasses.replace(
            document, crypto_material=(*document.crypto_material, item)
        )
        with pytest.raises(AttestationError, match=re.escape(message)):
            EnclaveHTTPClient("enclave.example", RepoPin("org/repo"), transport=transport)

    @pytest.mark.parametrize("with_pq", [False, True], ids=["tls-only", "hpke-pq-only"])
    def test_a_document_without_an_hpke_item_fails_only_under_ehbp(self, network: Network, with_pq: bool) -> None:
        document = network.serve("enclave.example")
        items = tuple(item for item in document.crypto_material if item.id != "hpke")
        if with_pq:
            items += (CryptoMaterialItem(CRYPTO_MATERIAL_ID_HPKE_PQ, KEY_MLKEM768_X25519_HPKE_V1_FORMAT, "ff" * 1216),)
        network.documents["enclave.example"] = dataclasses.replace(document, crypto_material=items)
        with EnclaveHTTPClient("enclave.example", RepoPin("org/repo")) as tls:
            assert facts_of(tls.ensure_verified()).hpke_public_key is None, "the TLS transport needs no HPKE key"
        network.requests = []
        with pytest.raises(AttestationError, match='endorses no "hpke" key'):
            EnclaveHTTPClient("enclave.example", RepoPin("org/repo"), transport=EHBP())
        assert {r.url.path for r in network.requests} == {ATTESTATION_PATH}, "nothing but attestation is sent"

    def test_mlkem_refused_at_runtime_is_a_configuration_error_without_fallback(
        self, network: Network, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An OpenSSL that was built with ML-KEM can still refuse it at runtime, for example under a FIPS-only
        provider: loading the hpke-pq key then raises UnsupportedAlgorithm. Every EHBP request is a
        ConfigurationError, nothing is sent, the enclave isn't verified again and the hpke key isn't used."""
        monkeypatch.setattr(_transport, "hybrid_kem_supported", lambda: True)

        def refuse(_: bytes) -> None:
            raise UnsupportedAlgorithm("ML-KEM is not available under this provider")

        monkeypatch.setattr(MLKEM768PublicKey, "from_public_bytes", staticmethod(refuse))
        legacy, _ = self.serve_both(network, pq_key="ff" * 1216)
        client = EnclaveHTTPClient("enclave.example", RepoPin("org/repo"), transport=EHBP())
        assert network.hosts() == ["enclave.example"], "the document verifies once"
        for _ in range(2):
            with pytest.raises(ConfigurationError, match=re.escape(NO_HYBRID_KEM)):
                client.http_client.post("https://enclave.example/v1/x", content=b"hi")
        assert network.requests == [], "nothing is sent and the enclave isn't verified again"
        assert legacy.encapsulated_keys == [], "nothing is sealed to the hpke key instead"
        assert client.current_verification() is not None
        client.close()

    @requires_mlkem
    def test_a_rejected_hpke_pq_request_never_falls_back_to_the_hpke_key(self, network: Network) -> None:
        """An enclave that answers every body sealed to the hpke-pq key with a key configuration mismatch: the
        client verifies again and replays once, sealed to the hpke-pq key each time, and the request fails. No
        attempt is sealed with kem_id 0x0020."""
        legacy, hybrid = self.serve_both(network)
        assert hybrid is not None
        served = network.handler
        hybrid_encs: list[int] = []

        def reject_hybrid(request: httpx.Request) -> httpx.Response:
            enc = request.headers.get(ENCAPSULATED_KEY_HEADER, "")
            if len(enc) == 2 * 1120:
                hybrid_encs.append(len(enc) // 2)
                hybrid.rotated = True
            return served(request)

        network.handler = reject_hybrid
        with EnclaveHTTPClient("enclave.example", RepoPin("org/repo"), transport=EHBP()) as client:
            with pytest.raises(AttestationError) as err:
                client.http_client.post("https://enclave.example/v1/x", content=b"hi")
            assert is_key_rejection(err.value)
        assert hybrid_encs == [1120, 1120], "the first attempt and its one replay, both sealed to the hpke-pq key"
        assert legacy.encapsulated_keys == [], "no attempt is sealed with kem_id 0x0020"

"""The ``fetch_attestation`` and ``fetch_router_attestation`` options: a custom fetcher or a relay obtains the
documents and the candidate routers in place of a direct fetch, relay URLs are composed and checked before any
network I/O, an attestation fetcher's failure takes the client's error categories, a router fetcher's failure falls
back, and the caller's cancellation passes through."""

from __future__ import annotations

import asyncio
from urllib.parse import parse_qs

import httpx
import pytest

from tests import document_builder
from tests.client.helpers import Recorder, facts_of, report_of, response, verification
from tinfoil import _enclave, _fetch, _router
from tinfoil._clients import AsyncEnclaveHTTPClient, AsyncRouterHTTPClient, EnclaveHTTPClient, RouterHTTPClient
from tinfoil._errors import AttestationError, ConfigurationError, NetworkError
from tinfoil._fetch import relay_document_url
from tinfoil._fetchers import AttestationRelay, RouterAttestationRelay
from tinfoil._router import FALLBACK_HOST, HOST_HEADER
from tinfoil._trust import RepoPin
from tinfoil._types import EHBP
from tinfoil.verifier import Pin, VerificationReport, Verifier

NONCE = bytes(range(32))
REJECTED = b"rejected document"
"""A document that the verifier in these tests rejects."""


def routed(host: str = "router.example", body: bytes = b"routed") -> httpx.Response:
    """A router attestation response that names ``host``."""
    return response(200, body, {HOST_HEADER: host})


class RouterCalls:
    """A router fetcher's record: the nonces and the excluded hosts that it was given. It proposes ``hosts`` in
    turn, each with a document named after it, and fails once they run out."""

    def __init__(self, *hosts: str) -> None:
        self.hosts = list(hosts)
        self.nonces: list[bytes] = []
        self.excludes: list[list[str]] = []

    def fetch(self, nonce: bytes, exclude: list[str]) -> tuple[str, bytes]:
        self.nonces.append(nonce)
        self.excludes.append(exclude)
        if len(self.nonces) > len(self.hosts):
            raise RuntimeError("no router left")
        host = self.hosts[len(self.nonces) - 1]
        return host, REJECTED if host.startswith("rejected") else b"doc:" + host.encode()

    async def fetch_async(self, nonce: bytes, exclude: list[str]) -> tuple[str, bytes]:
        return self.fetch(nonce, exclude)


class Calls:
    """A fetcher's record: the hosts that it was asked for and the nonces that it was given."""

    def __init__(self) -> None:
        self.hosts: list[str] = []
        self.nonces: list[bytes] = []

    def fetch(self, host: str, nonce: bytes) -> bytes:
        self.hosts.append(host)
        self.nonces.append(nonce)
        return b"doc:" + host.encode()

    async def fetch_async(self, host: str, nonce: bytes) -> bytes:
        return self.fetch(host, nonce)


@pytest.fixture
def direct(monkeypatch: pytest.MonkeyPatch) -> Recorder:
    """Every direct fetch, answered with a candidate router for a router attestation request and otherwise a
    document; the verifier accepts any document but ``REJECTED``."""
    recorder = Recorder(
        lambda request: routed() if request.url.path.endswith("/router-attestation") else response(200, b"doc")
    )
    monkeypatch.setattr(_fetch, "_TRANSPORT", recorder.transport)
    monkeypatch.setattr(_fetch, "_ASYNC_TRANSPORT", recorder.async_transport)
    monkeypatch.setattr(_enclave, "VERIFICATION_RETRY_DELAY", 0.0)

    def verify(self: Verifier, doc: bytes, nonce: bytes, pin: Pin) -> VerificationReport:
        assert len(nonce) == 32
        if doc == REJECTED:
            raise AttestationError("document fails verification")
        return report_of(verification("ab" * 32, tag=doc.decode()))

    monkeypatch.setattr(Verifier, "verify_v3", verify)
    return recorder


class TestRelayURLs:
    @pytest.mark.parametrize(
        ("relay", "want"),
        [
            ("https://relay.example", "https://relay.example/.well-known/tinfoil-attestation"),
            ("https://relay.example/", "https://relay.example/.well-known/tinfoil-attestation"),
            ("https://relay.example/tinfoil", "https://relay.example/tinfoil/.well-known/tinfoil-attestation"),
            ("https://relay.example/tinfoil/", "https://relay.example/tinfoil/.well-known/tinfoil-attestation"),
            ("http://localhost:8080/a/b", "http://localhost:8080/a/b/.well-known/tinfoil-attestation"),
        ],
    )
    def test_attestation_path_joins_under_the_relay(self, relay: str, want: str) -> None:
        url = relay_document_url(relay, "enclave.example:8443", NONCE)
        assert url == f"{want}?nonce={NONCE.hex()}&enclave=enclave.example%3A8443"

    @pytest.mark.parametrize(
        ("relay", "want"),
        [
            ("https://relay.example", "https://relay.example/router-attestation"),
            ("https://relay.example/", "https://relay.example/router-attestation"),
            ("https://relay.example/tinfoil", "https://relay.example/tinfoil/router-attestation"),
            ("https://relay.example/tinfoil/", "https://relay.example/tinfoil/router-attestation"),
            ("http://127.0.0.1:9000", "http://127.0.0.1:9000/router-attestation"),
        ],
    )
    def test_router_attestation_path_joins_under_the_relay(self, direct: Recorder, relay: str, want: str) -> None:
        assert RouterAttestationRelay(relay).fetch(NONCE) == ("router.example", b"routed")
        assert str(direct.requests[0].url) == f"{want}?nonce={NONCE.hex()}", "only the nonce when nothing is excluded"

    def test_relay_requests_carry_the_sdk_headers_and_return_the_body(self, direct: Recorder) -> None:
        direct.handler = lambda request: (
            routed("router.example:8443", b"routed document")
            if request.url.path.endswith("/router-attestation")
            else response(200, b"relayed document")
        )
        assert AttestationRelay("https://relay.example/t/").fetch("enclave.example", NONCE) == b"relayed document"
        assert RouterAttestationRelay("https://relay.example/atc").fetch(NONCE, ["a.example", "b.example:8443"]) == (
            "router.example:8443",
            b"routed document",
        )
        attestation, router = direct.requests
        assert str(attestation.url) == relay_document_url("https://relay.example/t", "enclave.example", NONCE)
        assert str(router.url) == (
            f"https://relay.example/atc/router-attestation?nonce={NONCE.hex()}&exclude=a.example,b.example%3A8443"
        )
        for request in (attestation, router):
            assert request.headers["Tinfoil-SDK"] == "tinfoil-python"
            assert "Tinfoil-SDK-Version" in request.headers
            assert "Authorization" not in request.headers, "nothing that identifies the caller"

    @pytest.mark.parametrize(
        "answer",
        [
            response(503, b"", {HOST_HEADER: "router.example"}),
            response(200, b"document"),
            routed("https://router.example/"),
            httpx.Response(200, content=b"document", headers=[(HOST_HEADER, "a.example"), (HOST_HEADER, "b.example")]),
            httpx.Response(200, content=b"document", headers=[(HOST_HEADER, "a.example"), (HOST_HEADER, "a.example")]),
            httpx.Response(302, headers={"Location": "http://relay.example/elsewhere"}),
        ],
        ids=[
            "error status",
            "missing host",
            "invalid host",
            "two different hosts",
            "the same host twice",
            "insecure redirect",
        ],
    )
    def test_a_relayed_router_goes_through_the_same_rules(self, direct: Recorder, answer: httpx.Response) -> None:
        direct.handler = lambda _: answer
        with pytest.raises(NetworkError):
            RouterAttestationRelay("https://relay.example").fetch(NONCE)

    def test_a_relayed_router_document_has_the_size_limit(
        self, direct: Recorder, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(_router, "MAX_DOCUMENT_BYTES", 4)
        with pytest.raises(NetworkError, match="exceeds 4 bytes"):
            RouterAttestationRelay("https://relay.example").fetch(NONCE)

    def test_a_relay_checks_its_url_when_it_is_called(self, direct: Recorder) -> None:
        """A relay that a caller wraps in its own callable is not checked at construction, so it checks its URL
        itself."""
        with pytest.raises(ConfigurationError, match="invalid router attestation relay URL"):
            RouterAttestationRelay("http://app.example").fetch(NONCE)
        with pytest.raises(ConfigurationError, match="nonce"):
            RouterAttestationRelay("https://app.example").fetch(NONCE[:4])
        assert direct.requests == []


INVALID_RELAY_URLS = [
    "http://relay.example/",
    "http://0.0.0.0:8080/",
    "ftp://relay.example/",
    "/relay",
    "",
    "https://u:p@relay.example/",
    "https://relay.example/?x=1",
    "https://relay.example/?",
    "https://relay.example/#",
]


class TestConstruction:
    @pytest.mark.parametrize("url", INVALID_RELAY_URLS)
    def test_relay_urls_are_checked_before_any_io(self, direct: Recorder, url: str) -> None:
        with pytest.raises(ConfigurationError, match="invalid attestation relay URL"):
            EnclaveHTTPClient("enclave.example", RepoPin("o/r"), fetch_attestation=AttestationRelay(url))
        with pytest.raises(ConfigurationError, match="invalid attestation relay URL"):
            RouterHTTPClient(fetch_attestation=AttestationRelay(url))
        with pytest.raises(ConfigurationError, match="invalid router attestation relay URL"):
            RouterHTTPClient(fetch_router_attestation=RouterAttestationRelay(url))
        assert direct.requests == []

    @pytest.mark.asyncio
    @pytest.mark.parametrize("url", INVALID_RELAY_URLS)
    async def test_relay_urls_are_checked_before_any_io_on_the_async_client(self, direct: Recorder, url: str) -> None:
        with pytest.raises(ConfigurationError, match="invalid router attestation relay URL"):
            await AsyncRouterHTTPClient.create(fetch_router_attestation=RouterAttestationRelay(url))
        assert direct.requests == []

    @pytest.mark.parametrize(
        "url",
        ["https://app.example", "https://app.example/tinfoil/", "http://localhost:8080/tinfoil", "http://[::1]:8080"],
    )
    def test_valid_relay_urls_are_accepted(self, direct: Recorder, url: str) -> None:
        client = RouterHTTPClient(
            transport=EHBP(),
            fetch_attestation=AttestationRelay(url),
            fetch_router_attestation=RouterAttestationRelay(url),
        )
        assert client.enclave == "router.example"
        client.close()

    def test_other_values_are_refused_before_any_io(self, direct: Recorder) -> None:
        calls = Calls()
        for value in ("https://relay.example/", RouterAttestationRelay("https://relay.example/"), 5):
            with pytest.raises(ConfigurationError, match="fetch_attestation must be a callable or a relay"):
                EnclaveHTTPClient("enclave.example", RepoPin("o/r"), fetch_attestation=value)  # type: ignore[arg-type]
        for other in ("https://relay.example/", AttestationRelay("https://relay.example/"), 5):
            with pytest.raises(ConfigurationError, match="fetch_router_attestation must be a callable or a relay"):
                RouterHTTPClient(fetch_router_attestation=other)  # type: ignore[arg-type]
        with pytest.raises(ConfigurationError, match="asynchronous"):
            EnclaveHTTPClient("enclave.example", RepoPin("o/r"), fetch_attestation=calls.fetch_async)  # type: ignore[arg-type]
        assert direct.requests == []
        assert calls.hosts == []


class TestCustomFetchers:
    def test_the_fetcher_serves_every_verification_of_an_enclave_client(self, direct: Recorder) -> None:
        calls = Calls()
        client = EnclaveHTTPClient("enclave.example", RepoPin("o/r"), transport=EHBP(), fetch_attestation=calls.fetch)
        assert facts_of(client.last_verification_attempt()[0]).code_tag == "doc:enclave.example"
        client.reverify()
        assert calls.hosts == ["enclave.example", "enclave.example"]
        assert len(set(calls.nonces)) == 2, "each verification has a fresh nonce"
        assert direct.requests == [], "nothing is fetched directly"
        client.close()

    def test_the_fetchers_serve_discovery_candidates_and_the_fallback(self, direct: Recorder) -> None:
        """A candidate's document comes with it; ``fetch_attestation`` obtains the documents of every later
        verification of the chosen router and of the fallback, and nothing is fetched directly."""
        calls = Calls()
        routers = RouterCalls("a.example")
        client = RouterHTTPClient(
            transport=EHBP(), fetch_attestation=calls.fetch, fetch_router_attestation=routers.fetch
        )
        assert client.enclave == "a.example"
        assert facts_of(client.current_verification()).code_tag == "doc:a.example"
        assert calls.hosts == [], "the candidate's document came with it"
        client.reverify()
        assert calls.hosts == ["a.example"], "re-verification goes through fetch_attestation"
        assert len(routers.nonces) == 1, "never through the router fetch"
        client.close()

        calls.hosts.clear()
        client = RouterHTTPClient(
            transport=EHBP(), fetch_attestation=calls.fetch, fetch_router_attestation=RouterCalls().fetch
        )
        assert client.enclave == FALLBACK_HOST
        assert calls.hosts == [FALLBACK_HOST], "the fallback is fetched through fetch_attestation"
        assert direct.requests == []
        client.close()

    def test_a_rejected_router_is_excluded_from_the_next_call(self, direct: Recorder) -> None:
        routers = RouterCalls("rejected.example", "a.example")
        attempts: list[str] = []
        client = RouterHTTPClient(
            transport=EHBP(),
            fetch_router_attestation=routers.fetch,
            on_verification_attempt=lambda host, _, __: attempts.append(host),
        )
        assert client.enclave == "a.example"
        assert routers.excludes == [[], ["rejected.example"]]
        assert routers.nonces[0] != routers.nonces[1], "a fresh nonce for each candidate"
        assert attempts == ["rejected.example", "a.example"]
        assert direct.requests == []
        client.close()

    @pytest.mark.parametrize(
        "result",
        [
            RuntimeError("relay down"),
            ConfigurationError("relay misconfigured"),
            asyncio.CancelledError(),
            "a.example",
            ("a.example",),
            ("a.example", "doc"),
            (b"a.example", b"doc"),
            None,
            ("https://a.example", b"doc"),
            ("a.example", bytes((32 << 20) + 1)),
        ],
        ids=repr,
    )
    def test_a_failing_router_fetcher_falls_back(self, direct: Recorder, result: object) -> None:
        """A router fetcher's failure is never reported: discovery falls back to the fallback, whose error, if any,
        is the client's, and Tinfoil's endpoint is not contacted."""
        calls: list[list[str]] = []

        def fetch(nonce: bytes, exclude: list[str]) -> tuple[str, bytes]:
            calls.append(exclude)
            if isinstance(result, BaseException):
                raise result
            return result  # type: ignore[return-value]

        attempts: list[str] = []

        def no_route(host: str, nonce: bytes) -> bytes:
            raise RuntimeError("unreachable")

        with pytest.raises(NetworkError) as raised:
            RouterHTTPClient(
                fetch_attestation=no_route,
                fetch_router_attestation=fetch,
                on_verification_attempt=lambda host, _, __: attempts.append(host),
            )
        assert not isinstance(raised.value.__cause__, ConfigurationError)
        assert calls == [[]], "a failed fetch ends discovery"
        assert attempts == [FALLBACK_HOST, FALLBACK_HOST], "the fallback, with its retry"
        assert direct.requests == []

    def test_a_router_fetcher_that_returns_an_excluded_host_falls_back(self, direct: Recorder) -> None:
        routers = RouterCalls("rejected.example", "REJECTED.example")
        client = RouterHTTPClient(
            transport=EHBP(), fetch_attestation=Calls().fetch, fetch_router_attestation=routers.fetch
        )
        assert client.enclave == FALLBACK_HOST
        assert len(routers.nonces) == 2
        client.close()

    def test_relays_serve_a_router_client(self, direct: Recorder) -> None:
        direct.handler = lambda request: (
            routed("a.example") if request.url.path == "/atc/router-attestation" else response(200, b"relayed")
        )
        client = RouterHTTPClient(
            transport=EHBP(),
            fetch_attestation=AttestationRelay("https://app.example/att"),
            fetch_router_attestation=RouterAttestationRelay("https://app.example/atc/"),
        )
        assert client.enclave == "a.example"
        client.reverify()
        assert {request.url.host for request in direct.requests} == {"app.example"}, "only the relay origin"
        assert [request.url.path for request in direct.requests] == [
            "/atc/router-attestation",
            "/att/.well-known/tinfoil-attestation",
        ], "the candidate, then its re-verification"
        assert direct.requests[1].url.params["enclave"] == "a.example"
        client.close()

    def test_candidates_from_a_relay_go_through_discovery(self, direct: Recorder) -> None:
        """Candidates from a router relay go through discovery as Tinfoil's do: a rejected one is excluded from the
        next fetch, and a failed fetch falls back to the fallback, whose document comes through the attestation
        relay."""

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path != "/tinfoil/router-attestation":
                return response(503)
            if "exclude" in parse_qs(request.url.query.decode()):
                return response(503)
            return routed("a.example", REJECTED)

        direct.handler = handler
        origin = "https://app.example/tinfoil"
        attempts: list[str] = []
        with pytest.raises(NetworkError):
            RouterHTTPClient(
                transport=EHBP(origin),
                fetch_attestation=AttestationRelay(origin),
                fetch_router_attestation=RouterAttestationRelay(origin),
                on_verification_attempt=lambda host, _, __: attempts.append(host),
            )
        assert [request.url.path for request in direct.requests] == [
            "/tinfoil/router-attestation",
            "/tinfoil/router-attestation",
            "/tinfoil/.well-known/tinfoil-attestation",
            "/tinfoil/.well-known/tinfoil-attestation",
        ], "discovery still runs with a proxy, then the fallback with its retry"
        first, second = (parse_qs(r.url.query.decode()) for r in direct.requests[:2])
        assert second["exclude"] == ["a.example"]
        assert first["nonce"] != second["nonce"]
        assert attempts == ["a.example", FALLBACK_HOST, FALLBACK_HOST]

    def test_errors_take_the_client_categories(self, direct: Recorder) -> None:
        failure = RuntimeError("relay down")

        def raising(host: str, nonce: bytes) -> bytes:
            raise failure

        with pytest.raises(NetworkError) as network:
            EnclaveHTTPClient("enclave.example", RepoPin("o/r"), fetch_attestation=raising)
        assert network.value.__cause__ is failure
        attestation = AttestationError("rejected by the relay")

        def categorized(host: str, nonce: bytes) -> bytes:
            raise attestation

        with pytest.raises(AttestationError) as kept:
            EnclaveHTTPClient("enclave.example", RepoPin("o/r"), fetch_attestation=categorized)
        assert kept.value is attestation
        with pytest.raises(NetworkError, match="returned str, not bytes"):
            EnclaveHTTPClient("enclave.example", RepoPin("o/r"), fetch_attestation=lambda h, n: "doc")  # type: ignore[arg-type,return-value]

    def test_a_document_for_another_nonce_is_an_attestation_error(
        self, direct: Recorder, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.undo()  # the real verifier
        monkeypatch.setattr(_enclave, "VERIFICATION_RETRY_DELAY", 0.0)
        stale = document_builder.encode(document_builder.build_raw(document_builder.test_nonce()))
        with pytest.raises(AttestationError):
            EnclaveHTTPClient("enclave.example", RepoPin("o/r"), fetch_attestation=lambda host, nonce: stale)


class TestAsync:
    @pytest.mark.asyncio
    async def test_async_fetchers_serve_the_async_clients(self, direct: Recorder) -> None:
        calls = Calls()
        client = await AsyncEnclaveHTTPClient.create(
            "enclave.example", RepoPin("o/r"), transport=EHBP(), fetch_attestation=calls.fetch_async
        )
        await client.reverify()
        assert calls.hosts == ["enclave.example", "enclave.example"]
        await client.close()

        calls.hosts.clear()
        routers = RouterCalls("rejected.example", "a.example")
        router = await AsyncRouterHTTPClient.create(
            transport=EHBP(), fetch_attestation=calls.fetch_async, fetch_router_attestation=routers.fetch_async
        )
        assert router.enclave == "a.example"
        assert routers.excludes == [[], ["rejected.example"]]
        await router.reverify()
        assert calls.hosts == ["a.example"]
        await router.close()
        relayed = await AsyncRouterHTTPClient.create(
            transport=EHBP(),
            fetch_attestation=AttestationRelay("https://app.example/"),
            fetch_router_attestation=RouterAttestationRelay("https://app.example/"),
        )
        assert relayed.enclave == "router.example"
        assert {request.url.host for request in direct.requests} == {"app.example"}
        assert [request.url.path for request in direct.requests] == ["/router-attestation"]
        await relayed.close()

    @pytest.mark.asyncio
    async def test_a_failing_async_router_fetcher_falls_back(self, direct: Recorder) -> None:
        async def failing(nonce: bytes, exclude: list[str]) -> tuple[str, bytes]:
            raise ConfigurationError("relay misconfigured")

        async def cancelled(nonce: bytes, exclude: list[str]) -> tuple[str, bytes]:
            raise asyncio.CancelledError  # not the caller's cancellation

        async def malformed(nonce: bytes, exclude: list[str]) -> tuple[str, bytes]:
            return "a.example"  # type: ignore[return-value]

        for fetch in (failing, cancelled, malformed):
            client = await AsyncRouterHTTPClient.create(
                transport=EHBP(), fetch_attestation=Calls().fetch_async, fetch_router_attestation=fetch
            )
            assert client.enclave == FALLBACK_HOST, fetch.__name__
            await client.close()
        assert direct.requests == []

    @pytest.mark.asyncio
    async def test_an_async_router_fetcher_that_does_not_return_in_time_falls_back(
        self, direct: Recorder, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("tinfoil._fetchers.FETCH_TIMEOUT", 0.05)

        async def hanging(nonce: bytes, exclude: list[str]) -> tuple[str, bytes]:
            await asyncio.Event().wait()
            raise AssertionError("unreachable")

        client = await AsyncRouterHTTPClient.create(
            transport=EHBP(), fetch_attestation=Calls().fetch_async, fetch_router_attestation=hanging
        )
        assert client.enclave == FALLBACK_HOST
        await client.close()

    @pytest.mark.asyncio
    async def test_the_callers_cancellation_passes_through_a_router_fetcher(self, direct: Recorder) -> None:
        started = asyncio.Event()
        calls = Calls()

        async def hanging(nonce: bytes, exclude: list[str]) -> tuple[str, bytes]:
            started.set()
            await asyncio.Event().wait()
            raise AssertionError("unreachable")

        task = asyncio.create_task(
            AsyncRouterHTTPClient.create(fetch_attestation=calls.fetch_async, fetch_router_attestation=hanging)
        )
        await started.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert calls.hosts == [], "discovery does not fall back"

    @pytest.mark.asyncio
    async def test_the_callers_cancellation_passes_through_a_router_relay(
        self, direct: Recorder, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        started = asyncio.Event()

        async def hanging(request: httpx.Request) -> httpx.Response:
            started.set()
            await asyncio.Event().wait()
            raise AssertionError("unreachable")

        monkeypatch.setattr(_fetch, "_ASYNC_TRANSPORT", httpx.MockTransport(hanging))
        for call in (
            lambda: RouterAttestationRelay("https://relay.example").fetch_async(NONCE),
            lambda: AsyncRouterHTTPClient.create(
                fetch_router_attestation=RouterAttestationRelay("https://relay.example")
            ),
        ):
            started.clear()
            task = asyncio.create_task(call())
            await started.wait()
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task

    @pytest.mark.asyncio
    async def test_a_synchronous_router_fetcher_is_refused_on_an_async_client(self, direct: Recorder) -> None:
        with pytest.raises(ConfigurationError, match="must return an awaitable"):
            await AsyncRouterHTTPClient.create(fetch_router_attestation=RouterCalls("a.example").fetch)  # type: ignore[arg-type]
        assert direct.requests == [], "discovery stops rather than falling back"

    def test_an_async_router_fetcher_is_refused_on_a_sync_client(self, direct: Recorder) -> None:
        routers = RouterCalls("a.example")
        with pytest.raises(ConfigurationError, match="asynchronous"):
            RouterHTTPClient(fetch_router_attestation=routers.fetch_async)  # type: ignore[arg-type]
        with pytest.raises(ConfigurationError, match="returned an awaitable"):
            RouterHTTPClient(fetch_router_attestation=lambda nonce, exclude: routers.fetch_async(nonce, exclude))  # type: ignore[arg-type,return-value]
        assert direct.requests == []

    def test_an_enclave_refuses_a_fetcher_of_the_other_kind_rather_than_fetching_directly(
        self, direct: Recorder
    ) -> None:
        async def fetch_async(host: str, nonce: bytes, limit: object, deadline: object) -> bytes:
            return b"doc"

        def fetch(host: str, nonce: bytes, limit: object, deadline: object) -> bytes:
            return b"doc"

        with pytest.raises(ConfigurationError, match="asynchronous"):
            _enclave.Enclave("enclave.example", Pin(repo="o/r"), fetch_document_async=fetch_async).verify()
        with pytest.raises(ConfigurationError, match="synchronous"):
            asyncio.run(_enclave.Enclave("enclave.example", Pin(repo="o/r"), fetch_document=fetch).verify_async())
        assert direct.requests == []

    @pytest.mark.asyncio
    async def test_a_synchronous_fetcher_is_refused_on_an_async_client(self, direct: Recorder) -> None:
        with pytest.raises(ConfigurationError, match="must return an awaitable"):
            await AsyncEnclaveHTTPClient.create("enclave.example", RepoPin("o/r"), fetch_attestation=Calls().fetch)  # type: ignore[arg-type]

    @pytest.mark.asyncio
    async def test_the_callers_cancellation_passes_through(self, direct: Recorder) -> None:
        started = asyncio.Event()

        async def hanging(host: str, nonce: bytes) -> bytes:
            started.set()
            await asyncio.Event().wait()
            raise AssertionError("unreachable")

        task = asyncio.create_task(
            AsyncEnclaveHTTPClient.create("enclave.example", RepoPin("o/r"), fetch_attestation=hanging)
        )
        await started.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    @pytest.mark.asyncio
    async def test_a_fetcher_that_does_not_return_in_time_is_a_network_error(
        self, direct: Recorder, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("tinfoil._fetchers.FETCH_TIMEOUT", 0.05)

        async def hanging(host: str, nonce: bytes) -> bytes:
            await asyncio.Event().wait()
            raise AssertionError("unreachable")

        with pytest.raises(NetworkError, match="did not return within"):
            await AsyncEnclaveHTTPClient.create("enclave.example", RepoPin("o/r"), fetch_attestation=hanging)

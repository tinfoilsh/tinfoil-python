"""Router discovery: each candidate comes with its document for a fresh nonce, from Tinfoil's endpoint or a caller's
fetcher; a rejected candidate is excluded from the next fetch; a failed fetch or the deadline falls back; the
caller's cancellation ends discovery without a fallback; and the chosen router keeps its verification."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from tests import document_builder
from tests.client.helpers import Recorder, current_facts, reporting, reporting_async, response, verification
from tinfoil import _enclave, _fetch, _router
from tinfoil._enclave import Enclave
from tinfoil._errors import AttestationError, ConfigurationError, NetworkError, TinfoilError
from tinfoil._router import (
    DEFAULT_ROUTER_BASE_URL,
    DEFAULT_ROUTER_NAME,
    FALLBACK_HOST,
    HOST_HEADER,
    check_router_host,
    discover,
    discover_async,
    fetch_router_attestation,
    router_attestation_url,
)
from tinfoil._transport import CLIENT_CLOSED, AsyncAttestedTransport, AttestedTransport, mode_for
from tinfoil._types import EHBP, TimeoutTypes
from tinfoil.verifier import NONCE_SIZE, Pin, VerifiedFacts

from .test_transport import AsyncFakeMode, FakeMode

NONCE = bytes([0xAB]) + bytes(NONCE_SIZE - 1)
ATTESTATION_URL = f"{DEFAULT_ROUTER_BASE_URL}/router-attestation"


def built(nonce: bytes) -> bytes:
    """A document that answers ``nonce``, which the verifier rejects only at a step after it has checked the
    nonce."""
    return document_builder.build(nonce)[1]


def candidate(status: int, host: str | None, body: bytes = b"document") -> httpx.Response:
    """A response from the router endpoint that names ``host``, or no router when it is None."""
    return response(status, body, {HOST_HEADER: host} if host is not None else None)


@pytest.fixture
def atc(monkeypatch: pytest.MonkeyPatch) -> Recorder:
    """Every direct fetch, whether from Tinfoil's endpoint or from an enclave, recorded and answered by the
    handler, which fails by default."""
    monkeypatch.setattr(_enclave, "VERIFICATION_RETRY_DELAY", 0.0)

    def unreachable(_: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no network in this test")

    recorder = Recorder(unreachable)
    monkeypatch.setattr(_fetch, "_TRANSPORT", recorder.transport)
    monkeypatch.setattr(_fetch, "_ASYNC_TRANSPORT", recorder.async_transport)
    return recorder


class Fetcher:
    """A router fetcher that records each call and returns what ``result`` returns for it."""

    def __init__(self, result: Callable[[int, bytes], tuple[str, bytes]]) -> None:
        self.result = result
        self.nonces: list[bytes] = []
        self.excludes: list[list[str]] = []

    def __call__(
        self, nonce: bytes, exclude: list[str], limit: TimeoutTypes, deadline: float | None
    ) -> tuple[str, bytes]:
        self.nonces.append(nonce)
        self.excludes.append(exclude)
        return self.result(len(self.nonces) - 1, nonce)


class DocumentFetcher:
    """A ``fetch_document`` that records the hosts whose documents are fetched, and fails each fetch."""

    def __init__(self) -> None:
        self.hosts: list[str] = []

    def __call__(self, host: str, nonce: bytes, timeout: object, deadline: object) -> bytes:
        self.hosts.append(host)
        raise NetworkError("unreachable")


def tls(enclave: Enclave) -> AttestedTransport:
    return AttestedTransport(enclave, FakeMode())


def passing(verified: list[str]) -> Callable[[Enclave], AttestedTransport]:
    """``new_transport`` whose verification of any document passes, recording each verified host."""

    def new_transport(enclave: Enclave) -> AttestedTransport:
        def fetch() -> VerifiedFacts:
            verified.append(enclave.host)
            return verification(enclave.host)

        test_enclave = Enclave(
            enclave.host,
            enclave.pin,
            verifier=enclave.verifier,
            verification_check=enclave._check,
            on_verification_attempt=enclave._on_verification_attempt,
            _fetch=reporting(fetch),
        )
        return AttestedTransport(test_enclave, FakeMode())

    return new_transport


class TestURL:
    @pytest.mark.parametrize(
        ("base", "want"),
        [
            ("https://atc.tinfoil.sh", "https://atc.tinfoil.sh/router-attestation"),
            ("https://app.example", "https://app.example/router-attestation"),
            ("https://app.example/", "https://app.example/router-attestation"),
            ("https://app.example/tinfoil", "https://app.example/tinfoil/router-attestation"),
            ("https://app.example/tinfoil/", "https://app.example/tinfoil/router-attestation"),
            ("http://127.0.0.1:8080/tinfoil", "http://127.0.0.1:8080/tinfoil/router-attestation"),
        ],
    )
    def test_the_path_joins_under_the_base(self, base: str, want: str) -> None:
        assert router_attestation_url(base, NONCE, []) == f"{want}?nonce={NONCE.hex()}", "only the nonce"

    def test_excluded_hosts_are_escaped_and_joined_by_commas(self) -> None:
        url = router_attestation_url(
            "https://app.example/tinfoil", NONCE, ["a.example", "b.example:8443", "[::1]:8443"]
        )
        assert url == (
            f"https://app.example/tinfoil/router-attestation?nonce={NONCE.hex()}"
            "&exclude=a.example,b.example%3A8443,%5B%3A%3A1%5D%3A8443"
        )

    def test_a_short_nonce_is_refused(self) -> None:
        with pytest.raises(ValueError, match="nonce"):
            router_attestation_url("https://app.example", NONCE[:4], [])


ROUTER_HOSTS_ACCEPTED = [
    "router.example",
    "ROUTER.example",
    "router.example:8443",
    "a",
    "192.0.2.1",
    "[2001:db8::1]",
    "[2001:DB8::1]:8443",
    "[::1]",
    "0.0.0.0",
    "255.255.255.255",
    "1x.example",
    "a.0b",
    "a.example:444",
    "a.example:4430",
    "192.0.2.1:8443",
]
ROUTER_HOSTS_REJECTED = [
    "",
    "router-%61.example",
    "a.example%3A443",
    "a.example,b.example",
    "a.example, b.example",
    "a.example.",
    "a..example",
    ".a.example",
    "a_b.example",
    "router .example",
    "https://a.example",
    "a.example/path",
    "user@a.example",
    "a.example?q",
    "a.example#f",
    "[fe80::1%25en0]",
    "[fe80::1%en0]",
    "[2001:0db8::1]",
    "[2001:db8:0:0:0:0:0:1]",
    "[::ffff:c000:201]",
    "[192.0.2.1]",
    "[::1",
    "[::1]x",
    "[::1]:0",
    "a.example:",
    "a.example:0",
    "a.example:0443",
    "a.example:65536",
    "a.example:+443",
    "a.example:\u0664\u0664\u0663",
    "a:b:c",
    "r\u00f6uter.example",
    "a" * 64 + ".example",
    ".".join(["a" * 60] * 5),
    "127.1",
    "127.000.0.1",
    "256.0.0.1",
    "1.2.3.4.5",
    "0x7f.0.0.1",
    "a.0x7f",
    "a.0X7F",
    "a.123",
    "01.2.3.4",
    "0",
    "a.example:443",
    "[::1]:443",
    "192.0.2.1:443",
    "[::ffff:192.0.2.1]",
    "[::FFFF:192.0.2.1]:8443",
]


class TestRouterHost:
    """A router has one spelling, so that an excluded router cannot come back under an alias."""

    @pytest.mark.parametrize("host", ROUTER_HOSTS_ACCEPTED)
    def test_accepts_the_one_spelling(self, host: str) -> None:
        assert check_router_host(host) == host

    @pytest.mark.parametrize("host", ROUTER_HOSTS_REJECTED)
    def test_rejects_every_other_spelling(self, host: str) -> None:
        with pytest.raises(ValueError, match="router"):
            check_router_host(host)

    def test_the_limits_are_inclusive(self) -> None:
        check_router_host("a" * 63 + ".example")
        check_router_host(".".join(["a" * 63] * 3 + ["a" * 61]))  # 253 characters
        check_router_host("a.example:65535")
        check_router_host("a.example:1")

    def test_quotes_only_the_start_of_a_long_host(self) -> None:
        with pytest.raises(ValueError, match="invalid router host") as raised:
            check_router_host("a" * 256 + "_" * (1 << 20))
        message = str(raised.value)
        assert len(message.encode()) < 1024
        assert "'" + "a" * 256 + "…'" in message

    def test_quotes_a_short_host_whole(self) -> None:
        with pytest.raises(ValueError, match="invalid router host") as raised:
            check_router_host("a" * 255 + "_")
        assert "'" + "a" * 255 + "_'" in str(raised.value)

    def test_an_alias_of_an_excluded_router_is_a_failed_fetch(self, atc: Recorder) -> None:
        hosts = iter(["router-a.example", "router-%61.example"])
        fetcher = Fetcher(lambda call, nonce: (next(hosts), built(nonce)))
        keyed = discover(None, None, tls, fetch_router=fetcher)
        assert keyed.enclave.host == FALLBACK_HOST
        assert fetcher.excludes == [[], ["router-a.example"]]


class TestFetch:
    def test_reads_the_host_and_the_document(self, atc: Recorder) -> None:
        atc.handler = lambda _: candidate(200, "router.example:8443")
        assert fetch_router_attestation(NONCE, ["a.example"], base_url="https://app.example/tinfoil") == (
            "router.example:8443",
            b"document",
        )
        [request] = atc.requests
        assert request.method == "GET"
        assert request.url.path == "/tinfoil/router-attestation"
        assert request.url.query == f"nonce={NONCE.hex()}&exclude=a.example".encode()
        assert request.headers["Tinfoil-SDK"] == "tinfoil-python"
        assert "Tinfoil-SDK-Version" in request.headers
        assert "Authorization" not in request.headers, "nothing that identifies the caller"

    @pytest.mark.parametrize(
        ("status", "host", "body"),
        [
            (503, "router.example", b""),
            (502, "router.example", b""),
            (304, "router.example", b""),
            (200, "router.example", b"a" * (32 << 20 | 1)),
            (200, None, b"document"),
            (200, "", b"document"),
            (200, "https://router.example", b"document"),
            (200, "router.example/path", b"document"),
            (200, "user@router.example", b"document"),
            (200, "router.example?a=1", b"document"),
            (200, "router.example#f", b"document"),
            (200, "router .example", b"document"),
            (200, "router%2eexample", b"document"),
            (200, "router.example:99999", b"document"),
        ],
    )
    def test_applies_the_fetch_rules(self, atc: Recorder, status: int, host: str | None, body: bytes) -> None:
        atc.handler = lambda _: candidate(status, host, body)
        with pytest.raises(NetworkError):
            fetch_router_attestation(NONCE)

    @pytest.mark.parametrize(
        "hosts",
        [["a.example", "b.example"], ["router.example", "router.example"]],
        ids=["two different hosts", "the same host twice"],
    )
    def test_refuses_a_repeated_host_header(self, atc: Recorder, hosts: list[str]) -> None:
        atc.handler = lambda _: httpx.Response(200, content=b"document", headers=[(HOST_HEADER, h) for h in hosts])
        with pytest.raises(NetworkError, match=f"repeated {HOST_HEADER}"):
            fetch_router_attestation(NONCE)

    def test_refuses_insecure_redirects(self, atc: Recorder) -> None:
        for location, refused in (
            ("https://mirror.example/router-attestation", False),
            ("http://mirror.example/router-attestation", True),
        ):

            def handler(request: httpx.Request, location: str = location) -> httpx.Response:
                if request.url.host == "atc.tinfoil.sh":
                    return response(302, headers={"Location": location})
                return candidate(200, "router.example")

            atc.handler = handler
            if refused:
                with pytest.raises(NetworkError, match="refusing redirect to non-HTTPS URL"):
                    fetch_router_attestation(NONCE)
            else:
                assert fetch_router_attestation(NONCE)[0] == "router.example"

    def test_a_short_nonce_is_a_configuration_error(self, atc: Recorder) -> None:
        with pytest.raises(ConfigurationError):
            fetch_router_attestation(NONCE[:4])
        assert atc.requests == []


def test_discovery_fetches_candidates_from_tinfoil(atc: Recorder) -> None:
    """Without a fetcher, candidates come from Tinfoil's endpoint, and the fallback's document directly from it."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host != "atc.tinfoil.sh":
            raise httpx.ConnectError("unreachable")
        query = parse_qs(request.url.query.decode())
        if "exclude" in query:
            return candidate(503, None, b"")
        return candidate(200, "a.example", built(bytes.fromhex(query["nonce"][0])))

    atc.handler = handler
    keyed = discover(None, None, tls)
    assert keyed.enclave.host == FALLBACK_HOST, "no router is left"
    assert keyed.enclave.pin == Pin(repo=DEFAULT_ROUTER_NAME, project=DEFAULT_ROUTER_NAME)
    assert current_facts(keyed) is None, "discovery leaves its fallback unverified"
    with pytest.raises(NetworkError):
        keyed.ensure_verified()
    assert [f"{r.url.scheme}://{r.url.host}{r.url.path}" for r in atc.requests] == [
        ATTESTATION_URL,
        ATTESTATION_URL,
        f"https://{FALLBACK_HOST}/.well-known/tinfoil-attestation",
        f"https://{FALLBACK_HOST}/.well-known/tinfoil-attestation",
    ], "the candidate is verified from the document that came with it, and the fallback with one retry"
    first, second = (parse_qs(r.url.query.decode()) for r in atc.requests[:2])
    assert "exclude" not in first, "nothing is excluded at first"
    assert second["exclude"] == ["a.example"]
    assert first["nonce"] != second["nonce"], "a fresh nonce for each candidate"


def test_discovery_excludes_rejected_candidates(atc: Recorder) -> None:
    """A rejected candidate is excluded from the next fetch, which has a fresh nonce, and each document is
    verified against the nonce that was sent for it."""

    def result(call: int, nonce: bytes) -> tuple[str, bytes]:
        if call == 0:
            return "a.example", built(nonce)
        if call == 1:
            return "b.example:8443", built(bytes(NONCE_SIZE))
        raise RuntimeError("no router left")

    fetcher = Fetcher(result)
    documents = DocumentFetcher()
    seen: list[tuple[str, TinfoilError | None]] = []
    keyed = discover(
        None,
        None,
        tls,
        fetch_router=fetcher,
        fetch_document=documents,
        on_verification_attempt=lambda host, _, err: seen.append((host, err)),
    )
    assert keyed.enclave.host == FALLBACK_HOST
    assert fetcher.excludes == [[], ["a.example"], ["a.example", "b.example:8443"]], "in the order of rejection"
    assert len(set(fetcher.nonces)) == 3, "a fresh nonce for each candidate"
    assert [host for host, _ in seen] == ["a.example", "b.example:8443"]
    assert isinstance(seen[0][1], AttestationError)
    assert "challenge nonce" not in str(seen[0][1]), "the document answers the nonce that was sent"
    assert isinstance(seen[1][1], AttestationError)
    assert "challenge nonce does not match" in str(seen[1][1]), "a document for another nonce is rejected"
    assert documents.hosts == [], "candidates' documents come only from the router fetch"
    assert atc.requests == [], "Tinfoil's endpoint is not contacted"


@pytest.mark.parametrize(
    ("name", "result"),
    [
        ("error", lambda call, nonce: (_ for _ in ()).throw(RuntimeError("unavailable"))),
        ("configuration error", lambda call, nonce: (_ for _ in ()).throw(ConfigurationError("misconfigured"))),
        ("no host", lambda call, nonce: ("", b"x")),
        ("URL as host", lambda call, nonce: ("https://a.example", b"x")),
        ("host with path", lambda call, nonce: ("a.example/v1", b"x")),
        ("oversized", lambda call, nonce: ("a.example", bytes((32 << 20) + 1))),
        ("excluded host", lambda call, nonce: ("a.example", built(nonce))),
        ("excluded, cased", lambda call, nonce: (["a.example", "A.Example"][call], built(nonce))),
    ],
)
def test_discovery_checks_what_the_fetcher_returns(
    atc: Recorder, name: str, result: Callable[[int, bytes], tuple[str, bytes]]
) -> None:
    fetcher = Fetcher(result)
    verified: list[str] = []
    keyed = discover(
        None, None, tls, fetch_router=fetcher, on_verification_attempt=lambda host, _, __: verified.append(host)
    )
    assert keyed.enclave.host == FALLBACK_HOST, "a failed fetch falls back"
    if name.startswith("excluded"):
        assert len(fetcher.nonces) == 2, "a host that was excluded ends discovery"
        assert verified == ["a.example"], "and is not verified again"
    else:
        assert len(fetcher.nonces) == 1, "a failed fetch ends discovery"
        assert verified == []
    assert atc.requests == []


def test_discovery_keeps_the_chosen_candidates_verification(atc: Recorder) -> None:
    """The chosen candidate keeps the verification of the document that came with it, so nothing verifies it again
    until it expires, and a later verification fetches through ``fetch_document``, never the router fetch."""
    fetcher = Fetcher(lambda call, nonce: ("router.example", built(nonce)))
    documents = DocumentFetcher()
    verified: list[str] = []
    chosen: list[Enclave] = []

    def new_transport(enclave: Enclave) -> AttestedTransport:
        chosen.append(enclave)
        return passing(verified)(enclave)

    keyed = discover(None, None, new_transport, fetch_router=fetcher, fetch_document=documents)
    assert keyed.enclave.host == "router.example"
    assert verified == ["router.example"]
    current = keyed.current_verification()
    assert current is not None, "the candidate's verification admits requests"
    assert current.metadata.host == "router.example"
    keyed.ensure_verified()
    assert verified == ["router.example"], "the client does not verify the router again"
    # The test replaced the candidate's verification, so verify the enclave that discovery made for it, as the
    # client does when it verifies again.
    with pytest.raises(NetworkError):
        chosen[0].verify()
    assert documents.hosts == ["router.example", "router.example"], "re-verification goes through fetch_document"
    assert len(fetcher.nonces) == 1


def test_discovery_rejects_a_candidate_whose_keys_the_mode_cannot_use(atc: Recorder) -> None:
    fetcher = Fetcher(lambda call, nonce: ("router.example", built(nonce)) if call == 0 else ("", b""))
    seen: list[TinfoilError | None] = []

    def new_transport(enclave: Enclave) -> AttestedTransport:
        # EHBP needs an HPKE key, which the verification does not endorse.
        test_enclave = Enclave(
            enclave.host,
            enclave.pin,
            on_verification_attempt=lambda _, __, err: seen.append(err),
            _fetch=reporting(lambda: verification("aa", hpke=None)),
        )
        return AttestedTransport(test_enclave, mode_for(EHBP()))

    keyed = discover(None, None, new_transport, fetch_router=fetcher)
    assert keyed.enclave.host == FALLBACK_HOST
    assert len(seen) == 1
    assert isinstance(seen[0], AttestationError)
    assert fetcher.excludes[1] == ["router.example"]


def test_discovery_uses_the_callers_policy(atc: Recorder) -> None:
    from tinfoil.verifier import Verifier

    shared = Verifier()
    checked: list[str] = []
    fetcher = Fetcher(lambda call, nonce: ("router.example", b"doc"))
    keyed = discover(shared, lambda v: checked.append(v.code_tag), passing([]), fetch_router=fetcher)
    assert keyed.enclave.verifier is shared
    assert checked == ["router.example"], "the verification check sees each candidate"


def test_a_rejection_by_the_check_excludes_the_candidate(atc: Recorder) -> None:
    hosts = iter(["a.example", "b.example"])
    fetcher = Fetcher(lambda call, nonce: (next(hosts), b"doc"))

    def check(facts: VerifiedFacts) -> None:
        if facts.code_tag == "a.example":
            raise ValueError("not this one")

    keyed = discover(None, check, passing([]), fetch_router=fetcher)
    assert keyed.enclave.host == "b.example"
    assert fetcher.excludes == [[], ["a.example"]]


def test_discovery_bounds_discovery_time(atc: Recorder, monkeypatch: pytest.MonkeyPatch) -> None:
    """One deadline bounds every fetch and verification: once it passes, no further candidate is obtained, and a
    candidate that arrives after it is refused."""
    monkeypatch.setattr(_router, "DISCOVERY_TIMEOUT", 0.3)
    verified: list[str] = []

    def slow(call: int, nonce: bytes) -> tuple[str, bytes]:
        time.sleep(0.07)
        return f"router{call}.example", b"doc"

    def rejecting(enclave: Enclave) -> AttestedTransport:
        def fetch() -> VerifiedFacts:
            verified.append(enclave.host)
            raise AttestationError("rejected")

        return AttestedTransport(Enclave(enclave.host, enclave.pin, _fetch=reporting(fetch)), FakeMode())

    fetcher = Fetcher(slow)
    start = time.monotonic()
    keyed = discover(None, None, rejecting, fetch_router=fetcher)
    assert keyed.enclave.host == FALLBACK_HOST, "discovery falls back"
    assert time.monotonic() - start < 0.5
    assert 3 <= len(fetcher.nonces) <= 5, "no candidate is obtained after the deadline"
    assert len(verified) == len(fetcher.nonces) - 1, "the candidate that arrived after the deadline is refused"


def test_the_default_fetch_is_bounded_by_the_deadline(atc: Recorder, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_router, "DISCOVERY_TIMEOUT", 0.2)

    def hanging(request: httpx.Request) -> httpx.Response:
        if request.url.host == "atc.tinfoil.sh":
            time.sleep(0.3)
        raise httpx.ReadTimeout("timed out", request=request)

    atc.handler = hanging
    start = time.monotonic()
    assert discover(None, None, tls).enclave.host == FALLBACK_HOST
    assert time.monotonic() - start < 1.0


def test_an_interrupted_discovery_closes_the_candidate_in_flight(atc: Recorder) -> None:
    built_transports: list[AttestedTransport] = []

    def new_transport(enclave: Enclave) -> AttestedTransport:
        def fetch() -> VerifiedFacts:
            raise KeyboardInterrupt

        built_transports.append(tls(Enclave(enclave.host, enclave.pin, _fetch=reporting(fetch))))
        return built_transports[-1]

    with pytest.raises(KeyboardInterrupt):
        discover(None, None, new_transport, fetch_router=Fetcher(lambda call, nonce: ("a.example", b"doc")))
    assert len(built_transports) == 1
    with pytest.raises(ConfigurationError, match=CLIENT_CLOSED):
        built_transports[0].ensure_verified()


def test_an_interruption_during_a_fetch_passes_through(atc: Recorder) -> None:
    def interrupted(call: int, nonce: bytes) -> tuple[str, bytes]:
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        discover(None, None, tls, fetch_router=Fetcher(interrupted))


class TestAsync:
    @pytest.mark.asyncio
    async def test_discovery_async(self, atc: Recorder) -> None:
        hosts = iter(["a.example", "b.example"])
        excludes: list[list[str]] = []
        nonces: list[bytes] = []

        async def fetch(
            nonce: bytes, exclude: list[str], limit: TimeoutTypes, deadline: float | None
        ) -> tuple[str, bytes]:
            excludes.append(exclude)
            nonces.append(nonce)
            return next(hosts), b"doc"

        verified: list[str] = []

        def new_transport(enclave: Enclave) -> AsyncAttestedTransport:
            async def fake() -> VerifiedFacts:
                verified.append(enclave.host)
                if enclave.host == "a.example":
                    raise AttestationError("rejected")
                return verification(enclave.host)

            test_enclave = Enclave(enclave.host, enclave.pin, _fetch_async=reporting_async(fake))
            return AsyncAttestedTransport(test_enclave, AsyncFakeMode())

        keyed = await discover_async(None, None, new_transport, fetch_router=fetch)
        assert keyed.enclave.host == "b.example"
        assert excludes == [[], ["a.example"]]
        assert len(set(nonces)) == 2
        assert verified == ["a.example", "b.example"]
        assert current_facts(keyed) is not None
        await keyed.aclose()

    @pytest.mark.asyncio
    async def test_the_default_fetch_async(self, atc: Recorder) -> None:
        atc.handler = lambda request: candidate(503, None, b"")
        keyed = await discover_async(None, None, lambda e: AsyncAttestedTransport(e, AsyncFakeMode()))
        assert keyed.enclave.host == FALLBACK_HOST
        assert [str(r.url).split("?")[0] for r in atc.requests] == [ATTESTATION_URL]
        assert atc.requests[0].headers["Tinfoil-SDK"] == "tinfoil-python"

    @pytest.mark.asyncio
    async def test_cancelled_discovery_closes_the_candidate_in_flight(self, atc: Recorder) -> None:
        verifying = asyncio.Event()
        built_transports: list[AsyncAttestedTransport] = []

        def new_transport(enclave: Enclave) -> AsyncAttestedTransport:
            async def fetch() -> VerifiedFacts:
                verifying.set()
                await asyncio.Event().wait()  # a verification that never completes
                raise AssertionError("unreachable")

            enclave = Enclave(enclave.host, enclave.pin, _fetch_async=reporting_async(fetch))
            built_transports.append(AsyncAttestedTransport(enclave, AsyncFakeMode()))
            return built_transports[-1]

        async def fetch(nonce: bytes, exclude: list[str], limit: object, deadline: object) -> tuple[str, bytes]:
            return "a.example", b"doc"

        discovery = asyncio.create_task(discover_async(None, None, new_transport, fetch_router=fetch))
        await verifying.wait()
        discovery.cancel()
        with pytest.raises(asyncio.CancelledError):
            await discovery
        assert len(built_transports) == 1
        with pytest.raises(ConfigurationError, match=CLIENT_CLOSED):
            await built_transports[0].ensure_verified()

    @pytest.mark.asyncio
    async def test_the_callers_cancellation_during_a_fetch_from_tinfoil(
        self, atc: Recorder, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        started = asyncio.Event()

        async def hanging(request: httpx.Request) -> httpx.Response:
            atc.requests.append(request)
            started.set()
            await asyncio.Event().wait()
            raise AssertionError("unreachable")

        monkeypatch.setattr(_fetch, "_ASYNC_TRANSPORT", httpx.MockTransport(hanging))
        discovery = asyncio.create_task(
            discover_async(None, None, lambda e: AsyncAttestedTransport(e, AsyncFakeMode()))
        )
        await started.wait()
        discovery.cancel()
        with pytest.raises(asyncio.CancelledError):
            await discovery
        assert [urlsplit(str(r.url)).netloc for r in atc.requests] == ["atc.tinfoil.sh"], "no fallback"

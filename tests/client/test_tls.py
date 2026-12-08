"""The pinned TLS transport against a loopback listener: the pin passes, a mismatch, an untrusted chain and a
hostname mismatch are reported as the peer lacking the key before any request is served, connections pool, and
plaintext is refused. Pinned connections use TLS 1.3 and, where Python can restrict the key exchange groups, only
the hybrid post-quantum ones; other connections keep the default settings."""

from __future__ import annotations

import os
import ssl
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest

from tests import pki
from tests.client.helpers import TLSServer, make_ca, server_certificate, server_context, start_tls_server, trust
from tinfoil import TLS, EitherPin, EnclaveHTTPClient, RouterHTTPClient
from tinfoil._errors import AttestationError, ConfigurationError, NetworkError
from tinfoil._fetch import get_bounded
from tinfoil._keys import PeerLacksKeyError
from tinfoil._tls import (
    CERT_MISMATCH,
    HANDSHAKE_REFUSED,
    NO_TLS,
    PINNED_GROUPS,
    AsyncPinnedTransport,
    PinMismatchError,
    PinnedTransport,
    is_certificate_error,
    is_handshake_error,
    pinned_ssl_context,
)
from tinfoil._transport import AsyncTLSMode, TLSMode

CAN_RESTRICT_GROUPS = hasattr(ssl.SSLContext, "set_groups")
"""Whether this Python can restrict the key exchange groups of a TLS context: from Python 3.15."""
NO_GROUP_SETTING = "Python before 3.15 can't restrict the key exchange groups, so a classical group stays offered"


@pytest.fixture
def ca() -> pki.Issued:
    return make_ca()


@pytest.fixture
def server(ca: pki.Issued, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[TLSServer]:
    monkeypatch.setenv("SSL_CERT_FILE", trust(ca, tmp_path))
    listener = start_tls_server(server_certificate(ca), tmp_path, status=204)
    yield listener
    listener.close()


def test_pinned_requests_reach_the_server_and_pool(server: TLSServer) -> None:
    with httpx.Client(transport=PinnedTransport(server.fingerprint)) as client:
        for path in ("/a", "/b"):
            assert client.get(server.url + path).status_code == 204
    assert server.requests == ["/a", "/b"]
    assert len(server.connections) == 1, "the pin check lives on the connection, so the pool reuses it"


def test_pin_mismatch_is_refused_before_the_request(server: TLSServer) -> None:
    with httpx.Client(transport=PinnedTransport("ab" * 32)) as client, pytest.raises(PeerLacksKeyError) as err:
        client.get(server.url + "/secret")
    cause = err.value.__cause__
    assert isinstance(cause, AttestationError)
    assert cause.message == CERT_MISMATCH
    assert isinstance(cause.__cause__, PinMismatchError)
    assert is_certificate_error(err.value)
    assert server.requests == [], "the request must not reach the server after a pin mismatch"


def test_untrusted_certificate_is_refused_with_the_pin_matching(
    server: TLSServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SSL_CERT_FILE")
    with httpx.Client(transport=PinnedTransport(server.fingerprint)) as client, pytest.raises(PeerLacksKeyError) as err:
        client.get(server.url + "/secret")
    assert "CERTIFICATE_VERIFY_FAILED" in str(err.value)
    assert isinstance(err.value.__cause__, AttestationError)
    assert server.requests == []


def test_hostname_mismatch_is_refused(server: TLSServer) -> None:
    with httpx.Client(transport=PinnedTransport(server.fingerprint)) as client, pytest.raises(PeerLacksKeyError):
        # The certificate names 127.0.0.1, not localhost.
        client.get(f"https://localhost:{server.port}/secret")
    assert server.requests == []


def test_plaintext_is_refused_before_connecting(server: TLSServer) -> None:
    with (
        httpx.Client(transport=PinnedTransport(server.fingerprint)) as client,
        pytest.raises(ConfigurationError, match=NO_TLS),
    ):
        client.get(f"http://127.0.0.1:{server.port}/secret")
    assert server.connections == []


def test_network_errors_are_not_certificate_errors(server: TLSServer) -> None:
    server.close()
    with (
        httpx.Client(transport=PinnedTransport(server.fingerprint)) as client,
        pytest.raises(httpx.ConnectError) as err,
    ):
        client.get(server.url + "/gone")
    assert not is_certificate_error(err.value)


@pytest.mark.asyncio
async def test_async_pinned_transport(server: TLSServer) -> None:
    async with httpx.AsyncClient(transport=AsyncPinnedTransport(server.fingerprint)) as client:
        assert (await client.get(server.url + "/a")).status_code == 204
        assert (await client.get(server.url + "/b")).status_code == 204
    assert len(server.connections) == 1
    async with httpx.AsyncClient(transport=AsyncPinnedTransport("ab" * 32)) as client:
        with pytest.raises(PeerLacksKeyError) as err:
            await client.get(server.url + "/secret")
        assert isinstance(err.value.__cause__.__cause__, PinMismatchError)  # type: ignore[union-attr]
        with pytest.raises(ConfigurationError, match=NO_TLS):
            await client.get(f"http://127.0.0.1:{server.port}/x")
    assert server.requests == ["/a", "/b"]


class TestIsCertificateError:
    def test_detects_pin_mismatch(self) -> None:
        assert is_certificate_error(PinMismatchError(CERT_MISMATCH))

    def test_detects_ssl_cert_verification_error(self) -> None:
        assert is_certificate_error(ssl.SSLCertVerificationError("bad cert"))

    def test_detects_certificate_verify_failed_ssl_error(self) -> None:
        assert is_certificate_error(ssl.SSLError(1, "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed"))

    def test_detects_through_cause_and_context_chains(self) -> None:
        inner = ssl.SSLCertVerificationError("bad cert")
        outer = httpx.ConnectError("connect failed")
        outer.__cause__ = inner
        assert is_certificate_error(outer)
        contextual = RuntimeError("wrapped")
        contextual.__context__ = PinMismatchError(CERT_MISMATCH)
        assert is_certificate_error(contextual)

    @pytest.mark.parametrize(
        "err",
        [
            ValueError("certificate verify failed"),
            ssl.SSLError(1, "unexpected eof while reading"),
            ssl.SSLWantReadError(),
            ConnectionResetError(),
            httpx.ReadTimeout("slow"),
        ],
    )
    def test_ignores_other_errors(self, err: BaseException) -> None:
        assert not is_certificate_error(err)

    def test_ends_a_cycle(self) -> None:
        looped = ssl.SSLError(1, "handshake")
        looped.__context__ = looped
        assert not is_certificate_error(looped)


class TestTLSVersionAndKeyExchange:
    def test_pinned_connection_negotiates_tls13_and_a_hybrid_group(self, server: TLSServer) -> None:
        if CAN_RESTRICT_GROUPS:
            # The server accepts classical groups too, and prefers one, so only the client's offer decides.
            server.context.set_groups("X25519:secp256r1:X25519MLKEM768")  # type: ignore[attr-defined]
        with httpx.Client(transport=PinnedTransport(server.fingerprint)) as client:
            assert client.get(server.url + "/a").status_code == 204
        version, group = server.handshakes[0]
        assert version == "TLSv1.3"
        if CAN_RESTRICT_GROUPS:
            assert group == "X25519MLKEM768"

    @pytest.mark.asyncio
    async def test_async_pinned_connection_negotiates_tls13(self, server: TLSServer) -> None:
        async with httpx.AsyncClient(transport=AsyncPinnedTransport(server.fingerprint)) as client:
            assert (await client.get(server.url + "/a")).status_code == 204
        version, group = server.handshakes[0]
        assert version == "TLSv1.3"
        if CAN_RESTRICT_GROUPS:
            assert group == "X25519MLKEM768"

    def test_tls12_only_server_is_a_network_error_before_the_request(self, server: TLSServer) -> None:
        server.context.maximum_version = ssl.TLSVersion.TLSv1_2
        with httpx.Client(transport=PinnedTransport(server.fingerprint)) as client, pytest.raises(NetworkError) as err:
            client.get(server.url + "/secret")
        _assert_refused(err.value, server)

    @pytest.mark.asyncio
    async def test_async_tls12_only_server_is_a_network_error_before_the_request(self, server: TLSServer) -> None:
        server.context.maximum_version = ssl.TLSVersion.TLSv1_2
        async with httpx.AsyncClient(transport=AsyncPinnedTransport(server.fingerprint)) as client:
            with pytest.raises(NetworkError) as err:
                await client.get(server.url + "/secret")
        _assert_refused(err.value, server)

    @pytest.mark.skipif(not CAN_RESTRICT_GROUPS, reason=NO_GROUP_SETTING)
    def test_classical_only_server_is_a_network_error_before_the_request(self, server: TLSServer) -> None:
        server.context.set_groups("X25519:secp256r1")  # type: ignore[attr-defined]
        with httpx.Client(transport=PinnedTransport(server.fingerprint)) as client, pytest.raises(NetworkError) as err:
            client.get(server.url + "/secret")
        _assert_refused(err.value, server)

    @pytest.mark.skipif(not CAN_RESTRICT_GROUPS, reason=NO_GROUP_SETTING)
    @pytest.mark.asyncio
    async def test_async_classical_only_server_is_a_network_error_before_the_request(self, server: TLSServer) -> None:
        server.context.set_groups("X25519:secp256r1")  # type: ignore[attr-defined]
        async with httpx.AsyncClient(transport=AsyncPinnedTransport(server.fingerprint)) as client:
            with pytest.raises(NetworkError) as err:
                await client.get(server.url + "/secret")
        _assert_refused(err.value, server)

    def test_unpinned_fetch_reaches_a_classical_only_server(self, server: TLSServer) -> None:
        """The attestation fetch keeps the default settings, so a server without a hybrid group, or with TLS 1.2
        only, still serves it."""
        # set_ecdh_curve restricts the server to one classical group on every Python that the SDK supports.
        server.context.set_ecdh_curve("prime256v1")
        assert get_bounded(server.url + "/doc", timeout=5, deadline=None, overall=5, max_bytes=1024) == b""
        server.context.maximum_version = ssl.TLSVersion.TLSv1_2
        assert get_bounded(server.url + "/doc", timeout=5, deadline=None, overall=5, max_bytes=1024) == b""
        assert server.requests == ["/doc", "/doc"]
        assert [version for version, _ in server.handshakes] == ["TLSv1.3", "TLSv1.2"]
        if CAN_RESTRICT_GROUPS:
            assert server.handshakes[0][1] == "secp256r1"

    def test_context_offers_tls13_only_and_keeps_the_default_checks(self) -> None:
        context = pinned_ssl_context()
        assert context.minimum_version == ssl.TLSVersion.TLSv1_3
        assert context.maximum_version == ssl.TLSVersion.TLSv1_3
        assert context.verify_mode == ssl.CERT_REQUIRED
        assert context.check_hostname

    def test_context_changes_no_default(self) -> None:
        pinned_ssl_context()
        default = httpx.create_ssl_context()
        assert default.minimum_version == ssl.create_default_context().minimum_version
        assert default.maximum_version == ssl.TLSVersion.MAXIMUM_SUPPORTED

    def test_context_offers_only_the_hybrid_groups_in_order(self, monkeypatch: pytest.MonkeyPatch) -> None:
        offered: list[str] = []
        monkeypatch.setattr(ssl.SSLContext, "set_groups", lambda _, groups: offered.append(groups), raising=False)
        pinned_ssl_context()
        assert offered == ["X25519MLKEM768:?SecP256r1MLKEM768:?SecP384r1MLKEM1024"]
        assert PINNED_GROUPS == ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024")

    def test_missing_hybrid_group_is_a_configuration_error_at_construction(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A Python that can restrict the groups but whose OpenSSL lacks X25519MLKEM768 refuses a TLS transport
        client before any network I/O, rather than pinning a connection without a hybrid group."""

        def unrecognized(_: ssl.SSLContext, groups: str) -> None:
            raise ssl.SSLError(1, "unrecognized group")

        monkeypatch.setattr(ssl.SSLContext, "set_groups", unrecognized, raising=False)
        for build in (pinned_ssl_context, TLSMode, AsyncTLSMode):
            with pytest.raises(ConfigurationError, match="X25519MLKEM768") as err:
                build()
            assert ssl.OPENSSL_VERSION in err.value.message
            assert isinstance(err.value.__cause__, ssl.SSLError)

        def no_network(*_: Any) -> Any:
            raise AssertionError("no network I/O before the transport is checked")

        with pytest.raises(ConfigurationError, match="X25519MLKEM768"):
            EnclaveHTTPClient("enclave.example", EitherPin("o/r", "o/r"), transport=TLS(), fetch_attestation=no_network)
        with pytest.raises(ConfigurationError, match="X25519MLKEM768"):
            RouterHTTPClient(fetch_router_attestation=no_network, fetch_attestation=no_network)

    def test_weakened_process_default_has_no_effect(self, ca: pki.Issued, tmp_path: Path) -> None:
        """An OpenSSL configuration file that caps the process at TLS 1.2 with classical groups only doesn't
        weaken a pinned connection. The handshake runs in a child process, since the file is read at start-up."""
        leaf = server_certificate(ca)
        server_context(leaf, tmp_path)  # writes the PEM files
        stem = tmp_path / leaf.der[:8].hex()
        config = tmp_path / "weak.cnf"
        config.write_text(
            "openssl_conf = init\n[init]\nssl_conf = ssl\n[ssl]\nsystem_default = weak\n"
            "[weak]\nMinProtocol = TLSv1.2\nMaxProtocol = TLSv1.2\nGroups = X25519:P-256\n"
        )
        env = {**os.environ, "OPENSSL_CONF": str(config)}
        result = subprocess.run(
            [sys.executable, "-c", _HANDSHAKE, f"{stem}-cert.pem", f"{stem}-key.pem"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
            timeout=30,
        )
        default_version, version, group = result.stdout.split()
        assert default_version == "TLSv1_2", "the configuration file must weaken the process default"
        assert version == "TLSv1.3"
        if CAN_RESTRICT_GROUPS:
            assert group == "X25519MLKEM768"


_HANDSHAKE = """
import ssl, sys
from tinfoil._tls import pinned_ssl_context

server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
server.load_cert_chain(sys.argv[1], sys.argv[2])
server.minimum_version = ssl.TLSVersion.TLSv1_2
server.maximum_version = ssl.TLSVersion.TLSv1_3
if hasattr(server, "set_groups"):
    server.set_groups("X25519:secp256r1:X25519MLKEM768")
client = pinned_ssl_context()
client.check_hostname = False
client.verify_mode = ssl.CERT_NONE
pipes = [ssl.MemoryBIO() for _ in range(4)]
ends = [
    client.wrap_bio(pipes[0], pipes[1], server_hostname="127.0.0.1"),
    server.wrap_bio(pipes[2], pipes[3], server_side=True),
]
done = [False, False]
while not all(done):
    for i, end in enumerate(ends):
        if not done[i]:
            try:
                end.do_handshake()
                done[i] = True
            except ssl.SSLWantReadError:
                pass
    pipes[2].write(pipes[1].read())
    pipes[0].write(pipes[3].read())
group = getattr(ends[0], "group", lambda: None)()
print(ssl.create_default_context().maximum_version.name, ends[0].version(), group)
"""


def _assert_refused(err: NetworkError, server: TLSServer) -> None:
    assert err.message.startswith(HANDSHAKE_REFUSED.split("{")[0])
    assert isinstance(err.__cause__, httpx.ConnectError)
    assert is_handshake_error(err.__cause__)
    assert not is_certificate_error(err)
    assert server.connections, "the client must have reached the server"
    assert server.requests == [], "no request may follow a refused handshake"

"""The sealing transport against a fake EHBP server: bodies are sealed and responses opened chunk by chunk,
bodyless requests pass through, a key configuration mismatch is the peer lacking the key, and other protocol
failures are attestation errors, whether detected before the response is handed over, as a first chunk that
does not open is, or while a later chunk of its body is read."""

from __future__ import annotations

from collections.abc import AsyncIterator

import httpx
import pytest
from ehbp import EHBPError
from ehbp.protocol import ENCAPSULATED_KEY_HEADER, KEM_MLKEM768_X25519, KEM_X25519_HKDF_SHA256, RESPONSE_NONCE_HEADER

from tests.client.helpers import EHBPServer, requires_mlkem
from tinfoil._ehbp import (
    EHBP_TUNNEL,
    NO_HYBRID_KEM,
    AsyncSealingTransport,
    AsyncUnsupportedKEMTransport,
    SealingTransport,
    UnsupportedKEMTransport,
    check_ehbp,
    server_identity,
)
from tinfoil._errors import AttestationError, ConfigurationError
from tinfoil._keys import PeerLacksKeyError
from tinfoil.verifier import KEY_MLKEM768_X25519_HPKE_V1_FORMAT, KEY_X25519_HPKE_V1_FORMAT


@pytest.fixture
def server() -> EHBPServer:
    return EHBPServer()


def sealing(server: EHBPServer) -> SealingTransport:
    return SealingTransport(server_identity(server.public_key_hex, KEY_X25519_HPKE_V1_FORMAT), inner=server.transport)


def test_bodies_are_sealed_and_responses_opened(server: EHBPServer) -> None:
    body = b'{"model":"m","messages":[]}' * 5000  # several request frames
    with httpx.Client(transport=sealing(server)) as client:
        response = client.post("https://enclave.example/v1/chat/completions", content=body)
    assert response.status_code == 200
    assert response.content == b"echo:" + body
    sent = server.requests[-1]
    assert ENCAPSULATED_KEY_HEADER in sent.headers
    assert sent.read() != body, "the wire carries ciphertext"
    assert server.plaintexts[-1] == body


def test_streaming_responses_are_opened_as_they_arrive(server: EHBPServer) -> None:
    server.reply = lambda _, body: (200, b"data: one\n\ndata: two\n\n")
    with (
        httpx.Client(transport=sealing(server)) as client,
        client.stream("POST", "https://enclave.example/v1", content=b"x") as response,
    ):
        chunks = list(response.iter_raw())
    assert b"".join(chunks) == b"data: one\n\ndata: two\n\n"
    assert len(chunks) > 1


def test_bodyless_requests_pass_through_unsealed(server: EHBPServer) -> None:
    with httpx.Client(transport=sealing(server)) as client:
        response = client.get("https://enclave.example/v1/models")
    assert response.status_code == 200
    assert ENCAPSULATED_KEY_HEADER not in server.requests[-1].headers


def test_key_config_mismatch_is_the_peer_lacking_the_key(server: EHBPServer) -> None:
    server.rotated = True
    with httpx.Client(transport=sealing(server)) as client, pytest.raises(PeerLacksKeyError) as err:
        client.post("https://enclave.example/v1", content=b"x")
    assert "KEY_CONFIG_MISMATCH" in str(err.value)


def test_plaintext_error_responses_pass_through(server: EHBPServer) -> None:
    """An intermediary may reject a request before it reaches the enclave."""
    inner = httpx.MockTransport(lambda _: httpx.Response(429, content=b"slow down"))
    transport = SealingTransport(server_identity(server.public_key_hex, KEY_X25519_HPKE_V1_FORMAT), inner=inner)
    with httpx.Client(transport=transport) as client:
        response = client.post("https://enclave.example/v1", content=b"x")
    assert response.status_code == 429
    assert response.content == b"slow down"


def test_success_without_a_nonce_fails_closed(server: EHBPServer) -> None:
    inner = httpx.MockTransport(lambda _: httpx.Response(200, content=b"plaintext"))
    transport = SealingTransport(server_identity(server.public_key_hex, KEY_X25519_HPKE_V1_FORMAT), inner=inner)
    with httpx.Client(transport=transport) as client, pytest.raises(AttestationError, match="MISSING_RESPONSE_NONCE"):
        client.post("https://enclave.example/v1", content=b"x")


def test_a_chunk_that_does_not_open_fails_the_read_as_an_attestation_error(server: EHBPServer) -> None:
    """The first chunks of a streamed response are delivered; the damaged one is reported from the read that
    reaches it, as the client's error with the protocol's as its cause, not as the protocol's own."""
    body = b"data: one\n\ndata: two\n\ndata: three\n\n"
    server.reply = lambda _, __: (200, body)
    server.corrupt_chunk = 3
    delivered: list[bytes] = []
    with (
        httpx.Client(transport=sealing(server)) as client,
        client.stream("POST", "https://enclave.example/v1", content=b"x") as response,
    ):
        assert response.status_code == 200
        with pytest.raises(AttestationError) as err:
            delivered.extend(response.iter_raw())
    assert isinstance(err.value.__cause__, EHBPError)
    assert not isinstance(err.value, EHBPError)
    assert len(delivered) == 3, "the chunks before the damaged one are opened and delivered"
    assert b"".join(delivered) == body[: 7 * 3]


@pytest.mark.asyncio
async def test_async_chunk_that_does_not_open_fails_the_read_as_an_attestation_error(server: EHBPServer) -> None:
    server.reply = lambda _, body: (200, b"data: one\n\ndata: two\n\n")
    server.corrupt_chunk = 2
    transport = AsyncSealingTransport(
        server_identity(server.public_key_hex, KEY_X25519_HPKE_V1_FORMAT), inner=server.transport
    )
    delivered: list[bytes] = []
    async with (
        httpx.AsyncClient(transport=transport) as client,
        client.stream("POST", "https://enclave.example/v1", content=b"x") as response,
    ):
        with pytest.raises(AttestationError) as err:
            await collect(response.aiter_raw(), delivered)
    assert isinstance(err.value.__cause__, EHBPError)
    assert len(delivered) == 2


def test_a_first_chunk_that_does_not_open_fails_the_call_as_an_attestation_error(server: EHBPServer) -> None:
    """A response is handed over only once its first chunk opens (SPEC 5.3), so a damaged first chunk is reported
    by the call that would return the response, even a streamed one, and the response is never seen."""
    server.reply = lambda _, __: (200, b"data: one\n\ndata: two\n\n")
    server.corrupt_chunk = 0
    with (
        httpx.Client(transport=sealing(server)) as client,
        pytest.raises(AttestationError) as err,
        client.stream("POST", "https://enclave.example/v1", content=b"x"),
    ):
        pytest.fail("a response whose first chunk does not open was handed over")
    assert isinstance(err.value.__cause__, EHBPError)
    assert not isinstance(err.value, EHBPError)


@pytest.mark.asyncio
async def test_async_first_chunk_that_does_not_open_fails_the_call_as_an_attestation_error(
    server: EHBPServer,
) -> None:
    server.reply = lambda _, __: (200, b"data: one\n\ndata: two\n\n")
    server.corrupt_chunk = 0
    transport = AsyncSealingTransport(
        server_identity(server.public_key_hex, KEY_X25519_HPKE_V1_FORMAT), inner=server.transport
    )
    async with httpx.AsyncClient(transport=transport) as client:
        with pytest.raises(AttestationError) as err:
            async with client.stream("POST", "https://enclave.example/v1", content=b"x"):
                pytest.fail("a response whose first chunk does not open was handed over")
    assert isinstance(err.value.__cause__, EHBPError)


def test_a_success_without_any_chunk_fails_the_call_as_an_attestation_error(server: EHBPServer) -> None:
    """A success whose body ends before any chunk carries nothing authenticated, and is never handed over."""
    nonce = {RESPONSE_NONCE_HEADER: "00" * 32}
    inner = httpx.MockTransport(lambda _: httpx.Response(200, headers=nonce, content=b""))
    transport = SealingTransport(server_identity(server.public_key_hex, KEY_X25519_HPKE_V1_FORMAT), inner=inner)
    with (
        httpx.Client(transport=transport) as client,
        pytest.raises(AttestationError) as err,
        client.stream("POST", "https://enclave.example/v1", content=b"x"),
    ):
        pytest.fail("a success without an authenticated chunk was handed over")
    assert isinstance(err.value.__cause__, EHBPError)


async def collect(chunks: AsyncIterator[bytes], into: list[bytes]) -> None:
    async for chunk in chunks:
        into.append(chunk)


def test_server_identity_rejects_a_malformed_key() -> None:
    with pytest.raises(AttestationError, match="HPKE public key"):
        server_identity("zz", KEY_X25519_HPKE_V1_FORMAT)


def test_check_ehbp_refuses_upgrades_and_tunnels() -> None:
    upgrade = httpx.Request("GET", "https://enclave.example/v1/realtime", headers={"Upgrade": "websocket"})
    with pytest.raises(ConfigurationError, match=EHBP_TUNNEL):
        check_ehbp(upgrade)
    with pytest.raises(ConfigurationError, match="CONNECT"):
        check_ehbp(httpx.Request("CONNECT", "https://enclave.example/"))
    check_ehbp(httpx.Request("GET", "https://enclave.example/v1/models"))
    check_ehbp(httpx.Request("POST", "https://enclave.example/v1/chat/completions", content=b"{}"))


@pytest.mark.asyncio
async def test_async_sealing_transport(server: EHBPServer) -> None:
    transport = AsyncSealingTransport(
        server_identity(server.public_key_hex, KEY_X25519_HPKE_V1_FORMAT), inner=server.transport
    )
    body = b'{"a":1}' * 3000
    async with httpx.AsyncClient(transport=transport) as client:
        response = await client.post("https://enclave.example/v1", content=body)
        assert response.content == b"echo:" + body
        assert (await client.get("https://enclave.example/v1/models")).status_code == 200
        server.rotated = True
        with pytest.raises(PeerLacksKeyError):
            await client.post("https://enclave.example/v1", content=b"x")


def invalid_mlkem_key(server: EHBPServer) -> str:
    """``server``'s hybrid key with its last ML-KEM-768 coefficient set to 4095, at or above q = 3329, which the
    encapsulation key check of FIPS 203 Section 7.2 rejects."""
    raw = bytearray(bytes.fromhex(server.public_key_hex))
    raw[1150] |= 0xF0
    raw[1151] = 0xFF
    return raw.hex()


@pytest.mark.parametrize(
    ("hybrid", "key_format", "kem_id", "enc_size"),
    [
        pytest.param(False, KEY_X25519_HPKE_V1_FORMAT, KEM_X25519_HKDF_SHA256, 32, id="x25519"),
        pytest.param(
            True,
            KEY_MLKEM768_X25519_HPKE_V1_FORMAT,
            KEM_MLKEM768_X25519,
            1120,
            id="mlkem768-x25519",
            marks=requires_mlkem,
        ),
    ],
)
def test_bodies_are_sealed_with_the_kem_that_the_format_names(
    hybrid: bool, key_format: str, kem_id: int, enc_size: int
) -> None:
    server = EHBPServer(hybrid=hybrid)
    identity = server_identity(server.public_key_hex, key_format)
    assert identity.marshal_public_config()[1:3] == kem_id.to_bytes(2, "big")
    with httpx.Client(transport=SealingTransport(identity, inner=server.transport)) as client:
        response = client.post("https://enclave.example/v1", content=b"hello")
    assert response.content == b"echo:hello", "the server opened the body with its own KEM and the response opened"
    assert [len(enc) for enc in server.encapsulated_keys] == [enc_size]


@requires_mlkem
def test_a_key_that_does_not_match_its_format_is_an_attestation_error() -> None:
    x25519_key = EHBPServer().public_key_hex
    hybrid_key = EHBPServer(hybrid=True).public_key_hex
    with pytest.raises(AttestationError, match="does not match its format"):
        server_identity(x25519_key, KEY_MLKEM768_X25519_HPKE_V1_FORMAT)
    with pytest.raises(AttestationError, match="does not match its format"):
        server_identity(hybrid_key, KEY_X25519_HPKE_V1_FORMAT)
    with pytest.raises(AttestationError, match="names no supported KEM"):
        server_identity(x25519_key, "https://example.com/key/v9")


@requires_mlkem
def test_a_hybrid_key_that_fails_the_mlkem_check_is_an_attestation_error() -> None:
    with pytest.raises(AttestationError, match="HPKE public key"):
        server_identity(invalid_mlkem_key(EHBPServer(hybrid=True)), KEY_MLKEM768_X25519_HPKE_V1_FORMAT)


def test_unsupported_kem_transport_refuses_every_request() -> None:
    with (
        httpx.Client(transport=UnsupportedKEMTransport()) as client,
        pytest.raises(ConfigurationError, match="lacks ML-KEM or refuses it"),
    ):
        client.post("https://enclave.example/v1", content=b"x")


@pytest.mark.asyncio
async def test_async_unsupported_kem_transport_refuses_every_request() -> None:
    async with httpx.AsyncClient(transport=AsyncUnsupportedKEMTransport()) as async_client:
        with pytest.raises(ConfigurationError) as err:
            await async_client.get("https://enclave.example/v1/models")
    assert str(err.value) == NO_HYBRID_KEM

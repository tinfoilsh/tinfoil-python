"""HTTP transports that seal request and response bodies to an attested HPKE key.

A body is sealed to an attested key with the KEM that the key's format
names: DHKEM(X25519, HKDF-SHA256) for the X25519 format, and MLKEM768-X25519
(X-Wing) for the hybrid format. The key is the optional ``hpke-pq`` key when
the document carries one and the platform implements MLKEM768-X25519, and
the ``hpke`` key otherwise. The enclave's EHBP key discovery is never
consulted. The hybrid KEM needs ML-KEM from the OpenSSL that ``cryptography``
uses, which its wheels bundle; a ``cryptography`` built against an OpenSSL
older than 3.5 lacks it. Such a build ignores the ``hpke-pq`` key, and a
request to an enclave whose ``hpke`` key is hybrid is then a
ConfigurationError before anything is sent.

A sealed request's method, URL and headers are not sealed, and neither is a
request without a body or its response. The enclave answers a body sealed
to a key it no longer holds with a key configuration mismatch, which is
reported as a ``PeerLacksKeyError`` so that the attested transport verifies
again. Every other protocol failure means the channel is not bound to the
attested key and is an AttestationError, whether it is detected before the
response is handed over or while the body is read. An encrypted 1xx or 2xx
response, one that carries a response nonce, is handed over only once its
first chunk opens, so a first chunk that does not open, or a success that
ends before any chunk, is reported from the call that would return the
response; a later chunk that does not open is reported from the read that
reached it. A 4xx or 5xx response may carry an empty body, and a 4xx or 5xx
without a response nonce, such as an intermediary's error, passes through
unauthenticated.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterator

import httpx
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.backends.openssl.backend import backend as _crypto_backend
from ehbp import AsyncEHBPTransport, EHBPError, EHBPTransport, KeyConfigMismatchError, ServerIdentity
from ehbp.protocol import KEM_MLKEM768_X25519, KEM_X25519_HKDF_SHA256

from tinfoil._errors import AttestationError, ConfigurationError, attestation_error
from tinfoil._keys import PeerLacksKeyError
from tinfoil.verifier import KEY_MLKEM768_X25519_HPKE_V1_FORMAT, KEY_X25519_HPKE_V1_FORMAT

EHBP_TUNNEL = (
    "EHBP seals only request and response bodies, so it can't protect a protocol upgrade, such as a WebSocket, "
    "or a CONNECT tunnel; use the TLS transport on a direct connection"
)
NO_HPKE_KEY = 'document endorses no "hpke" key'
NO_HYBRID_KEM = (
    "the enclave's HPKE key is an MLKEM768-X25519 key, and the OpenSSL that the cryptography package uses lacks "
    "ML-KEM or refuses it (it needs OpenSSL 3.5 or later, which cryptography's wheels bundle, with a provider that "
    "offers ML-KEM); install a cryptography wheel, allow ML-KEM, or use the TLS transport"
)

_KEM_IDS = {
    KEY_X25519_HPKE_V1_FORMAT: KEM_X25519_HKDF_SHA256,
    KEY_MLKEM768_X25519_HPKE_V1_FORMAT: KEM_MLKEM768_X25519,
}

# The transports sealed requests go out over when set; tests point them at a mock. None selects httpx's own.
_INNER_TRANSPORT: httpx.BaseTransport | None = None
_ASYNC_INNER_TRANSPORT: httpx.AsyncBaseTransport | None = None


def check_ehbp(request: httpx.Request) -> None:
    """Raises ConfigurationError for a request whose traffic continues outside the bodies EHBP seals: a protocol
    upgrade, such as a WebSocket, or a CONNECT tunnel. Sending one would look protected while nothing after the
    handshake is. Other requests are allowed, with or without a body."""
    if request.method.upper() == "CONNECT" or request.headers.get("Upgrade", ""):
        raise ConfigurationError(EHBP_TUNNEL)


class HybridKEMUnavailable(ConfigurationError):
    """``NO_HYBRID_KEM``, raised where ``cryptography`` refuses to load an MLKEM768-X25519 key at runtime although
    its OpenSSL was built with ML-KEM, for example under a FIPS-only provider. The mode that catches it installs the
    transport that refuses every request rather than sealing to another key."""

    def __init__(self) -> None:
        super().__init__(NO_HYBRID_KEM)


def hybrid_kem_supported() -> bool:
    """Whether the platform can seal to an MLKEM768-X25519 key: whether the OpenSSL that ``cryptography`` uses was
    built with ML-KEM. A runtime configuration can still refuse it; ``server_identity`` reports that as
    ``HybridKEMUnavailable``."""
    return bool(_crypto_backend.mlkem_supported())


def server_identity(hpke_public_key: str, key_format: str) -> ServerIdentity:
    """The identity to seal to for the attested HPKE key, as lowercase hex, with the KEM that ``key_format``, its
    crypto-material format, names. Raises AttestationError for a format that names no KEM, and for a key that does
    not parse, including an MLKEM768-X25519 key whose ML-KEM-768 part fails the encapsulation key check of FIPS 203
    Section 7.2, which ``cryptography`` performs when it loads the key. The caller checks ``hybrid_kem_supported``
    first; a key that ``cryptography`` refuses to load as an unsupported algorithm all the same raises
    ``HybridKEMUnavailable``, a ConfigurationError, since the key itself may be valid."""
    kem_id = _KEM_IDS.get(key_format)
    if kem_id is None:
        raise AttestationError(f"HPKE key format {key_format!r} names no supported KEM")
    try:
        identity = ServerIdentity.from_public_key_hex(hpke_public_key)
    except Exception as err:
        if _caused_by(err, UnsupportedAlgorithm):
            raise HybridKEMUnavailable() from err
        raise AttestationError(f"failed to parse HPKE public key: {err}") from err
    # The library picks the KEM from the key's length, which the verifier ties to the format; the KEM id that the
    # key config carries confirms that it picked the one that the format names.
    config = identity.marshal_public_config()
    if int.from_bytes(config[1:3], "big") != kem_id:
        raise AttestationError(f"HPKE key does not match its format {key_format!r}")
    return identity


def _caused_by(err: BaseException, kind: type[BaseException]) -> bool:
    """Whether ``err`` or an exception in its chain of causes is a ``kind``."""
    seen: BaseException | None = err
    while seen is not None:
        if isinstance(seen, kind):
            return True
        seen = seen.__cause__
    return False


class UnsupportedKEMTransport(httpx.BaseTransport):
    """The transport for an attested hybrid key on a platform without MLKEM768-X25519: every request is a
    ConfigurationError, and nothing is sent. The verification stays valid, so that the error triggers no
    re-verification."""

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        raise ConfigurationError(NO_HYBRID_KEM)


class AsyncUnsupportedKEMTransport(httpx.AsyncBaseTransport):
    """``UnsupportedKEMTransport`` for ``httpx.AsyncClient``."""

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        raise ConfigurationError(NO_HYBRID_KEM)


class SealingTransport(httpx.BaseTransport):
    """An ``httpx`` transport that seals bodies to one attested HPKE key and sends them over ``inner``."""

    def __init__(self, identity: ServerIdentity, inner: httpx.BaseTransport | None = None) -> None:
        if inner is None:
            inner = _INNER_TRANSPORT if _INNER_TRANSPORT is not None else httpx.HTTPTransport()
        self._inner = inner
        self._sealing = EHBPTransport(identity, inner=self._inner)

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        try:
            response = self._sealing.handle_request(request)
        except KeyConfigMismatchError as err:
            raise PeerLacksKeyError(err) from err
        except EHBPError as err:
            raise attestation_error(err) from err
        response.stream = _OpeningStream(response.stream)
        return response

    def close(self) -> None:
        self._sealing.close()


class AsyncSealingTransport(httpx.AsyncBaseTransport):
    """``SealingTransport`` for ``httpx.AsyncClient``."""

    def __init__(self, identity: ServerIdentity, inner: httpx.AsyncBaseTransport | None = None) -> None:
        if inner is None:
            inner = _ASYNC_INNER_TRANSPORT if _ASYNC_INNER_TRANSPORT is not None else httpx.AsyncHTTPTransport()
        self._inner = inner
        self._sealing = AsyncEHBPTransport(identity, inner=self._inner)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        try:
            response = await self._sealing.handle_async_request(request)
        except KeyConfigMismatchError as err:
            raise PeerLacksKeyError(err) from err
        except EHBPError as err:
            raise attestation_error(err) from err
        response.stream = _AsyncOpeningStream(response.stream)
        return response

    async def aclose(self) -> None:
        await self._sealing.aclose()


class _OpeningStream(httpx.SyncByteStream):
    """A response stream whose chunks after the first are opened as they are read: a chunk that fails to open,
    or a body that ends without its final frame, is an AttestationError raised from the read that reached it,
    with the protocol error as its cause. On an encrypted 1xx or 2xx response, the first chunk opened before the
    response was handed over."""

    def __init__(self, inner: httpx.SyncByteStream | httpx.AsyncByteStream) -> None:
        self._inner = inner

    def __iter__(self) -> Iterator[bytes]:
        assert isinstance(self._inner, httpx.SyncByteStream)
        try:
            yield from self._inner
        except EHBPError as err:
            raise attestation_error(err) from err

    def close(self) -> None:
        if isinstance(self._inner, httpx.SyncByteStream):
            self._inner.close()


class _AsyncOpeningStream(httpx.AsyncByteStream):
    """``_OpeningStream`` for asynchronous responses."""

    def __init__(self, inner: httpx.SyncByteStream | httpx.AsyncByteStream) -> None:
        self._inner = inner

    async def __aiter__(self) -> AsyncIterator[bytes]:
        assert isinstance(self._inner, httpx.AsyncByteStream)
        try:
            async for chunk in self._inner:
                yield chunk
        except EHBPError as err:
            raise attestation_error(err) from err

    async def aclose(self) -> None:
        if isinstance(self._inner, httpx.AsyncByteStream):
            await self._inner.aclose()


__all__ = [
    "EHBP_TUNNEL",
    "NO_HPKE_KEY",
    "NO_HYBRID_KEM",
    "AsyncSealingTransport",
    "AsyncUnsupportedKEMTransport",
    "HybridKEMUnavailable",
    "SealingTransport",
    "UnsupportedKEMTransport",
    "check_ehbp",
    "hybrid_kem_supported",
    "server_identity",
]

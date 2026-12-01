"""Discovery of Tinfoil's router: each candidate router comes together with its attestation document for a fresh
nonce, a candidate that fails verification is excluded from the next fetch, and a failed fetch or the deadline ends
discovery with the fallback host, which is left to be verified on first use."""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable, Sequence
from urllib.parse import quote

import httpx

from tinfoil._enclave import AsyncDocumentFetch, DocumentFetch, Enclave
from tinfoil._errors import ConfigurationError, TinfoilError, configuration_error, network_error
from tinfoil._fetch import (
    FETCH_TIMEOUT,
    MAX_DOCUMENT_BYTES,
    get_bounded_with_headers,
    get_bounded_with_headers_async,
    is_authority,
)
from tinfoil._sdkinfo import attestation_headers
from tinfoil._transport import AsyncAttestedTransport, AttestedTransport
from tinfoil._types import DEFAULT_HTTP_TIMEOUT, OnVerificationAttempt, TimeoutTypes, VerificationCheck
from tinfoil.verifier import NONCE_SIZE, Pin, Verifier, random_nonce


class MisusedRouterAttestationFetcher(ConfigurationError):
    """A router attestation fetcher of the wrong kind for its client, such as a synchronous callable that returns an
    awaitable. Unlike the fetcher's own failures, which are failed fetches, discovery reports it."""


# Tinfoil owns the router's name in both namespaces.
DEFAULT_ROUTER_NAME = "tinfoilsh/confidential-model-router"
DEFAULT_ROUTER_PIN = Pin(repo=DEFAULT_ROUTER_NAME, project=DEFAULT_ROUTER_NAME)
"""The pin every router is verified against."""
DEFAULT_ROUTER_BASE_URL = "https://atc.tinfoil.sh"
"""Tinfoil's router endpoint, which serves candidate routers under ``ROUTER_ATTESTATION_PATH``."""
ROUTER_ATTESTATION_PATH = "router-attestation"
"""The path, under the endpoint's or a relay's URL, that serves a candidate router and its document."""
HOST_HEADER = "Tinfoil-Router-Host"
"""The response header that names the router whose document a router fetch returns."""
FALLBACK_HOST = "inference.tinfoil.sh"
"""The router used when a router fetch fails or no candidate verifies in time."""
DISCOVERY_TIMEOUT = 30.0
"""Bounds every router fetch and verification together, so that a run of routers that fail cannot hold up a client
before it falls back."""


RouterFetch = Callable[[bytes, list[str], TimeoutTypes, "float | None"], tuple[str, bytes]]
"""How discovery obtains a candidate: ``(nonce, exclude, timeout, deadline)`` to the router's host and its document
for ``nonce``. Any error is a failed fetch, except a ``MisusedRouterAttestationFetcher``, which discovery reports."""
AsyncRouterFetch = Callable[[bytes, list[str], TimeoutTypes, "float | None"], Awaitable[tuple[str, bytes]]]


def router_attestation_url(base_url: str, nonce: bytes, exclude: Sequence[str]) -> str:
    """Where a candidate router is fetched from the router endpoint at ``base_url``, a checked URL:
    ``ROUTER_ATTESTATION_PATH`` joined under its path, whether or not that ends with a slash, with ``nonce`` in
    lowercase hex and, when ``exclude`` is not empty, the excluded hosts, each query-escaped and joined by commas.
    Raises ValueError for a nonce of the wrong size."""
    if len(nonce) != NONCE_SIZE:
        raise ValueError(f"nonce must be {NONCE_SIZE} bytes, got {len(nonce)}")
    url = f"{base_url.removesuffix('/')}/{ROUTER_ATTESTATION_PATH}?nonce={nonce.hex()}"
    if exclude:
        url += "&exclude=" + ",".join(quote(host, safe="") for host in exclude)
    return url


def check_router_host(host: object) -> str:
    """``host`` if it is a host name with an optional port that forms an HTTPS origin with nothing else: no scheme,
    user information, path, query or fragment, and no whitespace, control character or percent-encoding. Raises
    ValueError otherwise."""
    if not isinstance(host, str) or not host:
        raise ValueError(f"router fetch named no router: missing {HOST_HEADER}")
    if not is_authority(host) or "%" in host or any(c.isspace() or not c.isprintable() for c in host):
        raise ValueError(f"invalid router host {host!r}: want a host with an optional port")
    return host


def _url(base_url: str, nonce: bytes, exclude: Sequence[str]) -> str:
    try:
        return router_attestation_url(base_url, nonce, exclude)
    except ValueError as err:
        raise configuration_error(err) from err


def _host_of(headers: httpx.Headers) -> str:
    """The router host that ``headers`` name. A repeated ``HOST_HEADER`` is refused even when its values agree,
    rather than left to fail the host check once httpx joins them with commas."""
    values = headers.get_list(HOST_HEADER)
    if len(values) > 1:
        raise network_error(f"router fetch repeated {HOST_HEADER}")
    try:
        return check_router_host(values[0] if values else None)
    except ValueError as err:
        raise network_error(err) from err


def fetch_router_attestation(
    nonce: bytes,
    exclude: Sequence[str] = (),
    *,
    base_url: str = DEFAULT_ROUTER_BASE_URL,
    timeout: TimeoutTypes = DEFAULT_HTTP_TIMEOUT,
    deadline: float | None = None,
) -> tuple[str, bytes]:
    """A candidate router, other than the hosts in ``exclude``, and its document for ``nonce``, fetched from the
    router endpoint at ``base_url``, a checked URL, with the SDK identity headers. It applies the bounds of an
    attestation fetch: ``FETCH_TIMEOUT`` seconds or ``deadline``, whichever comes first, a body of at most
    ``MAX_DOCUMENT_BYTES``, and no redirect to a URL that is not HTTPS. A missing, repeated or invalid
    ``HOST_HEADER`` is a NetworkError, as is any other failure to fetch; a URL that cannot be built is a
    ConfigurationError."""
    body, headers = get_bounded_with_headers(
        _url(base_url, nonce, exclude),
        timeout=timeout,
        deadline=deadline,
        overall=FETCH_TIMEOUT,
        max_bytes=MAX_DOCUMENT_BYTES,
        headers=attestation_headers(),
    )
    return _host_of(headers), body


async def fetch_router_attestation_async(
    nonce: bytes,
    exclude: Sequence[str] = (),
    *,
    base_url: str = DEFAULT_ROUTER_BASE_URL,
    timeout: TimeoutTypes = DEFAULT_HTTP_TIMEOUT,
    deadline: float | None = None,
) -> tuple[str, bytes]:
    """``fetch_router_attestation`` on the event loop."""
    body, headers = await get_bounded_with_headers_async(
        _url(base_url, nonce, exclude),
        timeout=timeout,
        deadline=deadline,
        overall=FETCH_TIMEOUT,
        max_bytes=MAX_DOCUMENT_BYTES,
        headers=attestation_headers(),
    )
    return _host_of(headers), body


def _fetch_from_tinfoil(
    nonce: bytes, exclude: list[str], timeout: TimeoutTypes, deadline: float | None
) -> tuple[str, bytes]:
    return fetch_router_attestation(nonce, exclude, timeout=timeout, deadline=deadline)


async def _fetch_from_tinfoil_async(
    nonce: bytes, exclude: list[str], timeout: TimeoutTypes, deadline: float | None
) -> tuple[str, bytes]:
    return await fetch_router_attestation_async(nonce, exclude, timeout=timeout, deadline=deadline)


def _checked(candidate: tuple[str, bytes], excluded: Sequence[str], deadline: float) -> tuple[str, bytes]:
    """``candidate`` if it names a valid host that ``excluded`` does not name, compared without regard to case,
    with a document of at most ``MAX_DOCUMENT_BYTES``, and arrived before ``deadline``. Raises ValueError
    otherwise: the fetch failed."""
    host, document = candidate
    check_router_host(host)
    if any(host.casefold() == other.casefold() for other in excluded):
        raise ValueError(f"router fetch named {host}, which discovery excluded")
    if len(document) > MAX_DOCUMENT_BYTES:
        raise ValueError("router attestation document exceeds the size limit")
    if time.monotonic() >= deadline:
        raise ValueError("router fetch returned after discovery's deadline")
    return host, document


def _fallback(
    verifier: Verifier | None,
    check: VerificationCheck | None,
    on_verification_attempt: OnVerificationAttempt | None,
    fetch_document: DocumentFetch | None,
    fetch_document_async: AsyncDocumentFetch | None,
) -> Enclave:
    return Enclave(
        FALLBACK_HOST,
        DEFAULT_ROUTER_PIN,
        verifier=verifier,
        verification_check=check,
        on_verification_attempt=on_verification_attempt,
        fetch_document=fetch_document,
        fetch_document_async=fetch_document_async,
    )


def _candidate(
    host: str, fallback: Enclave, check: VerificationCheck | None, notify: OnVerificationAttempt | None
) -> Enclave:
    """The enclave of the candidate router ``host``, verified like the fallback. Its later verifications fetch its
    document as the fallback's are fetched, never through the router fetch."""
    return Enclave(
        host,
        fallback.pin,
        verifier=fallback.verifier,
        verification_check=check,
        on_verification_attempt=notify,
        fetch_document=fallback.fetch_document,
        fetch_document_async=fallback.fetch_document_async,
    )


def discover(
    verifier: Verifier | None,
    check: VerificationCheck | None,
    new_transport: Callable[[Enclave], AttestedTransport],
    *,
    timeout: TimeoutTypes = DEFAULT_HTTP_TIMEOUT,
    fetch_router: RouterFetch | None = None,
    fetch_document: DocumentFetch | None = None,
    on_verification_attempt: OnVerificationAttempt | None = None,
) -> AttestedTransport:
    """The transport that ``new_transport`` makes for the first candidate router that verifies under ``verifier``
    and passes ``check``, and otherwise for the fallback host, which it leaves to be verified on first use. None
    selects the default policy and accepts every router.

    Each candidate comes from ``fetch_router``, or from Tinfoil's router
    endpoint, with a fresh nonce and the hosts that discovery has rejected so
    far, and its document is verified against that nonce as the document of
    the host that the fetch named. A rejected candidate is excluded from the
    next fetch. A fetch that fails, that names no valid host or that names a
    host that was excluded ends discovery with the fallback, as does
    ``DISCOVERY_TIMEOUT``, which bounds every fetch and verification
    together; a ``MisusedRouterAttestationFetcher`` is raised. An interruption
    ends discovery with it, without a fallback. The transport that it returns
    for a candidate keeps that candidate's verification, so that the client
    does not verify it again. ``fetch_document`` obtains the documents of the
    fallback and of the chosen router whenever it is verified again.
    ``on_verification_attempt`` is called for each candidate that discovery
    verifies, and for the fallback and the chosen router whenever they are
    verified, each with its own host.
    """
    fallback = _fallback(verifier, check, on_verification_attempt, fetch_document, None)
    fetch = fetch_router or _fetch_from_tinfoil
    deadline = time.monotonic() + DISCOVERY_TIMEOUT
    excluded: list[str] = []
    while time.monotonic() < deadline:
        nonce = random_nonce()
        try:
            host, document = _checked(fetch(nonce, list(excluded), timeout, deadline), excluded, deadline)
        except MisusedRouterAttestationFetcher:
            raise
        except Exception:
            # A failed fetch ends discovery: the endpoint already tries a second router when the first fails to
            # serve its document.
            break
        # The candidate keeps the verification, so the client doesn't repeat it, and a router whose keys the
        # mode can't use is rejected.
        candidate = new_transport(_candidate(host, fallback, check, on_verification_attempt))
        try:
            candidate.verify_document(document, nonce, timeout=timeout, deadline=deadline)
        except TinfoilError:
            candidate.close()
            excluded.append(host)
            continue
        except BaseException:
            # An interruption ends discovery; the candidate in flight must not outlive it.
            candidate.close()
            raise
        return candidate
    return new_transport(fallback)


async def discover_async(
    verifier: Verifier | None,
    check: VerificationCheck | None,
    new_transport: Callable[[Enclave], AsyncAttestedTransport],
    *,
    timeout: TimeoutTypes = DEFAULT_HTTP_TIMEOUT,
    fetch_router: AsyncRouterFetch | None = None,
    fetch_document: AsyncDocumentFetch | None = None,
    on_verification_attempt: OnVerificationAttempt | None = None,
) -> AsyncAttestedTransport:
    """``discover`` on the event loop. The task's cancellation ends discovery with it, without a fallback, and
    closes the candidate that it was verifying."""
    fallback = _fallback(verifier, check, on_verification_attempt, None, fetch_document)
    fetch = fetch_router or _fetch_from_tinfoil_async
    deadline = time.monotonic() + DISCOVERY_TIMEOUT
    excluded: list[str] = []
    while time.monotonic() < deadline:
        nonce = random_nonce()
        try:
            host, document = _checked(await fetch(nonce, list(excluded), timeout, deadline), excluded, deadline)
        except MisusedRouterAttestationFetcher:
            raise
        except Exception:
            break
        candidate = new_transport(_candidate(host, fallback, check, on_verification_attempt))
        try:
            await candidate.verify_document(document, nonce, timeout=timeout, deadline=deadline)
        except TinfoilError:
            await candidate.aclose()
            excluded.append(host)
            continue
        except BaseException:
            await candidate.aclose()
            raise
        return candidate
    return new_transport(fallback)


__all__ = [
    "DEFAULT_ROUTER_BASE_URL",
    "DEFAULT_ROUTER_NAME",
    "DEFAULT_ROUTER_PIN",
    "DISCOVERY_TIMEOUT",
    "FALLBACK_HOST",
    "HOST_HEADER",
    "ROUTER_ATTESTATION_PATH",
    "AsyncRouterFetch",
    "MisusedRouterAttestationFetcher",
    "RouterFetch",
    "check_router_host",
    "discover",
    "discover_async",
    "fetch_router_attestation",
    "fetch_router_attestation_async",
    "router_attestation_url",
]

"""How a client obtains attestation documents and candidate routers: the ``fetch_attestation`` and
``fetch_router_attestation`` options, and the relays that implement them through an endpoint on another origin.

What a fetcher returns is not trusted. A client verifies a fetched document as it verifies one that it fetched
itself, so a fetcher can make verification fail but cannot make an enclave pass that would not pass otherwise; a
router attestation fetcher only proposes a candidate, whose document discovery verifies before it uses it.
"""

from __future__ import annotations

import asyncio
import inspect
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from typing import TypeAlias, final

from tinfoil._enclave import AsyncDocumentFetch, DocumentFetch
from tinfoil._errors import ConfigurationError, NetworkError, TinfoilError, network_error
from tinfoil._fetch import FETCH_TIMEOUT, fetch_document_at, fetch_document_at_async, relay_document_url
from tinfoil._router import (
    AsyncRouterFetch,
    MisusedRouterAttestationFetcher,
    RouterFetch,
    fetch_router_attestation,
    fetch_router_attestation_async,
)
from tinfoil._types import DEFAULT_HTTP_TIMEOUT, TimeoutTypes
from tinfoil._url import validate_proxy_url

ATTESTATION_RELAY_URL = "attestation relay URL"
ROUTER_ATTESTATION_RELAY_URL = "router attestation relay URL"

AttestationFetcher: TypeAlias = Callable[[str, bytes], bytes]
"""A synchronous client's ``fetch_attestation``: called with the enclave's host, with an optional port, and the
fresh challenge nonce that the document must answer, and returns the raw document. It is called for every
verification that fetches a document: when the client is created, whenever it verifies again after an expiry or a
key rotation, and, on the router route, for the fallback. On the router route, the documents of the candidates
that discovery tries come from the router attestation fetch instead. An exception that it raises is
reported as a NetworkError caused by it, unless it already is a client error. It should bound its own wait, since
the client cannot interrupt it; the client refuses a document that arrives after its deadline. It may be called
concurrently."""

AsyncAttestationFetcher: TypeAlias = Callable[[str, bytes], Awaitable[bytes]]
"""``AttestationFetcher`` for the asynchronous clients: it returns an awaitable, which the client cancels after 30
seconds or at the deadline of the verification, whichever comes first."""

RouterAttestationFetcher: TypeAlias = Callable[[bytes, list[str]], tuple[str, bytes]]
"""A synchronous router client's ``fetch_router_attestation``: obtains a candidate router together with that
router's attestation document, in place of the fetch from ``https://atc.tinfoil.sh/router-attestation``.

Discovery calls it with a fresh challenge nonce for each candidate, and
with a list of the hosts that it has rejected so far, in the order that it
rejected them; it returns ``(host, document)``: the host of a router that
the list does not name, and the bytes of that router's document for the
nonce. A router host has one spelling: a DNS name or IPv4 address of ASCII
letters, digits and ``-`` in dot-separated labels, where a name that ends in
a number must be four decimal octets without leading zeros, or an IPv6 address in
brackets in its canonical RFC 5952 form that is not IPv4-mapped, with an
optional port from 1 to 65535 without leading zeros other than the default
443, which is left out; percent-encoding, commas and trailing dots are
refused, so that an excluded router cannot come back under another name. Discovery verifies the document against
the nonce as the document of ``host``, so the fetcher only proposes a
candidate: it can make verification fail, but it cannot make a router pass
that would not pass otherwise. A router that fails verification is
excluded from the next call. An exception, a value that is not a
``(str, bytes)`` pair, a host that is not in that form, a host that was excluded,
compared without regard to case, or a document over 32 MiB ends discovery
with the fallback, ``inference.tinfoil.sh``, and is not reported. The
fallback, and the chosen router whenever the client verifies it again, are
verified through the client's ``fetch_attestation``, or directly, never
through this fetcher. It should bound its own wait, since the client cannot
interrupt it; discovery obtains no candidate after its 30 seconds have
passed, and refuses one that arrives after them.

An attestation document does not name the host that serves it, so the
fetcher is trusted not to pair a host with another router's document: with
EHBP, such a host would receive the request headers, including the API key,
although not the sealed bodies. With TLS, it could only pass the connection
through to the router that the document attests."""

AsyncRouterAttestationFetcher: TypeAlias = Callable[[bytes, list[str]], Awaitable[tuple[str, bytes]]]
"""``RouterAttestationFetcher`` for the asynchronous router client: it returns an awaitable, which the client
cancels after 30 seconds or at discovery's deadline, whichever comes first, and which the caller's cancellation of
the client's ``create`` cancels too; discovery then raises that cancellation rather than fall back."""


@final
@dataclass(frozen=True, slots=True)
class AttestationRelay:
    """A ``fetch_attestation`` that fetches documents through a relay, such as an endpoint on the application's own
    origin that forwards each request to the enclave that it names. A client in a browser with a strict content
    security policy, or one that should not reveal its IP address to enclaves, then reaches only that origin. It
    serves the synchronous and the asynchronous clients alike.

    It sends ``GET {url}/.well-known/tinfoil-attestation?nonce={nonce}&enclave={host}``,
    where ``nonce`` is the challenge in lowercase hex and ``host`` is
    query-escaped, with the SDK identity headers that a direct fetch sends,
    and takes the response body as the document. It applies the bounds of a
    direct fetch: 30 seconds, 32 MiB, and no redirect to a URL that is not
    HTTPS. The relay is not trusted, as for any fetcher.

    ``url`` is the relay's base URL. Its path, if any, is where the relay is
    mounted: the request path joins under it, whether or not it ends with
    ``/``. It must use HTTPS; ``http://`` is accepted only when its host is
    localhost or a loopback IP address. A URL with user information, a query
    or a fragment, even an empty one, is a ConfigurationError, which a client
    raises when it is created, before any network I/O.
    """

    url: str

    def fetch(
        self, host: str, nonce: bytes, *, timeout: TimeoutTypes = DEFAULT_HTTP_TIMEOUT, deadline: float | None = None
    ) -> bytes:
        """The attestation document of ``host`` for ``nonce``, fetched through the relay."""
        return fetch_document_at(
            relay_document_url(validate_proxy_url(self.url, ATTESTATION_RELAY_URL), host, nonce),
            timeout=timeout,
            deadline=deadline,
        )

    async def fetch_async(
        self, host: str, nonce: bytes, *, timeout: TimeoutTypes = DEFAULT_HTTP_TIMEOUT, deadline: float | None = None
    ) -> bytes:
        """``fetch`` on the event loop."""
        return await fetch_document_at_async(
            relay_document_url(validate_proxy_url(self.url, ATTESTATION_RELAY_URL), host, nonce),
            timeout=timeout,
            deadline=deadline,
        )


@final
@dataclass(frozen=True, slots=True)
class RouterAttestationRelay:
    """A ``fetch_router_attestation`` that fetches candidate routers through a relay, such as an endpoint on the
    application's own origin that forwards each request to ``https://atc.tinfoil.sh/router-attestation`` with the
    same query, and returns the status, the body and the ``Tinfoil-Router-Host`` header unchanged. It serves the
    synchronous and the asynchronous router clients alike.

    It sends ``GET {url}/router-attestation?nonce={nonce}&exclude={hosts}``,
    where ``nonce`` is the challenge in lowercase hex and ``hosts`` are the
    excluded hosts, each query-escaped and joined by commas, with ``exclude``
    left out when there are none. It sends the SDK identity headers that a
    direct fetch sends, and nothing that identifies the caller, such as the
    API key. It takes the response body as the document and the
    ``Tinfoil-Router-Host`` response header, which must appear once and spell
    the host as ``RouterAttestationFetcher`` describes, as the router's host,
    and applies the bounds of a direct fetch: 30 seconds, 32 MiB, and no
    redirect to a URL that is not HTTPS. ``url`` follows the rules of ``AttestationRelay.url``.
    The relay is not trusted to make a router pass verification; see
    ``RouterAttestationFetcher`` for what it is trusted with.
    """

    url: str

    def fetch(
        self,
        nonce: bytes,
        exclude: Sequence[str] = (),
        *,
        timeout: TimeoutTypes = DEFAULT_HTTP_TIMEOUT,
        deadline: float | None = None,
    ) -> tuple[str, bytes]:
        """A candidate router, other than the hosts in ``exclude``, and its document for ``nonce``, fetched through
        the relay, as ``(host, document)``. A failure to fetch them, including an error status, a body over 32 MiB,
        or a missing, repeated or invalid ``Tinfoil-Router-Host`` header, is a NetworkError; an invalid relay URL
        or nonce is a ConfigurationError."""
        base_url = validate_proxy_url(self.url, ROUTER_ATTESTATION_RELAY_URL)
        return fetch_router_attestation(nonce, exclude, base_url=base_url, timeout=timeout, deadline=deadline)

    async def fetch_async(
        self,
        nonce: bytes,
        exclude: Sequence[str] = (),
        *,
        timeout: TimeoutTypes = DEFAULT_HTTP_TIMEOUT,
        deadline: float | None = None,
    ) -> tuple[str, bytes]:
        """``fetch`` on the event loop. The task's cancellation passes through."""
        base_url = validate_proxy_url(self.url, ROUTER_ATTESTATION_RELAY_URL)
        return await fetch_router_attestation_async(
            nonce, exclude, base_url=base_url, timeout=timeout, deadline=deadline
        )


def _checked_relay(relay: AttestationRelay | RouterAttestationRelay, name: str) -> None:
    validate_proxy_url(relay.url, name)


def _require_callable(option: object, name: str, asynchronous: bool) -> None:
    if not callable(option):
        raise ConfigurationError(f"{name} must be a callable or a relay, not {type(option).__name__}")
    if not asynchronous and _is_async(option):
        raise ConfigurationError(f"{name} is asynchronous; pass it to the asynchronous client's create")


def _is_async(function: object) -> bool:
    call = getattr(type(function), "__dict__", {}).get("__call__")
    return inspect.iscoroutinefunction(function) or inspect.iscoroutinefunction(call)


def _document(value: object, name: str) -> bytes:
    """``value`` as a document; a fetcher that returns anything but bytes failed."""
    if isinstance(value, bytes | bytearray | memoryview):
        return bytes(value)
    raise network_error(f"{name} returned {type(value).__name__}, not bytes")


def sync_document_fetch(option: object) -> DocumentFetch | None:
    """The document fetch that a synchronous client's ``fetch_attestation`` selects, or None for a direct fetch.
    A relay's URL is checked now, before any network I/O; anything that is neither a relay nor a synchronous
    callable is a ConfigurationError."""
    if option is None:
        return None
    if isinstance(option, AttestationRelay):
        _checked_relay(option, ATTESTATION_RELAY_URL)
        relay = option

        def relayed(host: str, nonce: bytes, timeout: TimeoutTypes, deadline: float | None) -> bytes:
            return relay.fetch(host, nonce, timeout=timeout, deadline=deadline)

        return relayed
    _require_callable(option, "fetch_attestation", asynchronous=False)
    fetcher: Callable[[str, bytes], object] = option  # type: ignore[assignment]

    def fetched(host: str, nonce: bytes, timeout: TimeoutTypes, deadline: float | None) -> bytes:
        try:
            value = fetcher(host, nonce)
        except TinfoilError:
            raise
        except Exception as err:
            raise network_error(err) from err
        if inspect.isawaitable(value):
            if inspect.iscoroutine(value):
                value.close()
            raise ConfigurationError("fetch_attestation returned an awaitable; pass it to the asynchronous client")
        return _document(value, "fetch_attestation")

    return fetched


def async_document_fetch(option: object) -> AsyncDocumentFetch | None:
    """``sync_document_fetch`` for the asynchronous clients, whose callable returns an awaitable. The awaitable is
    cancelled after ``FETCH_TIMEOUT`` seconds or at the deadline, whichever comes first, as a NetworkError; the
    caller's own cancellation passes through."""
    if option is None:
        return None
    if isinstance(option, AttestationRelay):
        _checked_relay(option, ATTESTATION_RELAY_URL)
        relay = option

        async def relayed(host: str, nonce: bytes, timeout: TimeoutTypes, deadline: float | None) -> bytes:
            return await relay.fetch_async(host, nonce, timeout=timeout, deadline=deadline)

        return relayed
    _require_callable(option, "fetch_attestation", asynchronous=True)
    fetcher: Callable[[str, bytes], object] = option  # type: ignore[assignment]

    async def fetched(host: str, nonce: bytes, timeout: TimeoutTypes, deadline: float | None) -> bytes:
        try:
            pending = fetcher(host, nonce)
            if not inspect.isawaitable(pending):
                raise ConfigurationError("fetch_attestation must return an awaitable on an asynchronous client")
            async with asyncio.timeout(_remaining(deadline)):
                value = await pending
        except TinfoilError:
            raise
        except TimeoutError as err:
            raise NetworkError(f"fetch_attestation did not return within {FETCH_TIMEOUT:g}s") from err
        except Exception as err:
            raise network_error(err) from err
        return _document(value, "fetch_attestation")

    return fetched


def _remaining(deadline: float | None) -> float:
    """The seconds left for a fetch: ``FETCH_TIMEOUT``, or less when ``deadline`` comes sooner."""
    remaining = FETCH_TIMEOUT
    if deadline is not None:
        remaining = min(remaining, deadline - time.monotonic())
    return max(remaining, 0.0)


def _candidate(value: object, name: str) -> tuple[str, bytes]:
    """``value`` as a ``(host, document)`` pair; a fetcher that returns anything else failed. Discovery checks the
    host and the document's size."""
    if isinstance(value, tuple) and len(value) == 2:
        host, document = value
        if isinstance(host, str) and isinstance(document, bytes | bytearray | memoryview):
            return host, bytes(document)
    raise network_error(f"{name} returned {type(value).__name__}, not a (str, bytes) pair")


def sync_router_fetch(option: object) -> RouterFetch | None:
    """The candidate source that a synchronous router client's ``fetch_router_attestation`` selects, or None for
    Tinfoil's endpoint. A relay's URL is checked now, before any network I/O; anything that is neither a relay nor a
    synchronous callable is a ConfigurationError. Discovery treats any error from it as a failed fetch."""
    if option is None:
        return None
    if isinstance(option, RouterAttestationRelay):
        _checked_relay(option, ROUTER_ATTESTATION_RELAY_URL)
        relay = option

        def relayed(
            nonce: bytes, exclude: list[str], timeout: TimeoutTypes, deadline: float | None
        ) -> tuple[str, bytes]:
            return relay.fetch(nonce, exclude, timeout=timeout, deadline=deadline)

        return relayed
    _require_callable(option, "fetch_router_attestation", asynchronous=False)
    fetcher: Callable[[bytes, list[str]], object] = option  # type: ignore[assignment]

    def fetched(nonce: bytes, exclude: list[str], timeout: TimeoutTypes, deadline: float | None) -> tuple[str, bytes]:
        try:
            value = fetcher(nonce, exclude)
        except asyncio.CancelledError as err:
            # A synchronous client has no task to cancel, so this is not the caller's cancellation, which is the
            # only one that passes through a callback.
            raise network_error("fetch_router_attestation was cancelled") from err
        if inspect.isawaitable(value):
            if inspect.iscoroutine(value):
                value.close()
            raise MisusedRouterAttestationFetcher(
                "fetch_router_attestation returned an awaitable; pass it to the asynchronous client's create"
            )
        return _candidate(value, "fetch_router_attestation")

    return fetched


def async_router_fetch(option: object) -> AsyncRouterFetch | None:
    """``sync_router_fetch`` for the asynchronous router client, whose callable returns an awaitable. The awaitable
    is cancelled after ``FETCH_TIMEOUT`` seconds or at discovery's deadline, whichever comes first, which is a failed
    fetch; the caller's own cancellation passes through, and any other cancellation is a failed fetch."""
    if option is None:
        return None
    if isinstance(option, RouterAttestationRelay):
        _checked_relay(option, ROUTER_ATTESTATION_RELAY_URL)
        relay = option

        async def relayed(
            nonce: bytes, exclude: list[str], timeout: TimeoutTypes, deadline: float | None
        ) -> tuple[str, bytes]:
            return await relay.fetch_async(nonce, exclude, timeout=timeout, deadline=deadline)

        return relayed
    _require_callable(option, "fetch_router_attestation", asynchronous=True)
    fetcher: Callable[[bytes, list[str]], object] = option  # type: ignore[assignment]

    async def fetched(
        nonce: bytes, exclude: list[str], timeout: TimeoutTypes, deadline: float | None
    ) -> tuple[str, bytes]:
        pending = fetcher(nonce, exclude)
        if not inspect.isawaitable(pending):
            raise MisusedRouterAttestationFetcher(
                "fetch_router_attestation must return an awaitable on an asynchronous client"
            )
        try:
            async with asyncio.timeout(_remaining(deadline)):
                value = await pending
        except asyncio.CancelledError as err:
            if _cancelling():
                raise
            # Only the caller's own cancellation passes through a callback.
            raise network_error("fetch_router_attestation was cancelled") from err
        return _candidate(value, "fetch_router_attestation")

    return fetched


def _cancelling() -> bool:
    """Whether the running task has a cancellation request of its own pending."""
    task = asyncio.current_task()
    return task is not None and task.cancelling() > 0


__all__ = [
    "AsyncAttestationFetcher",
    "AsyncRouterAttestationFetcher",
    "AttestationFetcher",
    "AttestationRelay",
    "RouterAttestationFetcher",
    "RouterAttestationRelay",
    "async_document_fetch",
    "async_router_fetch",
    "sync_document_fetch",
    "sync_router_fetch",
]

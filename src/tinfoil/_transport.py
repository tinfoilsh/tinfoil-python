"""The transport that verifies an enclave and ties requests to the keys of its current verification.

An ``AttestedTransport`` verifies its enclave on first use, and again when
the verification expires or is rejected, and sends each request over a
transport tied to the keys of the current verification. Concurrent callers
share one verification. A key rejection invalidates the verification that the
request was sent under and is reported through ``is_key_rejection``;
replaying the request is up to the layer above. A re-verification that fails
with an AttestationError discards the verification that it was replacing,
even one that is still fresh, and retires its connections, so that the next
request verifies again; any other failure keeps a verification that is still
fresh, and no request is sent under a discarded verification again.

Every attempt to verify, retried or final, becomes the transport's
``last_verification_attempt`` once its outcome is decided, and is reported to
the enclave's ``on_verification_attempt`` callback once the refresh that made
it is done, outside the transport's lock and after the refresh is forgotten, so
that a callback that calls the client starts a refresh of its own rather
than waiting for the one that is calling it.
"""

from __future__ import annotations

import asyncio
import threading
import time
from collections.abc import AsyncIterator, Callable, Coroutine, Iterator
from typing import Any, Generic, Protocol, TypeVar

import httpx
from httpx._client import UseClientDefault  # the sentinel's type; httpx exports only the value

from tinfoil._ehbp import (
    NO_HPKE_KEY,
    AsyncSealingTransport,
    AsyncUnsupportedKEMTransport,
    HybridKEMUnavailable,
    SealingTransport,
    UnsupportedKEMTransport,
    check_ehbp,
    hybrid_kem_supported,
    server_identity,
)
from tinfoil._enclave import DEADLINE_EXCEEDED, FRESHNESS_EXPIRED, Enclave, is_fresh
from tinfoil._errors import AttestationError, ConfigurationError, NetworkError, TinfoilError
from tinfoil._keys import PeerLacksKeyError, key_rejection
from tinfoil._tls import NO_TLS, AsyncPinnedTransport, PinnedTransport, pinned_ssl_context
from tinfoil._types import DEFAULT_HTTP_TIMEOUT, EHBP, TLS, TimeoutTypes, Transport, VerificationAttempt
from tinfoil._url import validate_proxy_url
from tinfoil.verifier import KEY_MLKEM768_X25519_HPKE_V1_FORMAT, VerificationReport, VerifiedFacts

CLIENT_CLOSED = "client is closed"
"""The message of the ConfigurationError that a closed client raises."""
TRANSPORT_RETIRED = "transport retired; retry the request"
"""The message of the ConfigurationError for a request that reached a transport after it was retired, whether a
newer verification replaced its keys or a changed catalog dropped its replica: the request was admitted under
the old routing or keys and must be sent again under the current ones."""

USE_CLIENT_DEFAULT = httpx.USE_CLIENT_DEFAULT
"""The per-call ``timeout`` value that keeps the client's own."""

_T = TypeVar("_T", "RetiringTransport", "AsyncRetiringTransport")

VerifyMethod = Callable[..., VerificationReport]
AsyncVerifyMethod = Callable[..., Coroutine[Any, Any, VerificationReport]]

NO_ATTEMPT: VerificationAttempt = (None, None)
"""What ``last_verification_attempt`` returns before the first attempt."""


class Mode(Protocol):
    """A mode protects requests with the keys of one verification: TLS pins connections to its TLS key, and EHBP
    seals bodies to its HPKE key."""

    @property
    def buffers_request_bodies(self) -> bool:
        """Whether request bodies must be in memory before they are sent, so that a replay can reproduce them."""

    def validate_request(self, request: httpx.Request) -> None:
        """Raises ConfigurationError for a request the mode cannot protect, before any network I/O."""

    def new_transport(self, verified: VerifiedFacts) -> httpx.BaseTransport:
        """A transport tied to ``verified``'s keys. It reports an error meaning the peer does not hold those keys,
        detected before the application processes the request, as a ``PeerLacksKeyError``."""


class AsyncMode(Protocol):
    """``Mode`` for asynchronous transports."""

    @property
    def buffers_request_bodies(self) -> bool: ...

    def validate_request(self, request: httpx.Request) -> None: ...

    def new_transport(self, verified: VerifiedFacts) -> httpx.AsyncBaseTransport: ...


class TLSMode:
    """Pins connections to the attested TLS key. It owns the connections and refuses plaintext requests, which no
    pinned connection carries. It builds a pinned TLS context when it is created, and discards it, so that a Python
    3.15 or later whose OpenSSL lacks X25519MLKEM768 is a ConfigurationError when the client is constructed; before
    Python 3.15, nothing restricts the groups, so there is nothing to check. Each transport that it creates builds
    its own context."""

    buffers_request_bodies = False

    def __init__(self) -> None:
        pinned_ssl_context()

    def validate_request(self, request: httpx.Request) -> None:
        _validate_tls(request)

    def new_transport(self, verified: VerifiedFacts) -> httpx.BaseTransport:
        return PinnedTransport(_tls_key(verified))


class AsyncTLSMode:
    """``TLSMode`` for asynchronous transports."""

    buffers_request_bodies = False

    def __init__(self) -> None:
        pinned_ssl_context()

    def validate_request(self, request: httpx.Request) -> None:
        _validate_tls(request)

    def new_transport(self, verified: VerifiedFacts) -> httpx.AsyncBaseTransport:
        return AsyncPinnedTransport(_tls_key(verified))


class EHBPMode:
    """Seals bodies to an attested HPKE key, with the KEM that its format names, and sends them over a plain
    transport: the ``hpke-pq`` key when the document carries one and the platform implements MLKEM768-X25519, and
    the ``hpke`` key otherwise. On a platform without MLKEM768-X25519, the transport for a hybrid ``hpke`` key
    refuses every request with a ConfigurationError."""

    buffers_request_bodies = True

    def validate_request(self, request: httpx.Request) -> None:
        check_ehbp(request)

    def new_transport(self, verified: VerifiedFacts) -> httpx.BaseTransport:
        key = _sealing_key(verified)
        if key is None:
            return UnsupportedKEMTransport()
        try:
            return SealingTransport(server_identity(*key))
        except HybridKEMUnavailable:
            # Refuse requests under a verification that stays valid, rather than fail it and verify again.
            return UnsupportedKEMTransport()


class AsyncEHBPMode:
    """``EHBPMode`` for asynchronous transports."""

    buffers_request_bodies = True

    def validate_request(self, request: httpx.Request) -> None:
        check_ehbp(request)

    def new_transport(self, verified: VerifiedFacts) -> httpx.AsyncBaseTransport:
        key = _sealing_key(verified)
        if key is None:
            return AsyncUnsupportedKEMTransport()
        try:
            return AsyncSealingTransport(server_identity(*key))
        except HybridKEMUnavailable:
            return AsyncUnsupportedKEMTransport()


def _validate_tls(request: httpx.Request) -> None:
    if request.url.scheme != "https":
        raise ConfigurationError(NO_TLS)


def resolve_transport(transport: object) -> tuple[Transport, str]:
    """``transport``, or ``TLS()`` for None, after checking the values that the variant carries, and the proxy URL
    that it sends requests through, with a trailing slash, or ``""`` when it connects directly. Anything but a
    ``TLS`` or ``EHBP`` value is a ConfigurationError."""
    if transport is None:
        return TLS(), ""
    if isinstance(transport, TLS):
        return transport, ""
    if isinstance(transport, EHBP):
        proxy_url = transport.proxy_url
        if proxy_url is None or proxy_url == "":
            return transport, ""
        if not isinstance(proxy_url, str):
            raise ConfigurationError(f"invalid proxy URL: want a string, not {type(proxy_url).__name__}")
        return transport, validate_proxy_url(proxy_url)
    raise ConfigurationError(f"transport must be a TLS or EHBP value, not {type(transport).__name__}")


def mode_for(transport: Transport) -> Mode:
    """The synchronous mode for a ``transport`` that ``resolve_transport`` checked; anything else is a
    ConfigurationError."""
    if isinstance(transport, TLS):
        return TLSMode()
    if isinstance(transport, EHBP):
        return EHBPMode()
    raise ConfigurationError(f"transport must be a TLS or EHBP value, not {type(transport).__name__}")


def async_mode_for(transport: Transport) -> AsyncMode:
    """The asynchronous mode for a ``transport`` that ``resolve_transport`` checked; anything else is a
    ConfigurationError."""
    if isinstance(transport, TLS):
        return AsyncTLSMode()
    if isinstance(transport, EHBP):
        return AsyncEHBPMode()
    raise ConfigurationError(f"transport must be a TLS or EHBP value, not {type(transport).__name__}")


def _tls_key(verified: VerifiedFacts) -> str:
    key = verified.tls_public_key_fp
    if key is None:
        raise AttestationError('document endorses no "tls" key')
    return key


def _sealing_key(verified: VerifiedFacts) -> tuple[str, str] | None:
    """The attested HPKE key to seal to and its format: the ``hpke-pq`` key when the document carries one and the
    platform implements MLKEM768-X25519, and the ``hpke`` key otherwise. A document without an ``hpke`` key is an
    AttestationError, even when it carries an ``hpke-pq`` key. None when that key is hybrid and the
    platform can't seal to it. Where the platform has ML-KEM, the chosen key, if hybrid, is checked when it is
    loaded, and a failed check is an AttestationError: the choice never falls back to the other key. Without
    ML-KEM, no key is checked: the ``hpke-pq`` key is ignored, and a hybrid ``hpke`` key gives None."""
    key, key_format = verified.hpke_public_key, verified.hpke_public_key_format
    if key is None or key_format is None:
        # Even with an hpke-pq key: the hpke key is what every EHBP client can fall back to.
        raise AttestationError(NO_HPKE_KEY)
    hybrid = hybrid_kem_supported()
    pq_key = verified.hpke_pq_public_key
    if pq_key is not None and hybrid:
        return pq_key, KEY_MLKEM768_X25519_HPKE_V1_FORMAT
    if key_format == KEY_MLKEM768_X25519_HPKE_V1_FORMAT and not hybrid:
        return None
    return key, key_format


class _State(Generic[_T]):
    """The report of one successful verification and the transport created for its verified facts' keys. They are
    published together, so a request never sends under keys other than those of the verification it checked.
    ``rejected`` marks a state whose keys a request found the peer doesn't hold, and ``discarded`` one that a
    re-verification failing with an AttestationError was replacing; either makes the state invalid while it stays
    the current one."""

    __slots__ = ("discarded", "facts", "rejected", "report", "transport")

    def __init__(self, report: VerificationReport, facts: VerifiedFacts, transport: _T) -> None:
        self.report = report
        self.facts = facts
        self.transport: _T = transport
        self.rejected = False
        self.discarded = False

    def valid(self) -> bool:
        return not self.rejected and not self.discarded and is_fresh(self.facts)


def _facts(report: VerificationReport) -> VerifiedFacts:
    """The verified facts of a report that the enclave admitted, which always has them."""
    facts = report.verified_facts
    if facts is None:
        raise AttestationError("verification passed without verified facts")
    return facts


class _Refresh:
    """One refresh that every caller needing it waits for."""

    __slots__ = ("done", "error")

    def __init__(self) -> None:
        self.done = threading.Event()
        self.error: BaseException | None = None


class AttestedTransport(httpx.BaseTransport):
    """Sends requests over the transport of ``enclave``'s current verification, verifying first when needed.

    ``timeout`` bounds the network operations of a verification that a
    request triggers; ``ensure_verified`` and ``reverify`` take their own.
    """

    def __init__(self, enclave: Enclave, mode: Mode, *, timeout: TimeoutTypes = DEFAULT_HTTP_TIMEOUT) -> None:
        self.enclave = enclave
        self.mode = mode
        self.timeout = timeout
        self._lock = threading.Lock()
        self._current: _State[RetiringTransport] | None = None
        self._last: VerificationAttempt = NO_ATTEMPT
        self._refresh: _Refresh | None = None
        self._closed = False

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        # Validate first, so a request the mode can't protect never triggers a verification.
        self.mode.validate_request(request)
        state = self._verified(False, Enclave.verify, self.timeout, None)
        try:
            return state.transport.handle_request(request)
        except PeerLacksKeyError as err:
            # Invalidate the state the request was sent under, not the current one,
            # so a late rejection can't retire a newer verification.
            self._invalidate(state)
            raise key_rejection(err)  # noqa: B904 - the cause is set

    def ensure_verified(self, *, timeout: TimeoutTypes | UseClientDefault = USE_CLIENT_DEFAULT) -> VerificationReport:
        """The report of a verification that is valid now, verifying first only if the current one has expired or
        been invalidated. Returning means requests can be sent under it."""
        return self._verified(False, Enclave.verify, self._timeout(timeout), None).report

    def reverify(self, *, timeout: TimeoutTypes | UseClientDefault = USE_CLIENT_DEFAULT) -> VerificationReport:
        """Verifies again even if the current verification is still valid, and returns the new report. An
        AttestationError discards the current verification, so that the next request verifies again; any other
        failure keeps it."""
        return self._verified(True, Enclave.verify, self._timeout(timeout), None).report

    def verify_document(
        self,
        document: bytes,
        nonce: bytes,
        *,
        timeout: TimeoutTypes | UseClientDefault = USE_CLIENT_DEFAULT,
        deadline: float | None = None,
    ) -> VerificationReport:
        """Verifies ``document``, the enclave's attestation document for ``nonce``, which the caller obtained, and
        publishes the outcome as ``reverify`` does, so that a verification that passes admits requests without
        another. It makes one attempt, as ``Enclave.verify_document`` does, and never shares another caller's
        refresh: it waits for one in progress, then verifies ``document`` itself, so that the report that it
        returns is always that of ``document``. ``deadline`` is a ``time.monotonic`` instant the attempt, and any
        such wait, must finish by."""

        def verify(enclave: Enclave, **bounds: Any) -> VerificationReport:
            return enclave.verify_document(document, nonce, **bounds)

        return self._verified(True, verify, self._timeout(timeout), deadline, exclusive=True).report

    def ensure_verified_with(
        self, document: bytes, nonce: bytes, *, timeout: TimeoutTypes | UseClientDefault = USE_CLIENT_DEFAULT
    ) -> VerificationReport:
        """``ensure_verified`` for a caller that obtained ``document``, the enclave's attestation document for
        ``nonce``: when no verification is valid now, it verifies ``document`` in place of fetching one, in one
        attempt, as ``Enclave.verify_document`` does. Concurrent callers share one verification, so the report may
        be that of another caller's document or fetch."""

        def verify(enclave: Enclave, **bounds: Any) -> VerificationReport:
            return enclave.verify_document(document, nonce, **bounds)

        return self._verified(False, verify, self._timeout(timeout), None).report

    def current_verification(self) -> VerificationReport | None:
        """The report of the verification that requests are bound to now, without I/O: the current verification's
        while it is fresh and has not been discarded or rejected, and otherwise None. Reports are immutable, so the
        caller can keep it."""
        with self._lock:
            state = self._current
            return state.report if state is not None and state.valid() else None

    def last_verification_attempt(self) -> VerificationAttempt:
        """The outcome of the most recent attempt to verify the enclave, without I/O, as ``(report, error)``: its
        report if it passed, and otherwise no report and the error that the transport reported for it;
        ``(None, None)`` before the first attempt. A report that it returns may have expired or been
        invalidated since; ``current_verification`` returns one that has not."""
        with self._lock:
            return self._last

    def close(self) -> None:
        """Ends the transport: closes its connections and refuses later requests and verifications."""
        with self._lock:
            self._closed = True
            state, self._current = self._current, None
        if state is not None:
            state.transport.close()

    def _timeout(self, timeout: TimeoutTypes | UseClientDefault) -> TimeoutTypes:
        return self.timeout if isinstance(timeout, UseClientDefault) else timeout

    def _verified(
        self,
        force: bool,
        verify: VerifyMethod,
        timeout: TimeoutTypes,
        deadline: float | None,
        *,
        exclusive: bool = False,
    ) -> _State[RetiringTransport]:
        """A valid state, refreshing it first when ``force`` is set or the current one is invalid. Concurrent
        callers share one refresh, including its failure; a caller with a ``deadline`` stops waiting for a
        refresh another caller runs once the deadline passes, with the NetworkError its own attempt would raise,
        and the refresh goes on for the others. An ``exclusive`` caller shares no refresh: it waits for another
        caller's refresh to end, whatever its outcome, and then runs ``verify`` itself."""
        while True:
            with self._lock:
                if self._closed:
                    raise ConfigurationError(CLIENT_CLOSED)
                state = self._current
                if state is not None and state.valid() and not force:
                    return state
                refresh = self._refresh
                owner = refresh is None
                if refresh is None:
                    refresh = self._refresh = _Refresh()
            if owner:
                attempts: list[VerificationAttempt] = []
                try:
                    self._refresh_once(verify, timeout, deadline, attempts)
                except BaseException as err:
                    refresh.error = err
                    raise
                finally:
                    with self._lock:
                        self._refresh = None
                    refresh.done.set()
                    for report, error in attempts:
                        self.enclave.notify(report, error)
            else:
                if not refresh.done.wait(_time_left(deadline)):
                    raise NetworkError(DEADLINE_EXCEEDED)
                if exclusive:
                    continue
                if refresh.error is not None:
                    raise refresh.error
            # A request can reject the new state before this caller wakes, so
            # check the current state again rather than trust the refresh.
            force = False

    def _refresh_once(
        self, verify: VerifyMethod, timeout: TimeoutTypes, deadline: float | None, attempts: list[VerificationAttempt]
    ) -> None:
        """Verifies once, with the enclave's retries, and publishes the result. Each attempt, retried or final,
        becomes the last verification as soon as its outcome is decided, and is appended to ``attempts`` for the
        caller to report. An exception other than a client error decides no outcome, so it is not an attempt."""
        with self._lock:
            replacing = self._current

        def retried(err: TinfoilError) -> None:
            self._record((None, err), attempts)

        try:
            self._publish(verify, timeout, deadline, retried, attempts)
        except AttestationError as err:
            self._discard(replacing)
            self._record((None, err), attempts)
            raise
        except TinfoilError as err:
            self._record((None, err), attempts)
            raise

    def _record(self, attempt: VerificationAttempt, attempts: list[VerificationAttempt]) -> None:
        with self._lock:
            self._last = attempt
        attempts.append(attempt)

    def _publish(
        self,
        verify: VerifyMethod,
        timeout: TimeoutTypes,
        deadline: float | None,
        retried: Callable[[TinfoilError], None],
        attempts: list[VerificationAttempt],
    ) -> None:
        report = verify(self.enclave, timeout=timeout, deadline=deadline, retried=retried)
        facts = _facts(report)
        transport = RetiringTransport(self.mode.new_transport(facts))
        with self._lock:
            if self._closed:
                transport.close()
                raise ConfigurationError(CLIENT_CLOSED)
            state = _State(report, facts, transport)
            # Creating the transport or waiting for the lock can outlast freshness.
            if not state.valid():
                transport.close()
                raise AttestationError(FRESHNESS_EXPIRED)
            replaced, self._current = self._current, state
            self._last = (report, None)
        attempts.append((report, None))
        if replaced is not None:
            # Connections of the replaced state are tied to its keys.
            replaced.transport.retire()

    def _discard(self, replacing: _State[RetiringTransport] | None) -> None:
        """Discards ``replacing``, the state that a re-verification was replacing when it failed with an
        AttestationError, and retires its connections. The state is no longer valid, so that the next request
        verifies again. A newer state that was published since is kept."""
        with self._lock:
            if replacing is None or self._current is not replacing:
                return
            replacing.discarded = True
        replacing.transport.retire()

    def _invalidate(self, state: _State[RetiringTransport]) -> None:
        with self._lock:
            state.rejected = True


class AsyncAttestedTransport(httpx.AsyncBaseTransport):
    """``AttestedTransport`` for ``httpx.AsyncClient``. A waiting caller's cancellation ends its own wait, not
    the shared verification; ``aclose`` cancels the shared verification, and the callers waiting on it see the
    closed transport's ConfigurationError."""

    def __init__(self, enclave: Enclave, mode: AsyncMode, *, timeout: TimeoutTypes = DEFAULT_HTTP_TIMEOUT) -> None:
        self.enclave = enclave
        self.mode = mode
        self.timeout = timeout
        self._current: _State[AsyncRetiringTransport] | None = None
        self._last: VerificationAttempt = NO_ATTEMPT
        self._refresh: asyncio.Task[None] | None = None
        self._closed = False

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.mode.validate_request(request)
        state = await self._verified(False, Enclave.verify_async, self.timeout, None)
        try:
            return await state.transport.handle_async_request(request)
        except PeerLacksKeyError as err:
            state.rejected = True
            raise key_rejection(err)  # noqa: B904 - the cause is set

    async def ensure_verified(
        self, *, timeout: TimeoutTypes | UseClientDefault = USE_CLIENT_DEFAULT
    ) -> VerificationReport:
        """The report of a verification that is valid now, verifying first only if the current one has expired or
        been invalidated."""
        state = await self._verified(False, Enclave.verify_async, self._timeout(timeout), None)
        return state.report

    async def reverify(self, *, timeout: TimeoutTypes | UseClientDefault = USE_CLIENT_DEFAULT) -> VerificationReport:
        """Verifies again even if the current verification is still valid, and returns the new report. An
        AttestationError discards the current verification, as for ``AttestedTransport.reverify``."""
        state = await self._verified(True, Enclave.verify_async, self._timeout(timeout), None)
        return state.report

    async def verify_document(
        self,
        document: bytes,
        nonce: bytes,
        *,
        timeout: TimeoutTypes | UseClientDefault = USE_CLIENT_DEFAULT,
        deadline: float | None = None,
    ) -> VerificationReport:
        """``AttestedTransport.verify_document`` on the event loop."""

        async def verify(enclave: Enclave, **bounds: Any) -> VerificationReport:
            return await enclave.verify_document_async(document, nonce, **bounds)

        state = await self._verified(True, verify, self._timeout(timeout), deadline, exclusive=True)
        return state.report

    async def ensure_verified_with(
        self, document: bytes, nonce: bytes, *, timeout: TimeoutTypes | UseClientDefault = USE_CLIENT_DEFAULT
    ) -> VerificationReport:
        """``AttestedTransport.ensure_verified_with`` on the event loop."""

        async def verify(enclave: Enclave, **bounds: Any) -> VerificationReport:
            return await enclave.verify_document_async(document, nonce, **bounds)

        state = await self._verified(False, verify, self._timeout(timeout), None)
        return state.report

    def current_verification(self) -> VerificationReport | None:
        """The report of the verification that requests are bound to now, without I/O, as for
        ``AttestedTransport.current_verification``."""
        state = self._current
        return state.report if state is not None and state.valid() else None

    def last_verification_attempt(self) -> VerificationAttempt:
        """The outcome of the most recent attempt to verify the enclave, without I/O, as for
        ``AttestedTransport.last_verification_attempt``."""
        return self._last

    async def aclose(self) -> None:
        """Ends the transport: closes its connections, stops a verification in progress and refuses later
        requests and verifications."""
        self._closed = True
        state, self._current = self._current, None
        refresh, self._refresh = self._refresh, None
        if refresh is not None:
            refresh.cancel()
        if state is not None:
            await state.transport.aclose()

    def _timeout(self, timeout: TimeoutTypes | UseClientDefault) -> TimeoutTypes:
        return self.timeout if isinstance(timeout, UseClientDefault) else timeout

    async def _verified(
        self,
        force: bool,
        verify: AsyncVerifyMethod,
        timeout: TimeoutTypes,
        deadline: float | None,
        *,
        exclusive: bool = False,
    ) -> _State[AsyncRetiringTransport]:
        """``AttestedTransport._verified`` on the event loop."""
        while True:
            if self._closed:
                raise ConfigurationError(CLIENT_CLOSED)
            state = self._current
            if state is not None and state.valid() and not force:
                return state
            refresh = self._refresh
            joined = refresh is not None and exclusive
            if refresh is None:
                refresh = self._refresh = asyncio.create_task(self._refresh_once(verify, timeout, deadline))
                refresh.add_done_callback(self._refresh_done)
            # The refresh runs in its own task, so this caller's cancellation, or its
            # deadline passing, ends only its wait; the task keeps serving the other callers.
            try:
                await asyncio.wait_for(asyncio.shield(refresh), _time_left(deadline))
            except TimeoutError:
                raise NetworkError(DEADLINE_EXCEEDED) from None
            except asyncio.CancelledError:
                if _cancelling() or not refresh.cancelled():
                    raise
                # The wait ended because close cancelled the refresh, not because this caller was cancelled:
                # the next pass refuses the closed transport.
                continue
            except Exception:
                if joined:
                    continue
                raise
            if joined:
                continue
            force = False

    def _refresh_done(self, task: asyncio.Task[None]) -> None:
        if self._refresh is task:
            self._refresh = None
        if not task.cancelled():
            # Every waiter re-raises the failure through shield(); this marks it
            # retrieved for a refresh that no waiter is left to observe.
            task.exception()

    async def _refresh_once(self, verify: AsyncVerifyMethod, timeout: TimeoutTypes, deadline: float | None) -> None:
        """``AttestedTransport._refresh_once`` in the refresh's own task. The attempts are reported once the
        outcome is decided, after the refresh is forgotten, so that a callback that starts a verification starts
        a refresh of its own."""
        attempts: list[VerificationAttempt] = []
        try:
            await self._attempt(verify, timeout, deadline, attempts)
        finally:
            if self._refresh is asyncio.current_task():
                self._refresh = None
            for report, error in attempts:
                self.enclave.notify(report, error)

    async def _attempt(
        self,
        verify: AsyncVerifyMethod,
        timeout: TimeoutTypes,
        deadline: float | None,
        attempts: list[VerificationAttempt],
    ) -> None:
        replacing = self._current

        def retried(err: TinfoilError) -> None:
            self._record((None, err), attempts)

        try:
            await self._publish(verify, timeout, deadline, retried, attempts)
        except AttestationError as err:
            await self._discard(replacing)
            self._record((None, err), attempts)
            raise
        except TinfoilError as err:
            self._record((None, err), attempts)
            raise

    def _record(self, attempt: VerificationAttempt, attempts: list[VerificationAttempt]) -> None:
        self._last = attempt
        attempts.append(attempt)

    async def _publish(
        self,
        verify: AsyncVerifyMethod,
        timeout: TimeoutTypes,
        deadline: float | None,
        retried: Callable[[TinfoilError], None],
        attempts: list[VerificationAttempt],
    ) -> None:
        report = await verify(self.enclave, timeout=timeout, deadline=deadline, retried=retried)
        facts = _facts(report)
        transport = AsyncRetiringTransport(self.mode.new_transport(facts))
        if self._closed:
            await transport.aclose()
            raise ConfigurationError(CLIENT_CLOSED)
        state = _State(report, facts, transport)
        if not state.valid():
            await transport.aclose()
            raise AttestationError(FRESHNESS_EXPIRED)
        replaced, self._current = self._current, state
        self._record((report, None), attempts)
        if replaced is not None:
            await replaced.transport.retire()

    async def _discard(self, replacing: _State[AsyncRetiringTransport] | None) -> None:
        """``AttestedTransport._discard`` on the event loop."""
        if replacing is None or self._current is not replacing:
            return
        replacing.discarded = True
        await replacing.transport.retire()


def _time_left(deadline: float | None) -> float | None:
    """The seconds until ``deadline``, a ``time.monotonic`` instant, never negative; None for no deadline."""
    return None if deadline is None else max(deadline - time.monotonic(), 0.0)


def _cancelling() -> bool:
    """Whether the running task has a cancellation request of its own pending."""
    task = asyncio.current_task()
    return task is not None and task.cancelling() > 0


class RetiringTransport(httpx.BaseTransport):
    """A transport that can be retired: it stops taking requests and closes once the responses in flight are
    done, so a replaced binding's connections go away without cutting off a streaming response. ``close``
    ends everything at once. A request that arrives after retirement is refused as retired, so that the caller
    knows to send it again, and after a plain close as closed."""

    def __init__(self, inner: httpx.BaseTransport) -> None:
        self._inner = inner
        self._lock = threading.Lock()
        self._inflight = 0
        self._retired = False
        self._closed = False

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        with self._lock:
            if self._retired:
                raise ConfigurationError(TRANSPORT_RETIRED)
            if self._closed:
                raise ConfigurationError(CLIENT_CLOSED)
            self._inflight += 1
        try:
            response = self._inner.handle_request(request)
        except BaseException:
            self._release()
            raise
        response.stream = _ReleasingStream(response.stream, self._release)
        return response

    def retire(self) -> None:
        with self._lock:
            self._retired = True
            idle = self._inflight == 0
        if idle:
            self.close()

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
        self._inner.close()

    def _release(self) -> None:
        with self._lock:
            self._inflight -= 1
            last = self._retired and self._inflight == 0
        if last:
            self.close()


class AsyncRetiringTransport(httpx.AsyncBaseTransport):
    """``RetiringTransport`` for asynchronous transports."""

    def __init__(self, inner: httpx.AsyncBaseTransport) -> None:
        self._inner = inner
        self._inflight = 0
        self._retired = False
        self._closed = False

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if self._retired:
            raise ConfigurationError(TRANSPORT_RETIRED)
        if self._closed:
            raise ConfigurationError(CLIENT_CLOSED)
        self._inflight += 1
        try:
            response = await self._inner.handle_async_request(request)
        except BaseException:
            await self._release()
            raise
        response.stream = _AsyncReleasingStream(response.stream, self._release)
        return response

    async def retire(self) -> None:
        self._retired = True
        if self._inflight == 0:
            await self.aclose()

    async def aclose(self) -> None:
        if self._closed:
            return
        self._closed = True
        await self._inner.aclose()

    async def _release(self) -> None:
        self._inflight -= 1
        if self._retired and self._inflight == 0:
            await self.aclose()


class _ReleasingStream(httpx.SyncByteStream):
    """A response stream that reports once when it is closed."""

    def __init__(self, inner: httpx.SyncByteStream | httpx.AsyncByteStream, release: Callable[[], None]) -> None:
        self._inner = inner
        self._release: Callable[[], None] | None = release

    def __iter__(self) -> Iterator[bytes]:
        assert isinstance(self._inner, httpx.SyncByteStream)
        yield from self._inner

    def close(self) -> None:
        release, self._release = self._release, None
        try:
            if isinstance(self._inner, httpx.SyncByteStream):
                self._inner.close()
        finally:
            if release is not None:
                release()


class _AsyncReleasingStream(httpx.AsyncByteStream):
    """``_ReleasingStream`` for asynchronous responses."""

    def __init__(
        self, inner: httpx.SyncByteStream | httpx.AsyncByteStream, release: Callable[[], Coroutine[Any, Any, None]]
    ) -> None:
        self._inner = inner
        self._release: Callable[[], Coroutine[Any, Any, None]] | None = release

    async def __aiter__(self) -> AsyncIterator[bytes]:
        assert isinstance(self._inner, httpx.AsyncByteStream)
        async for chunk in self._inner:
            yield chunk

    async def aclose(self) -> None:
        release, self._release = self._release, None
        try:
            if isinstance(self._inner, httpx.AsyncByteStream):
                await self._inner.aclose()
        finally:
            if release is not None:
                await release()


__all__ = [
    "CLIENT_CLOSED",
    "TRANSPORT_RETIRED",
    "USE_CLIENT_DEFAULT",
    "AsyncAttestedTransport",
    "AsyncEHBPMode",
    "AsyncMode",
    "AsyncRetiringTransport",
    "AsyncTLSMode",
    "AttestedTransport",
    "EHBPMode",
    "Mode",
    "RetiringTransport",
    "TLSMode",
    "UseClientDefault",
    "async_mode_for",
    "mode_for",
    "resolve_transport",
]

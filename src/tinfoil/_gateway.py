"""Requests through Tinfoil's inference gateway, each sealed to a verified replica of the model it names.

The gateway is an HTTP origin that authenticates the API key, selects a
replica and copies bytes. It is not attested and holds no HPKE key, so the
routing inputs travel in plaintext headers: ``X-Tinfoil-Model`` names the
model, ``X-Tinfoil-Cache-Prefix`` keys what Tinfoil's inference router keys a
request on, so that a conversation stays on one replica, and
``X-Tinfoil-Seal`` names the enclave the body was sealed to. A ``412`` naming
another enclave is a seal redirect: the named host is verified and the request
re-sealed to it.
"""

from __future__ import annotations

import asyncio
import base64
import email.message
import email.parser
import email.policy
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
import warnings
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field, replace
from typing import Generic, Protocol, TypeVar

import httpx
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from tinfoil import _cachesecret
from tinfoil._chain import (
    AsyncReplay,
    Replay,
    replayable,
    with_enclave_url,
    with_enclave_url_async,
)
from tinfoil._ehbp import check_ehbp
from tinfoil._enclave import Enclave, new_verifier
from tinfoil._errors import (
    AttestationError,
    ConfigurationError,
    NetworkError,
    TinfoilError,
    network_error,
)
from tinfoil._fetch import (
    fetch_document_at,
    fetch_document_at_async,
    get_bounded,
    get_bounded_async,
    relay_document_url,
)
from tinfoil._transport import (
    CLIENT_CLOSED,
    NO_ATTEMPT,
    USE_CLIENT_DEFAULT,
    AsyncAttestedTransport,
    AsyncEHBPMode,
    AsyncRetiringTransport,
    AttestedTransport,
    EHBPMode,
    RetiringTransport,
    UseClientDefault,
    _cancelling,
)
from tinfoil._types import (
    DEFAULT_HTTP_TIMEOUT,
    OnVerificationAttempt,
    TimeoutTypes,
    VerificationAttempt,
    VerificationCheck,
)
from tinfoil.verifier import Pin, Policy, VerificationReport, Verifier, parse_reference

DEFAULT_GATEWAY_URL = "https://inference-gateway.tinfoil.sh/"
"""Tinfoil's gateway, the URL that a gateway client uses when none is given: its origin, not the API path."""
CATALOG_PATH = "/catalog"
CATALOG_FETCH_TIMEOUT = 10.0
CATALOG_REFRESH_INTERVAL = 10.0
"""The gateway lists only replicas passing its health checks and reloads its config every 10 seconds, so a client
refreshes as often."""
MAX_CATALOG_BYTES = 2 << 20
TRUSTED_REPO_OWNER = "tinfoilsh/"
TRUSTED_PROJECT_NAMESPACE = "tinfoil-inference/"
"""The config registry namespace of Tinfoil's model enclaves, which the client trusts without a pin."""

MODEL_HEADER = "X-Tinfoil-Model"
CACHE_PREFIX_HEADER = "X-Tinfoil-Cache-Prefix"
SEAL_HEADER = "X-Tinfoil-Seal"
MAX_SEAL_REDIRECTS = 3
MAX_REROUTED = 1024
MAX_MULTIPART_BODY_SIZE = 64 << 20

# The engine's cache salt is derived here: no router sits between a gateway client and the engine.
CACHE_SALT_DOMAIN_TAG = b"tinfoil/client-cache-salt/v2"
CACHE_ROUTE_DOMAIN_TAG = b"tinfoil/client-cache-route/v3"

PREFIX_WINDOW_BYTES = 1024
MIN_PREFIX_PROMPT_BYTES = 4096
"""A cache prefix covers what the model router keys a request on, under the router's bounds, so that a gateway keeps
together the requests that a router keeps together: the ``prompt_cache_key``, and the tools, the system message and
the first user message within ``PREFIX_WINDOW_BYTES`` between the three. As with the router, only a prompt of at
least ``MIN_PREFIX_PROMPT_BYTES``, or a request with a ``prompt_cache_key``, has one."""
PROMPT_CACHE_KEY_FIELD = "prompt_cache_key"
CHAT_COMPLETIONS_PATH = "/chat/completions"
COMPLETIONS_PATH = "/completions"
RESPONSES_PATH = "/responses"
LENGTH_PREFIX_BYTES = 4


@dataclass(frozen=True, slots=True)
class CatalogEntry:
    """A model's untrusted repository, project and replica hosts as the gateway lists them."""

    repo: str = ""
    hosts: tuple[str, ...] = ()
    project: str = ""

    def trusted(self) -> bool:
        """Whether the entry can be used: a bare ``tinfoilsh/`` repository or ``tinfoil-inference/`` project,
        without a tag or digest, and at least one host."""
        return self.trusted_repo() or self.trusted_project()

    def trusted_repo(self) -> bool:
        return _bare_under(self.repo, TRUSTED_REPO_OWNER) and len(self.hosts) > 0

    def trusted_project(self) -> bool:
        return _bare_under(self.project, TRUSTED_PROJECT_NAMESPACE) and len(self.hosts) > 0


def _bare_under(ref: str, owner: str) -> bool:
    """Whether ``ref`` is a name of ``owner``, without a tag or digest."""
    try:
        reference = parse_reference(ref)
    except ValueError:
        return False
    return reference.repo == ref and ref.startswith(owner)


Catalog = Mapping[str, CatalogEntry]
"""Model names to their untrusted repository, project and replica entries."""


REPO_PIN_DEPRECATED = (
    "ModelPin.repo is deprecated: a repository pin matches only v2 collateral, and Tinfoil's model enclaves attest "
    f"through {TRUSTED_PROJECT_NAMESPACE} config registry projects. Pin the model with "
    f'ModelPin(project="{TRUSTED_PROJECT_NAMESPACE}<name>") instead; repo will be removed with v2 collateral.'
)


@dataclass(frozen=True, slots=True)
class ModelPin:
    """Pins a model to a config registry project, ``project``, ``tinfoil-inference/name[@revision][@sha256:digest]``:
    the model's replicas must attest through that project, under the complete reference, and a GitHub repository of
    the same name doesn't satisfy the pin. ``policy`` is the pin's verification policy, a
    ``tinfoil.verifier.Policy``: None inherits the gateway's, and one that is set replaces it entirely, so a field
    that it leaves unset takes the default rather than the gateway's value.

    ``repo`` is deprecated. It pins a model to the GitHub repository ``tinfoilsh/name[@tag][@sha256:digest]``
    instead, which only v2 collateral matches, while Tinfoil's model enclaves attest through ``tinfoil-inference``
    projects; it will be removed with v2 collateral. Setting it emits a ``DeprecationWarning``. A pin names exactly
    one of ``project`` and ``repo``; one that names both, or neither, is a ``ConfigurationError`` when the gateway
    client is constructed."""

    repo: str | None = None
    """Deprecated: use ``project``."""
    policy: Policy | None = None
    project: str | None = field(default=None, kw_only=True)

    def __post_init__(self) -> None:
        if self.repo is not None:
            # __post_init__ runs from the generated __init__, so the caller is two frames up.
            warnings.warn(REPO_PIN_DEPRECATED, DeprecationWarning, stacklevel=3)


@dataclass(frozen=True, slots=True)
class ReplicaVerification:
    """A gateway replica that the client has tried to verify: its host, the models requested through it, its
    trusted reference and pinned model, the report of the verification that its requests are bound to now
    (``current``), and its last attempt at verification (``last_attempt``)."""

    host: str
    """The replica's host."""
    models: tuple[str, ...]
    """The models requested through the replica: request labels, not attested identities."""
    reference: str
    """The repository or project reference that the replica was verified against."""
    pinned_model: str
    """The model that the verification serves: a pinned model, or one served from its catalog project."""
    current: VerificationReport | None
    """The report of the replica's verification that requests are bound to now: set while that verification is
    fresh and has not been discarded or rejected, and None otherwise, as ``EnclaveHTTPClient.current_verification``
    describes."""
    last_attempt: VerificationAttempt
    """The replica's most recent attempt at verification, as ``(report, error)``, as
    ``EnclaveHTTPClient.last_verification_attempt`` returns it: the report and None if the attempt passed, and
    None and the client error that it raised if it failed. When the verifier rejected the replica's document,
    the verifier's ``VerificationError`` and its report are the error's ``__cause__``. A failed attempt replaces an
    earlier success here, though ``current`` keeps that success while a failure of a category other than
    AttestationError leaves it valid."""


def catalog_url(gateway_url: str) -> str:
    """Where the gateway at ``gateway_url``, a checked URL, serves its catalog: ``/catalog`` joined under the URL's
    path, whether or not it ends with a slash."""
    return gateway_url.removesuffix("/") + CATALOG_PATH


def fetch_catalog(host: str, *, timeout: TimeoutTypes = DEFAULT_HTTP_TIMEOUT) -> Catalog:
    """The catalog of the gateway at the root of ``host``, from ``https://{host}/catalog``, keeping only models with
    replicas of a bare ``tinfoilsh/`` repository or ``tinfoil-inference/`` project, without a tag or digest. Raises
    NetworkError when it cannot be fetched or decoded."""
    return fetch_catalog_at(f"https://{host}/", timeout=timeout)


async def fetch_catalog_async(host: str, *, timeout: TimeoutTypes = DEFAULT_HTTP_TIMEOUT) -> Catalog:
    """``fetch_catalog`` on the event loop."""
    return await fetch_catalog_at_async(f"https://{host}/", timeout=timeout)


def fetch_catalog_at(gateway_url: str, *, timeout: TimeoutTypes = DEFAULT_HTTP_TIMEOUT) -> Catalog:
    """``fetch_catalog`` for the gateway at ``gateway_url``, a checked URL whose path, if any, is where the gateway
    is mounted: the catalog joins under it."""
    body = get_bounded(
        catalog_url(gateway_url),
        timeout=timeout,
        deadline=None,
        overall=CATALOG_FETCH_TIMEOUT,
        max_bytes=MAX_CATALOG_BYTES,
        ok=(200, 200),
    )
    return parse_catalog(body)


async def fetch_catalog_at_async(gateway_url: str, *, timeout: TimeoutTypes = DEFAULT_HTTP_TIMEOUT) -> Catalog:
    """``fetch_catalog_at`` on the event loop."""
    body = await get_bounded_async(
        catalog_url(gateway_url),
        timeout=timeout,
        deadline=None,
        overall=CATALOG_FETCH_TIMEOUT,
        max_bytes=MAX_CATALOG_BYTES,
        ok=(200, 200),
    )
    return parse_catalog(body)


def parse_catalog(body: bytes) -> Catalog:
    """The usable entries of the JSON catalog ``body``: an object of model names to ``{"repo", "project", "hosts"}``
    objects. A body of another shape is a NetworkError; an entry that is not trusted is dropped."""
    try:
        raw = json.loads(body)
    except (ValueError, RecursionError) as err:
        # Nesting deep enough to exhaust the decoder's recursion is as malformed as any other reply.
        raise network_error(f"decoding gateway catalog: {err}") from err
    if not isinstance(raw, dict):
        raise network_error("decoding gateway catalog: want a JSON object")
    catalog: dict[str, CatalogEntry] = {}
    for model, value in raw.items():
        if not isinstance(value, dict):
            raise network_error(f"decoding gateway catalog: entry {model!r} is not an object")
        repo = value.get("repo", "")
        project = value.get("project", "")
        hosts = value.get("hosts") or []
        if (
            not isinstance(repo, str)
            or not isinstance(project, str)
            or not isinstance(hosts, list)
            or not all(isinstance(h, str) for h in hosts)
        ):
            raise network_error(f"decoding gateway catalog: entry {model!r} has fields of the wrong type")
        entry = CatalogEntry(repo=repo, hosts=tuple(hosts), project=project)
        if entry.trusted():
            catalog[model] = entry
    return catalog


@dataclass(frozen=True, slots=True)
class _Replica:
    """What a verified replica transport is keyed by: the host, the pinned reference that it is verified against and
    the pinned model that it serves, so that two pins that share a host and a reference are verified independently."""

    host: str
    ref: str
    model: str

    def pin(self) -> Pin:
        """What a replica is verified against: a project, pinned or from the catalog, or a pinned repository. The
        two namespaces have unrelated owners, so neither is satisfied by the other's collateral under the same
        name."""
        if self.ref.startswith(TRUSTED_PROJECT_NAMESPACE):
            return Pin(project=self.ref)
        return Pin(repo=self.ref)


@dataclass(frozen=True, slots=True)
class _PinnedModel:
    """A model pin with the verifier that its policy selects. ``ref`` is the pinned project, or the deprecated
    pinned repository when ``is_project`` is false."""

    ref: str
    is_project: bool
    verifier: Verifier


class _Policy:
    """The gateway's verification policy: the pins, and the catalog's trusted projects for the models without one.
    It builds a verifier from the gateway's policy, which applies to the models without a pin and to the pins that
    set none, and from each pin's, which copies them."""

    def __init__(self, model_pins: Mapping[str, ModelPin] | None, policy: Policy | None):
        # The gateway's policy is validated even when every pin sets its own.
        verifier = new_verifier(None, policy)
        self.verifier = verifier
        self.pins: dict[str, _PinnedModel] = {}
        for model, pin in (model_pins or {}).items():
            if not isinstance(pin, ModelPin):
                raise ConfigurationError(f'model pin "{model}" must be a ModelPin value, not {type(pin).__name__}')
            if not model.strip():
                raise ConfigurationError(f'model pin "{model}" must name a model')
            if (pin.project is None) == (pin.repo is None):
                raise ConfigurationError(f'model pin "{model}" must name exactly one of project and repo')
            is_project = pin.project is not None
            ref = pin.project if is_project else pin.repo
            owner = TRUSTED_PROJECT_NAMESPACE if is_project else TRUSTED_REPO_OWNER
            if not isinstance(ref, str) or not ref.startswith(owner):
                kind = "project" if is_project else "repository"
                raise ConfigurationError(f'model pin "{model}" {kind} "{ref}" must belong to {owner}')
            try:
                parse_reference(ref)
            except ValueError as err:
                raise ConfigurationError(f'model "{model}": {err}') from err
            pinned = verifier if pin.policy is None else new_verifier(None, pin.policy)
            self.pins[model] = _PinnedModel(ref=ref, is_project=is_project, verifier=pinned)

    def resolve(self, model: str, catalog: Catalog) -> tuple[tuple[str, ...], _Replica]:
        """The hosts that serve ``model`` and the replica key that its requests are verified under. A model that has
        no pin is served only from the trusted project of its catalog entry."""
        pin = self.pins.get(model)
        entry = catalog.get(model)
        if pin is None:
            if entry is None or not entry.trusted_project():
                raise ConfigurationError(
                    f'model "{model}" is not pinned and has no valid bare {TRUSTED_PROJECT_NAMESPACE} project '
                    "with replicas in the gateway catalog"
                )
            return entry.hosts, _Replica(host="", ref=entry.project, model=model)
        name = pin.ref.split("@", 1)[0]
        if pin.is_project:
            if entry is None or not entry.trusted_project():
                raise ConfigurationError(
                    f'model "{model}" has no valid bare {TRUSTED_PROJECT_NAMESPACE} project with replicas '
                    "in the gateway catalog"
                )
            if entry.project != name:
                raise AttestationError(f'model "{model}": expected project "{name}", gateway offered "{entry.project}"')
            return entry.hosts, _Replica(host="", ref=pin.ref, model=model)
        if entry is None or not entry.trusted_repo():
            raise ConfigurationError(
                f'model "{model}" has no valid bare {TRUSTED_REPO_OWNER} repository with replicas '
                "in the gateway catalog"
            )
        if entry.repo != name:
            raise AttestationError(f'model "{model}": expected repository "{name}", gateway offered "{entry.repo}"')
        return entry.hosts, _Replica(host="", ref=pin.ref, model=model)

    def verifier_for(self, replica: _Replica) -> Verifier:
        """The verifier that a replica of ``replica`` is verified under: that of its pin, or the gateway's without
        one."""
        pin = self.pins.get(replica.model)
        return self.verifier if pin is None else pin.verifier


def rank(hosts: tuple[str, ...] | list[str], prefix: str, first: str) -> list[str]:
    """``hosts`` by descending rendezvous score for the cache ``prefix``, or in random order without one, with
    ``first`` moved to the front when it is among them."""
    ordered = list(hosts)
    if not prefix:
        secrets.SystemRandom().shuffle(ordered)
        return ordered

    def score(host: str) -> int:
        digest = hashlib.sha256(f"{prefix}\x00{host}".encode()).digest()
        return int.from_bytes(digest[:8], "big")

    ordered.sort(key=score, reverse=True)
    if first in ordered:
        ordered.remove(first)
        ordered.insert(0, first)
    return ordered


def bearer_credential(authorization: str) -> str:
    """The credential of a Bearer authorization, whose scheme is case-insensitive, and "" for any other scheme."""
    scheme, separator, credential = authorization.strip().partition(" ")
    if not separator or scheme.lower() != "bearer":
        return ""
    return credential.strip()


def _hkdf(secret: str, api_key: str, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=api_key.encode(), info=info).derive(secret.encode())


def cache_salt(secret: str, api_key: str) -> str:
    """The engine's cache salt for ``secret`` under ``api_key``: unpadded base64url of the derived key."""
    return base64.urlsafe_b64encode(_hkdf(secret, api_key, CACHE_SALT_DOMAIN_TAG)).rstrip(b"=").decode()


def cache_prefix(secret: str, api_key: str, keyed: bytes) -> str:
    """The routing prefix for ``keyed``, a request's ``prefix_input``, under ``secret`` and ``api_key``: lowercase
    hex HMAC."""
    key = _hkdf(secret, api_key, CACHE_ROUTE_DOMAIN_TAG)
    return hmac.new(key, keyed, hashlib.sha256).hexdigest()


@dataclass(frozen=True, slots=True)
class _Number:
    """A JSON number as the body writes it, so that a prefix does not depend on how a language prints a float."""

    token: str


_LONE_SURROGATE = re.compile("[\ud800-\udfff]")
"""A surrogate that a decoded JSON string still holds: one that ``\\u`` spelled without its pair."""
_REPLACEMENT_CHARACTER = "\ufffd"


def _utf8(text: str) -> bytes:
    """``text`` in UTF-8. A lone surrogate, which a JSON string can spell and UTF-8 cannot encode, becomes the
    replacement character."""
    try:
        return text.encode()
    except UnicodeEncodeError:
        return _LONE_SURROGATE.sub(_REPLACEMENT_CHARACTER, text).encode()


def _length_prefixed(content: bytes) -> bytes:
    """``content`` behind its length as a big-endian 32-bit integer."""
    return len(content).to_bytes(LENGTH_PREFIX_BYTES, "big") + content


def prefix_input(path: str, members: Mapping[str, _cachesecret.Member], text: str) -> bytes | None:
    """The bytes that the cache prefix of a request to ``path`` is the HMAC of, and None for a request that carries
    no prefix. ``members`` are the top-level members of the body ``text``. The input is the ``prompt_cache_key``,
    then the tools, the system message and the first user message as ``_flattened`` renders them into one window of
    ``PREFIX_WINDOW_BYTES``, each of the four behind its length. A member that is absent, null or nested deeper
    than the decoder reads is missing."""

    def value(name: str) -> object:
        member = members.get(name)
        if member is None:
            return None
        try:
            return json.loads(text[member.value_start : member.value_end], parse_int=_Number, parse_float=_Number)
        except RecursionError:
            return None

    key = value(PROMPT_CACHE_KEY_FIELD)
    if not isinstance(key, str):
        key = ""
    tools = value("tools")
    system: object = None
    user: object = None
    prompt_bytes = _string_bytes(tools)
    if path.endswith(CHAT_COMPLETIONS_PATH):
        messages = value("messages")
        if isinstance(messages, list):
            # Clients use either role for the system prompt.
            system = _first_content(messages, ("system", "developer"))
            user = _first_content(messages, ("user",))
        prompt_bytes += _content_bytes(messages)
    elif path.endswith(COMPLETIONS_PATH):
        user = value("prompt")
        prompt_bytes += _string_bytes(user)
    elif path.endswith(RESPONSES_PATH):
        system = value("instructions")
        given = value("input")
        if isinstance(given, str):
            user = given
        elif isinstance(given, list):
            user = _first_content(given, ("user",))
        prompt_bytes += _string_bytes(system) + _content_bytes(given)
    if not key and (prompt_bytes < MIN_PREFIX_PROMPT_BYTES or (tools is None and system is None and user is None)):
        return None
    keyed = bytearray(_length_prefixed(_utf8(key)))
    room = PREFIX_WINDOW_BYTES
    for covered in (tools, system, user):
        flat = _flattened(covered, room)
        room -= len(flat)
        keyed += _length_prefixed(flat)
    return bytes(keyed)


def _first_content(messages: list[object], roles: tuple[str, ...]) -> object:
    """The content of the first message whose role is one of ``roles``, or None."""
    for message in messages:
        if isinstance(message, dict) and message.get("role") in roles:
            return message.get("content")
    return None


def _content_bytes(messages: object) -> int:
    """``_string_bytes`` summed over the content of each message of a list, and of any other value itself."""
    if not isinstance(messages, list):
        return _string_bytes(messages)
    return sum(_string_bytes(message.get("content")) for message in messages if isinstance(message, dict))


def _string_bytes(value: object) -> int:
    """The UTF-8 bytes of the strings reachable from ``value``, a decoded JSON value. Member names, numbers,
    booleans and null count nothing. The values still to visit are kept on an explicit stack, so that depth never
    consumes the call stack."""
    total = 0
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, str):
            total += len(_utf8(item))
        elif isinstance(item, list):
            pending.extend(item)
        elif isinstance(item, dict):
            pending.extend(item.values())
    return total


def _flattened(value: object, room: int) -> bytes:
    """``value``, a decoded JSON value, rendered into at most ``room`` bytes that depend on nothing but the value:
    object members in the byte order of their names, and every name and scalar behind its length, so that no
    boundary can shift. A number is its token in the body, and a missing value renders as nothing. A frame is
    written only while more than its length's bytes remain, and its content is cut to the bytes that remain after
    its length, which is the length of the content kept: what lies past ``room`` changes nothing, so a prompt
    that grows keeps its prefix."""
    flat = bytearray()
    # Encoded names and scalars wait here as bytes, which no decoded JSON value is.
    pending = [value]
    while pending and room - len(flat) > LENGTH_PREFIX_BYTES:
        item = pending.pop()
        if isinstance(item, bytes):
            flat += _length_prefixed(item[: room - len(flat) - LENGTH_PREFIX_BYTES])
        elif isinstance(item, bool):
            pending.append(b"true" if item else b"false")
        elif isinstance(item, str):
            pending.append(_utf8(item))
        elif isinstance(item, _Number):
            pending.append(item.token.encode())
        elif isinstance(item, list):
            pending.extend(reversed(item))
        elif isinstance(item, dict):
            named = sorted(((_utf8(name), member) for name, member in item.items()), key=lambda pair: pair[0])
            for name, member in reversed(named):
                pending.append(member)
                pending.append(name)
    return bytes(flat)


def _media_type(content_type: str) -> tuple[str, dict[str, str]]:
    """The lowercased media type of a Content-Type value and its parameters."""
    message = email.message.EmailMessage()
    message["Content-Type"] = content_type
    params = {key.lower(): value for key, value in message.get_params(failobj=[])[1:]}
    return message.get_content_type(), params


@dataclass(frozen=True, slots=True)
class Prepared:
    """A request's routing headers and body after preparation."""

    headers: httpx.Headers
    body: bytes | None
    """The body to send, or None to forward the request's own body."""


def prepare(method: str, path: str, headers: httpx.Headers, content: bytes | None, secret: str) -> Prepared:
    """Sets ``X-Tinfoil-Model`` from a JSON body's ``model`` or a multipart upload's ``model`` field, and for an
    eligible JSON body derives the cache salt and prefix from the secret. ``content`` is None when the body is not
    in memory, in which case nothing is read. Raises ConfigurationError for a body that must not be routed."""
    headers = headers.copy()
    if method.upper() != "POST" or content is None or not content:
        return Prepared(headers, None)
    media_type, params = _media_type(headers.get("Content-Type", ""))
    if media_type == "multipart/form-data":
        if headers.get(MODEL_HEADER, ""):
            return Prepared(headers, None)
        headers[MODEL_HEADER] = multipart_model(content, params.get("boundary", ""))
        return Prepared(headers, content)
    if media_type != "application/json":
        return Prepared(headers, None)
    body = content
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:
        return Prepared(headers, body)
    scanned = _cachesecret.scan_object(text)
    if scanned is not None:
        routed = (_cachesecret.MODEL_FIELD, _cachesecret.FIELD, _cachesecret.CACHE_SALT_FIELD)
        repeated = [key for key in routed if _cachesecret.has_duplicates(scanned, key)]
        if repeated:
            names = ", ".join(f'"{key}"' for key in repeated)
            raise ConfigurationError(f"request body repeats the {names} member{'s' if len(repeated) > 1 else ''}")
        members = {member.key: member for member in scanned}
        model = members.get(_cachesecret.MODEL_FIELD)
        if not headers.get(MODEL_HEADER, "") and model is not None:
            raw = text[model.value_start : model.value_end]
            if raw.startswith('"') and json.loads(raw) != "":
                headers[MODEL_HEADER] = json.loads(raw)
        if _cachesecret.path_eligible(method, path):
            body = scope_cache(headers, path, scanned, text, secret)
    return Prepared(headers, body)


def scope_cache(
    headers: httpx.Headers, path: str, members: list[_cachesecret.Member], text: str, client_secret: str
) -> bytes:
    """The body with the secret replaced by the derived ``cache_salt``, and the headers with the derived cache
    prefix of a request to ``path``, or without one when the request carries none. The secret is the body's
    non-empty string ``user_cache_secret``, otherwise ``client_secret``; with
    neither, nothing changes. The secret itself never leaves the client. Only the two members are spliced: the
    ``user_cache_secret`` member is cut out and the ``cache_salt`` value replaced, or the member appended, so
    every other byte the caller sent, its whitespace, key order and number spelling included, is forwarded as
    it is."""
    by_key = {member.key: member for member in members}
    secret = ""
    field = by_key.get(_cachesecret.FIELD)
    if field is not None:
        raw = text[field.value_start : field.value_end]
        if raw.startswith('"'):
            secret = json.loads(raw)
    secret = secret or client_secret
    if not secret:
        return text.encode()
    api_key = bearer_credential(headers.get("Authorization", ""))
    salt = cache_salt(secret, api_key)
    headers.pop(CACHE_PREFIX_HEADER, None)
    keyed = prefix_input(path, by_key, text)
    if keyed is not None:
        headers[CACHE_PREFIX_HEADER] = cache_prefix(secret, api_key, keyed)
    edits: list[tuple[int, int, str]] = []
    if field is not None:
        edits.append(_removal(members, members.index(field)))
    existing = by_key.get(_cachesecret.CACHE_SALT_FIELD)
    if existing is not None:
        edits.append((existing.value_start, existing.value_end, json.dumps(salt)))
    else:
        close = text.rindex("}")
        comma = "," if len(members) > (1 if field is not None else 0) else ""
        edits.append((close, close, f'{comma}"{_cachesecret.CACHE_SALT_FIELD}":{json.dumps(salt)}'))
    return _spliced(text, edits).encode()


def _removal(members: list[_cachesecret.Member], index: int) -> tuple[int, int, str]:
    """The span that cuts member ``index`` out of its object: the member and the comma that separates it from
    the next one, or from the previous one when it is last."""
    member = members[index]
    if index + 1 < len(members):
        return member.key_start, members[index + 1].key_start, ""
    if index > 0:
        return members[index - 1].value_end, member.value_end, ""
    return member.key_start, member.value_end, ""


def _spliced(text: str, edits: list[tuple[int, int, str]]) -> str:
    """``text`` with each ``(start, end, replacement)`` applied. The spans do not overlap, so applying them from
    the end keeps the earlier offsets valid."""
    for start, end, replacement in sorted(edits, reverse=True):
        text = text[:start] + replacement + text[end:]
    return text


def multipart_model(body: bytes, boundary: str) -> str:
    """The value of the one non-empty, non-file ``model`` field of a multipart upload. Raises ConfigurationError
    for a missing boundary, a malformed body, or a missing, repeated, empty or file ``model`` part."""
    if not boundary:
        raise ConfigurationError("multipart upload is missing its boundary")
    _check_multipart_size(len(body))
    header = f'Content-Type: multipart/form-data; boundary="{boundary}"\r\nMIME-Version: 1.0\r\n\r\n'.encode()
    message = email.parser.BytesParser(policy=email.policy.HTTP).parsebytes(header + body)
    if message.defects or not message.is_multipart():
        raise ConfigurationError("invalid multipart upload")
    models: list[str] = []
    for part in message.iter_parts():
        if part.defects:
            raise ConfigurationError("invalid multipart upload")
        if (
            part.get_content_disposition() != "form-data"
            or part.get_param("name", header="content-disposition") != "model"
        ):
            continue
        if part.get_filename() is not None:
            raise ConfigurationError("multipart upload must contain exactly one non-empty model field")
        payload = part.get_payload(decode=True)
        models.append(payload.decode("utf-8", errors="replace") if isinstance(payload, bytes) else "")
    if len(models) != 1 or not models[0].strip():
        raise ConfigurationError("multipart upload must contain exactly one non-empty model field")
    return models[0]


_T = TypeVar("_T", "ReplicaTransport", "AsyncReplicaTransport")


class Keyed(Protocol):
    """What a replica transport reads from its attested transport."""

    def current_verification(self) -> VerificationReport | None: ...

    def last_verification_attempt(self) -> VerificationAttempt: ...

    def ensure_verified(self, *, timeout: TimeoutTypes | UseClientDefault = ...) -> VerificationReport: ...

    def reverify(self, *, timeout: TimeoutTypes | UseClientDefault = ...) -> VerificationReport: ...


class AsyncKeyed(Protocol):
    def current_verification(self) -> VerificationReport | None: ...

    def last_verification_attempt(self) -> VerificationAttempt: ...

    async def ensure_verified(self) -> VerificationReport: ...

    async def reverify(self) -> VerificationReport: ...


class ReplicaTransport:
    """One replica's verified transport and the models requested through it. ``chain`` can be retired: it then
    takes no new requests and closes once the responses in flight through it are done."""

    def __init__(self, keyed: Keyed, chain: httpx.BaseTransport) -> None:
        self.keyed = keyed
        self.chain = RetiringTransport(chain)
        self.models: set[str] = set()

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        self.models.add(request.headers.get(MODEL_HEADER, ""))
        return self.chain.handle_request(request)


class AsyncReplicaTransport:
    def __init__(self, keyed: AsyncKeyed, chain: httpx.AsyncBaseTransport) -> None:
        self.keyed = keyed
        self.chain = AsyncRetiringTransport(chain)
        self.models: set[str] = set()

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.models.add(request.headers.get(MODEL_HEADER, ""))
        return await self.chain.handle_async_request(request)


class _Shared(Generic[_T]):
    """What the synchronous and asynchronous gateway transports have in common: the policy, the replica
    transports built so far, and the hosts the gateway rerouted each cache prefix to.

    Replica transports are retained while the catalog lists their host.
    Each time the catalog changes, the transports of hosts it no longer
    lists are evicted: they take no new requests and close once their
    responses in flight are done. A host that a seal redirect named but the
    catalog does not list keeps its transport until the catalog next
    changes. A request routed from the previous catalog that reaches an
    evicted transport is refused as retired, and is routed by the current
    catalog when it is sent again.
    """

    def __init__(
        self,
        *,
        base_url: str,
        model_pins: Mapping[str, ModelPin] | None,
        policy: Policy | None,
        verification_check: VerificationCheck | None,
        on_verification_attempt: OnVerificationAttempt | None,
        user_cache_secret: str | None,
        timeout: TimeoutTypes,
    ) -> None:
        self.policy = _Policy(model_pins, policy)
        self.base_url = base_url
        self.check = verification_check
        self.on_verification_attempt = on_verification_attempt
        self.secret = _cachesecret.resolve(user_cache_secret)
        self.timeout = timeout
        self.lock = threading.Lock()
        self.enclaves: dict[_Replica, _T] = {}
        self.rerouted: dict[str, str] = {}
        self.retained_for: Catalog | None = None

    def evict(self, catalog: Catalog) -> list[_T]:
        """The replica transports of hosts that ``catalog`` no longer lists, removed from the retained ones when
        the catalog differs from the one they were last retained for; the caller retires them."""
        with self.lock:
            if catalog is self.retained_for or catalog == self.retained_for:
                return []
            self.retained_for = catalog
            listed = {host for entry in catalog.values() for host in entry.hosts}
            evicted = [replica for replica in self.enclaves if replica.host not in listed]
            return [self.enclaves.pop(replica) for replica in evicted]

    def enclave_for(self, replica: _Replica, *, asynchronous: bool) -> Enclave:
        """The enclave of ``replica``, whose attestation the gateway relays under its own URL."""
        base_url = self.base_url

        def relayed(host: str, nonce: bytes, timeout: TimeoutTypes, deadline: float | None) -> bytes:
            return fetch_document_at(relay_document_url(base_url, host, nonce), timeout=timeout, deadline=deadline)

        async def relayed_async(host: str, nonce: bytes, timeout: TimeoutTypes, deadline: float | None) -> bytes:
            url = relay_document_url(base_url, host, nonce)
            return await fetch_document_at_async(url, timeout=timeout, deadline=deadline)

        return Enclave(
            replica.host,
            replica.pin(),
            verifier=self.policy.verifier_for(replica),
            verification_check=self.check,
            on_verification_attempt=self.on_verification_attempt,
            fetch_document=None if asynchronous else relayed,
            fetch_document_async=relayed_async if asynchronous else None,
        )

    def rerouted_host(self, prefix: str) -> str:
        with self.lock:
            return self.rerouted.get(prefix, "")

    def remember(self, prefix: str, host: str) -> None:
        if not prefix:
            return
        with self.lock:
            if len(self.rerouted) >= MAX_REROUTED:
                self.rerouted = {}
            self.rerouted[prefix] = host

    def resolve(self, model: str, catalog: Catalog) -> tuple[tuple[str, ...], _Replica]:
        return self.policy.resolve(model, catalog)

    def models_of(self, catalog: Catalog) -> list[str]:
        models: list[str] = []
        for model in catalog:
            try:
                self.policy.resolve(model, catalog)
            except TinfoilError:
                continue
            models.append(model)
        return sorted(models)

    def replicas(self) -> list[ReplicaVerification]:
        """One entry for each retained replica that has been tried, failed replicas included, holding its current
        verification and its last attempt. It reads each replica's state after releasing the lock, which guards
        only the table."""
        with self.lock:
            entries = list(self.enclaves.items())
        results: list[ReplicaVerification] = []
        for replica, transport in entries:
            # Read the current verification first: an attempt that completes in between then shows as the last
            # attempt, which can only be newer than the current one.
            current = transport.keyed.current_verification()
            attempt = transport.keyed.last_verification_attempt()
            if attempt != NO_ATTEMPT:
                results.append(
                    ReplicaVerification(
                        host=replica.host,
                        models=tuple(sorted(transport.models)),
                        reference=replica.ref,
                        pinned_model=replica.model,
                        current=current,
                        last_attempt=attempt,
                    )
                )
        results.sort(key=lambda r: (r.host, r.reference, r.pinned_model))
        return results


def replica_chain(keyed: httpx.BaseTransport, host: str, base_url: str) -> httpx.BaseTransport:
    """What a replica's requests go through around ``keyed``, from the inside out: the proxy header, then one
    replay after a key rejection."""
    return Replay(with_enclave_url(keyed, host, base_url), buffer_bodies=True)


def replica_chain_async(keyed: httpx.AsyncBaseTransport, host: str, base_url: str) -> httpx.AsyncBaseTransport:
    return AsyncReplay(with_enclave_url_async(keyed, host, base_url), buffer_bodies=True)


def _sealed(request: httpx.Request, host: str) -> httpx.Request:
    headers = request.headers.copy()
    headers[SEAL_HEADER] = host
    return httpx.Request(
        request.method, request.url, headers=headers, stream=request.stream, extensions=request.extensions
    )


def _prepared_request(request: httpx.Request, prepared: Prepared) -> httpx.Request:
    if prepared.body is None:
        return httpx.Request(
            request.method, request.url, headers=prepared.headers, stream=request.stream, extensions=request.extensions
        )
    headers = prepared.headers
    headers.pop("Transfer-Encoding", None)
    headers["Content-Length"] = str(len(prepared.body))
    return httpx.Request(
        request.method, request.url, headers=headers, content=prepared.body, extensions=request.extensions
    )


def _reroute_failure(err: TinfoilError, host: str) -> TinfoilError:
    failure = type(err)(f"following gateway route to enclave {host}: {err.message}")
    failure.__cause__ = err
    return failure


class _CatalogCache:
    """Fetches the catalog on first use and refreshes it on use once ``CATALOG_REFRESH_INTERVAL`` has passed.
    Concurrent callers share one fetch. Until a fetch succeeds, callers wait for it and a failure is retried on
    the next use. After that, callers never wait: a stale catalog is returned while a refresh runs in the
    background, and a failed refresh keeps it for another interval. ``close`` starts no further fetch: an empty
    cache raises ConfigurationError instead of fetching, a refresh in flight finishes on its own with its result
    dropped, and a first fetch in flight leaves its waiters with the same ConfigurationError."""

    def __init__(self, fetch: Callable[[TimeoutTypes], Catalog]) -> None:
        self._fetch = fetch
        self._lock = threading.Lock()
        self._catalog: Catalog | None = None
        self._refresh_at = 0.0
        self._inflight: threading.Event | None = None
        self._error: BaseException | None = None
        self._closed = False

    def close(self) -> None:
        with self._lock:
            self._closed = True

    def get(self, timeout: TimeoutTypes) -> Catalog:
        with self._lock:
            if self._catalog is not None:
                if time.monotonic() >= self._refresh_at and self._inflight is None and not self._closed:
                    # Only this caller starts the refresh; moving the next refresh ahead now keeps later callers
                    # from starting another before this one finishes.
                    self._refresh_at = time.monotonic() + CATALOG_REFRESH_INTERVAL
                    self._inflight = threading.Event()
                    threading.Thread(target=self._load, args=(timeout, self._inflight), daemon=True).start()
                return self._catalog
            inflight = self._inflight
            owner = inflight is None
            if inflight is None:
                if self._closed:
                    raise ConfigurationError(CLIENT_CLOSED)
                inflight = self._inflight = threading.Event()
        if owner:
            self._load(timeout, inflight)
        else:
            inflight.wait()
        loaded, error, closed = self._loaded()
        if loaded is not None:
            return loaded
        if closed or error is None:
            # Close dropped the result of the fetch that this caller waited for.
            raise ConfigurationError(CLIENT_CLOSED)
        raise error

    def _loaded(self) -> tuple[Catalog | None, BaseException | None, bool]:
        with self._lock:
            return self._catalog, self._error, self._closed

    def _load(self, timeout: TimeoutTypes, inflight: threading.Event) -> None:
        try:
            catalog = self._fetch(timeout)
        except BaseException as err:
            with self._lock:
                self._error = err
                if self._catalog is not None:
                    self._refresh_at = time.monotonic() + CATALOG_REFRESH_INTERVAL
                self._inflight = None
            inflight.set()
            return
        with self._lock:
            if not self._closed:
                self._catalog = catalog
                self._error = None
                self._refresh_at = time.monotonic() + CATALOG_REFRESH_INTERVAL
            self._inflight = None
        inflight.set()


class GatewayTransport(httpx.BaseTransport):
    """Seals each request to a verified replica of the model it names. Cache prefixes keep conversations on the
    same replica across requests."""

    def __init__(
        self,
        *,
        base_url: str,
        catalog: Callable[[], Catalog] | None = None,
        model_pins: Mapping[str, ModelPin] | None = None,
        policy: Policy | None = None,
        verification_check: VerificationCheck | None = None,
        on_verification_attempt: OnVerificationAttempt | None = None,
        user_cache_secret: str | None = None,
        timeout: TimeoutTypes = DEFAULT_HTTP_TIMEOUT,
        _build: Callable[[_Replica], ReplicaTransport] | None = None,
    ) -> None:
        self._build = _build
        self._shared: _Shared[ReplicaTransport] = _Shared(
            base_url=base_url,
            model_pins=model_pins,
            policy=policy,
            verification_check=verification_check,
            on_verification_attempt=on_verification_attempt,
            user_cache_secret=user_cache_secret,
            timeout=timeout,
        )
        self._supplied = catalog
        self._cache = _CatalogCache(lambda timeout: fetch_catalog_at(base_url, timeout=timeout))
        self._closed = False

    @property
    def secret(self) -> str:
        return self._shared.secret

    @property
    def timeout(self) -> TimeoutTypes:
        return self._shared.timeout

    def catalog(self, timeout: TimeoutTypes | UseClientDefault = USE_CLIENT_DEFAULT) -> Catalog:
        """The current catalog. Reading it evicts the replica transports of hosts a changed catalog no longer
        lists."""
        if self._supplied is not None:
            catalog = self._supplied()
        else:
            catalog = self._cache.get(self._shared.timeout if isinstance(timeout, UseClientDefault) else timeout)
        for transport in self._shared.evict(catalog):
            transport.chain.retire()
        return catalog

    def models(self, *, timeout: TimeoutTypes | UseClientDefault = USE_CLIENT_DEFAULT) -> list[str]:
        """The catalog's models that the policy serves, sorted, without verifying replicas. A failed catalog
        refresh does not fail it; only the first fetch can."""
        self._check_open()
        return self._shared.models_of(self.catalog(timeout))

    def ensure_verified(
        self, model: str, *, timeout: TimeoutTypes | UseClientDefault = USE_CLIENT_DEFAULT
    ) -> VerificationReport:
        """The report of a valid verification of a replica serving ``model``. Replicas are tried in a fixed order
        for the model, so repeated calls verify the same replica while it stays valid."""
        return self._verify_model(model, timeout, force=False)

    def reverify(
        self, model: str, *, timeout: TimeoutTypes | UseClientDefault = USE_CLIENT_DEFAULT
    ) -> VerificationReport:
        """Verifies again the replica that ``ensure_verified`` would return for ``model``. It tries replicas in
        ``ensure_verified``'s order, verifying each again, and stops at the first that passes, or that fails but
        keeps a valid verification, which requests for ``model`` still use. A replica whose verification the
        failure discarded, or that had none, is passed over as ``ensure_verified`` passes it over."""
        return self._verify_model(model, timeout, force=True)

    def replicas(self) -> list[ReplicaVerification]:
        """An entry for each retained replica tried so far, failed replicas included, without I/O."""
        return self._shared.replicas()

    def _verify_model(self, model: str, timeout: TimeoutTypes | UseClientDefault, *, force: bool) -> VerificationReport:
        self._check_open()
        hosts, replica = self._shared.resolve(model, self.catalog(timeout))
        failure: TinfoilError | None = None
        for host in rank(hosts, model, ""):
            transport: ReplicaTransport | None = None
            try:
                transport = self._transport(replace(replica, host=host))
                if force:
                    return transport.keyed.reverify(timeout=timeout)
                return transport.keyed.ensure_verified(timeout=timeout)
            except TinfoilError as err:
                # A failure that keeps a valid verification leaves requests for the model on this replica, so it
                # is the outcome to report.
                if force and transport is not None and transport.keyed.current_verification() is not None:
                    raise
                failure = err
        assert failure is not None
        raise failure

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        self._check_open()
        # Each replica's transport makes the same check; making it here refuses a request before the catalog is
        # read or a replica verified.
        check_ehbp(request)
        content = _buffered(request)
        prepared = prepare(request.method, request.url.path, request.headers, content, self._shared.secret)
        request = _prepared_request(request, prepared)
        model = request.headers.get(MODEL_HEADER, "")
        hosts, replica = self._shared.resolve(model, self.catalog())
        can_replay = replayable(request)
        prefix = request.headers.get(CACHE_PREFIX_HEADER, "")
        transport: ReplicaTransport | None = None
        failure: TinfoilError | None = None
        for host in rank(hosts, prefix, self._shared.rerouted_host(prefix)):
            replica = replace(replica, host=host)
            try:
                transport = self._verified(replica, USE_CLIENT_DEFAULT)[0]
                break
            except TinfoilError as err:
                failure = err
        if transport is None:
            assert failure is not None
            raise failure
        redirects = 0
        while True:
            response = transport.handle_request(_sealed(request, replica.host))
            routed = response.headers.get(SEAL_HEADER, "")
            if response.status_code != 412 or not routed or routed == replica.host or not can_replay:
                return response
            response.close()
            if redirects == MAX_SEAL_REDIRECTS:
                raise NetworkError(
                    f"gateway kept routing away from the enclave the request was sealed to (last: {routed})"
                )
            redirects += 1
            replica = replace(replica, host=routed)
            try:
                transport = self._verified(replica, USE_CLIENT_DEFAULT)[0]
            except TinfoilError as err:
                raise _reroute_failure(err, routed) from err
            self._shared.remember(prefix, routed)

    def close(self) -> None:
        with self._shared.lock:
            self._closed = True
            transports = list(self._shared.enclaves.values())
            self._shared.enclaves = {}
        self._cache.close()
        for transport in transports:
            transport.chain.close()

    def _check_open(self) -> None:
        if self._closed:
            raise ConfigurationError(CLIENT_CLOSED)

    def _transport(self, replica: _Replica) -> ReplicaTransport:
        with self._shared.lock:
            transport = self._shared.enclaves.get(replica)
            if transport is not None:
                return transport
            self._check_open()
            transport = self._shared.enclaves[replica] = (
                self._build(replica) if self._build is not None else self._new_transport(replica)
            )
            return transport

    def _new_transport(self, replica: _Replica) -> ReplicaTransport:
        enclave = self._shared.enclave_for(replica, asynchronous=False)
        keyed = AttestedTransport(enclave, EHBPMode(), timeout=self._shared.timeout)
        return ReplicaTransport(keyed, replica_chain(keyed, replica.host, self._shared.base_url))

    def _verified(
        self, replica: _Replica, timeout: TimeoutTypes | UseClientDefault
    ) -> tuple[ReplicaTransport, VerificationReport]:
        """``replica``'s transport once its replica verifies, so a caller can fall over to another replica before
        sealing anything to it."""
        transport = self._transport(replica)
        return transport, transport.keyed.ensure_verified(timeout=timeout)


class _AsyncCatalogCache:
    """``_CatalogCache`` on the event loop. ``close`` also cancels a fetch in flight at its next await, which
    ends its task cancelled and its waiters with the closed client's ConfigurationError; one past its last await
    finishes, and its result is dropped."""

    def __init__(self, fetch: Callable[[TimeoutTypes], Awaitable[Catalog]]) -> None:
        self._fetch = fetch
        self._catalog: Catalog | None = None
        self._refresh_at = 0.0
        self._inflight: asyncio.Task[None] | None = None
        self._error: BaseException | None = None
        self._closed = False

    async def get(self, timeout: TimeoutTypes) -> Catalog:
        if self._catalog is not None:
            if time.monotonic() >= self._refresh_at and self._inflight is None and not self._closed:
                self._refresh_at = time.monotonic() + CATALOG_REFRESH_INTERVAL
                self._start(timeout)
            return self._catalog
        if self._inflight is None:
            if self._closed:
                raise ConfigurationError(CLIENT_CLOSED)
            self._start(timeout)
        inflight = self._inflight
        assert inflight is not None
        try:
            # The fetch runs in its own task, so this caller's cancellation ends only its wait.
            await asyncio.shield(inflight)
        except asyncio.CancelledError:
            if inflight.cancelled() and self._closed and not _cancelling():
                # The wait ended because close cancelled the fetch, not because this caller was cancelled.
                raise ConfigurationError(CLIENT_CLOSED) from None
            raise
        loaded, error, closed = self._loaded()
        if loaded is not None:
            return loaded
        if closed or error is None:
            raise ConfigurationError(CLIENT_CLOSED)
        raise error

    def _loaded(self) -> tuple[Catalog | None, BaseException | None, bool]:
        return self._catalog, self._error, self._closed

    def _start(self, timeout: TimeoutTypes) -> None:
        task = asyncio.create_task(self._load(timeout))
        self._inflight = task
        task.add_done_callback(self._done)

    def _done(self, task: asyncio.Task[None]) -> None:
        if self._inflight is task:
            self._inflight = None
        if not task.cancelled():
            task.exception()

    async def _load(self, timeout: TimeoutTypes) -> None:
        try:
            catalog = await self._fetch(timeout)
        except Exception as err:
            self._error = err
            if self._catalog is not None:
                self._refresh_at = time.monotonic() + CATALOG_REFRESH_INTERVAL
            return
        if self._closed:
            return
        self._catalog = catalog
        self._error = None
        self._refresh_at = time.monotonic() + CATALOG_REFRESH_INTERVAL

    def close(self) -> None:
        self._closed = True
        if self._inflight is not None:
            self._inflight.cancel()


class AsyncGatewayTransport(httpx.AsyncBaseTransport):
    """``GatewayTransport`` for ``httpx.AsyncClient``."""

    def __init__(
        self,
        *,
        base_url: str,
        catalog: Callable[[], Catalog] | None = None,
        model_pins: Mapping[str, ModelPin] | None = None,
        policy: Policy | None = None,
        verification_check: VerificationCheck | None = None,
        on_verification_attempt: OnVerificationAttempt | None = None,
        user_cache_secret: str | None = None,
        timeout: TimeoutTypes = DEFAULT_HTTP_TIMEOUT,
        _build: Callable[[_Replica], AsyncReplicaTransport] | None = None,
    ) -> None:
        self._build = _build
        self._shared: _Shared[AsyncReplicaTransport] = _Shared(
            base_url=base_url,
            model_pins=model_pins,
            policy=policy,
            verification_check=verification_check,
            on_verification_attempt=on_verification_attempt,
            user_cache_secret=user_cache_secret,
            timeout=timeout,
        )
        self._supplied = catalog
        self._cache = _AsyncCatalogCache(lambda timeout: fetch_catalog_at_async(base_url, timeout=timeout))
        self._closed = False

    @property
    def secret(self) -> str:
        return self._shared.secret

    @property
    def timeout(self) -> TimeoutTypes:
        return self._shared.timeout

    async def catalog(self) -> Catalog:
        if self._supplied is not None:
            catalog = self._supplied()
        else:
            catalog = await self._cache.get(self._shared.timeout)
        for transport in self._shared.evict(catalog):
            await transport.chain.retire()
        return catalog

    async def models(self) -> list[str]:
        """The catalog's models that the policy serves, sorted, without verifying replicas."""
        self._check_open()
        return self._shared.models_of(await self.catalog())

    async def ensure_verified(self, model: str) -> VerificationReport:
        """The report of a valid verification of a replica serving ``model``."""
        return await self._verify_model(model, force=False)

    async def reverify(self, model: str) -> VerificationReport:
        """Verifies again the replica that ``ensure_verified`` would return for ``model``, as for
        ``GatewayTransport.reverify``."""
        return await self._verify_model(model, force=True)

    def replicas(self) -> list[ReplicaVerification]:
        return self._shared.replicas()

    async def _verify_model(self, model: str, *, force: bool) -> VerificationReport:
        self._check_open()
        hosts, replica = self._shared.resolve(model, await self.catalog())
        failure: TinfoilError | None = None
        for host in rank(hosts, model, ""):
            transport: AsyncReplicaTransport | None = None
            try:
                transport = self._transport(replace(replica, host=host))
                if force:
                    return await transport.keyed.reverify()
                return await transport.keyed.ensure_verified()
            except TinfoilError as err:
                if force and transport is not None and transport.keyed.current_verification() is not None:
                    raise
                failure = err
        assert failure is not None
        raise failure

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self._check_open()
        check_ehbp(request)
        content = await _buffered_async(request)
        prepared = prepare(request.method, request.url.path, request.headers, content, self._shared.secret)
        request = _prepared_request(request, prepared)
        model = request.headers.get(MODEL_HEADER, "")
        hosts, replica = self._shared.resolve(model, await self.catalog())
        can_replay = replayable(request)
        prefix = request.headers.get(CACHE_PREFIX_HEADER, "")
        transport: AsyncReplicaTransport | None = None
        failure: TinfoilError | None = None
        for host in rank(hosts, prefix, self._shared.rerouted_host(prefix)):
            replica = replace(replica, host=host)
            try:
                transport = (await self._verified(replica))[0]
                break
            except TinfoilError as err:
                failure = err
        if transport is None:
            assert failure is not None
            raise failure
        redirects = 0
        while True:
            response = await transport.handle_async_request(_sealed(request, replica.host))
            routed = response.headers.get(SEAL_HEADER, "")
            if response.status_code != 412 or not routed or routed == replica.host or not can_replay:
                return response
            await response.aclose()
            if redirects == MAX_SEAL_REDIRECTS:
                raise NetworkError(
                    f"gateway kept routing away from the enclave the request was sealed to (last: {routed})"
                )
            redirects += 1
            replica = replace(replica, host=routed)
            try:
                transport = (await self._verified(replica))[0]
            except TinfoilError as err:
                raise _reroute_failure(err, routed) from err
            self._shared.remember(prefix, routed)

    async def aclose(self) -> None:
        self._closed = True
        self._cache.close()
        transports = list(self._shared.enclaves.values())
        self._shared.enclaves = {}
        for transport in transports:
            await transport.chain.aclose()

    def _check_open(self) -> None:
        if self._closed:
            raise ConfigurationError(CLIENT_CLOSED)

    def _transport(self, replica: _Replica) -> AsyncReplicaTransport:
        transport = self._shared.enclaves.get(replica)
        if transport is not None:
            return transport
        self._check_open()
        transport = self._shared.enclaves[replica] = (
            self._build(replica) if self._build is not None else self._new_transport(replica)
        )
        return transport

    def _new_transport(self, replica: _Replica) -> AsyncReplicaTransport:
        enclave = self._shared.enclave_for(replica, asynchronous=True)
        keyed = AsyncAttestedTransport(enclave, AsyncEHBPMode(), timeout=self._shared.timeout)
        return AsyncReplicaTransport(keyed, replica_chain_async(keyed, replica.host, self._shared.base_url))

    async def _verified(self, replica: _Replica) -> tuple[AsyncReplicaTransport, VerificationReport]:
        transport = self._transport(replica)
        return transport, await transport.keyed.ensure_verified()


def _buffered(request: httpx.Request) -> bytes | None:
    """The body of a POST with a JSON or multipart content type, read into memory so it can be routed and
    replayed; None for any other request, whose body is forwarded as it is. A multipart upload is read only up
    to ``MAX_MULTIPART_BODY_SIZE``: one that declares a larger length is refused before any of it is read, and
    one that streams past the limit is refused at the byte that crosses it."""
    if request.method.upper() != "POST":
        return None
    media_type, _ = _media_type(request.headers.get("Content-Type", ""))
    if media_type not in ("application/json", "multipart/form-data"):
        return None
    if media_type == "multipart/form-data":
        if request.headers.get(MODEL_HEADER, ""):
            # Explicit routing keeps uploads streaming.
            return None
        _check_declared_length(request)
        if not replayable(request):
            assert isinstance(request.stream, httpx.SyncByteStream)
            body = bytearray()
            for chunk in request.stream:
                body += chunk
                _check_multipart_size(len(body))
            request.stream = httpx.ByteStream(bytes(body))
    request.read()
    if media_type == "multipart/form-data":
        _check_multipart_size(len(request.content))
    return request.content


async def _buffered_async(request: httpx.Request) -> bytes | None:
    if request.method.upper() != "POST":
        return None
    media_type, _ = _media_type(request.headers.get("Content-Type", ""))
    if media_type not in ("application/json", "multipart/form-data"):
        return None
    if media_type == "multipart/form-data":
        if request.headers.get(MODEL_HEADER, ""):
            return None
        _check_declared_length(request)
        if not replayable(request):
            assert isinstance(request.stream, httpx.AsyncByteStream)
            body = bytearray()
            async for chunk in request.stream:
                body += chunk
                _check_multipart_size(len(body))
            request.stream = httpx.ByteStream(bytes(body))
    await request.aread()
    if media_type == "multipart/form-data":
        _check_multipart_size(len(request.content))
    return request.content


def _check_declared_length(request: httpx.Request) -> None:
    """Refuses a multipart upload whose ``Content-Length`` is over the limit before reading any of it."""
    declared = request.headers.get("Content-Length", "")
    if declared.isdigit():
        _check_multipart_size(int(declared))


def _check_multipart_size(size: int) -> None:
    if size > MAX_MULTIPART_BODY_SIZE:
        raise ConfigurationError(f"multipart upload exceeds {MAX_MULTIPART_BODY_SIZE} bytes")


__all__ = [
    "CACHE_PREFIX_HEADER",
    "DEFAULT_GATEWAY_URL",
    "MODEL_HEADER",
    "SEAL_HEADER",
    "AsyncGatewayTransport",
    "Catalog",
    "CatalogEntry",
    "GatewayTransport",
    "ModelPin",
    "ReplicaVerification",
    "bearer_credential",
    "cache_prefix",
    "cache_salt",
    "fetch_catalog",
    "fetch_catalog_async",
    "multipart_model",
    "parse_catalog",
    "prefix_input",
    "prepare",
    "rank",
    "scope_cache",
]

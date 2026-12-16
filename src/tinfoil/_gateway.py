"""Requests through Tinfoil's inference gateway, each sealed to a verified replica of the model it names.

The gateway is an HTTP origin that authenticates the API key, selects a
replica and copies bytes. It is not attested and holds no HPKE key, so the
routing inputs travel in plaintext headers: ``X-Tinfoil-Model`` names the
model, ``X-Tinfoil-Cache-Hints`` carries keyed tokens of the fields that make
requests share a prompt prefix, so that the gateway can keep a conversation on
one replica, and ``X-Tinfoil-Seal`` names the enclave the body was sealed to.
A ``412`` naming another enclave is a seal redirect: the named host is verified
and the request re-sealed to it.

The client remembers one replica for each model and hints value. The gateway
selects the replica of a request that the client remembers none for: the client
asks it for one, and the answer carries the replica's attestation document, which
the client verifies under its own policy before it seals anything. An answer
with an error status is the gateway's refusal to select a replica: it answers
the request itself, and is returned as the request's response. The gateway
names a replica by a label, which stands where a catalog's host stands and is
never resolved or connected to. With a caller-supplied catalog the client takes
a host of the model's entry instead, and the gateway is never asked.
"""

from __future__ import annotations

import email.message
import email.parser
import email.policy
import hashlib
import hmac
import json
import secrets
import sys
import threading
import warnings
from collections import OrderedDict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Generic, Protocol, TypeVar
from urllib.parse import quote

import httpx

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
    configuration_error,
    network_error,
)
from tinfoil._fetch import (
    FETCH_TIMEOUT,
    MAX_DOCUMENT_BYTES,
    fetch_document_at,
    fetch_document_at_async,
    get_bounded,
    get_bounded_answer,
    get_bounded_answer_async,
    get_bounded_async,
    is_authority,
    relay_document_url,
)
from tinfoil._sdkinfo import attestation_headers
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
)
from tinfoil._types import (
    DEFAULT_HTTP_TIMEOUT,
    OnVerificationAttempt,
    TimeoutTypes,
    VerificationAttempt,
    VerificationCheck,
)
from tinfoil.verifier import NONCE_SIZE, Pin, Policy, VerificationReport, Verifier, parse_reference, random_nonce

DEFAULT_GATEWAY_URL = "https://inference-gateway.tinfoil.sh/"
"""Tinfoil's gateway, the URL that a gateway client uses when none is given: its origin, not the API path."""
CATALOG_PATH = "/catalog"
CATALOG_FETCH_TIMEOUT = 10.0
MAX_CATALOG_BYTES = 2 << 20
REPLICA_ATTESTATION_PATH = "replica-attestation"
"""The path, under the gateway's URL, that answers with a replica for a request and the replica's document."""
MODELS_PATH = "/models"
"""Ends the path of a request for the model list."""
TRUSTED_REPO_OWNER = "tinfoilsh/"
TRUSTED_PROJECT_NAMESPACE = "tinfoil-inference/"
"""The config registry namespace of Tinfoil's model enclaves, which the client trusts without a pin."""

MODEL_HEADER = "X-Tinfoil-Model"
CACHE_HINTS_HEADER = "X-Tinfoil-Cache-Hints"
SEAL_HEADER = "X-Tinfoil-Seal"
PROJECT_HEADER = "X-Tinfoil-Project"
REPO_HEADER = "X-Tinfoil-Repo"
"""The response headers that name what the replica of a replica attestation answer is verified against."""
MAX_SEAL_REDIRECTS = 3
MAX_REMEMBERED = 1024
"""How many requests a transport remembers the replica of, each by its model and its cache hints."""
MAX_REPLICAS = 256
"""How many replicas a transport keeps verification state and connections for, whichever requests they serve."""
MAX_PICK_ATTEMPTS = 3
"""How many replicas a request asks the gateway for while each one fails verification."""
MAX_MULTIPART_BODY_SIZE = 64 << 20

HINTS_INFO = b"tinfoil/client-cache-hints/v1"
HINTS_VERSION = "v=1"
HINTS_SIZE_MEMBER = "; n="
"""Leads the size of the body, the last member of the cache hints."""
HINT_TOKEN_BYTES = 16
HINT_FIELD_BYTES = 1024
"""The cache hints of a request tell a gateway which requests share a prompt prefix without telling it what they
say: a token for the cache partition, one for the ``prompt_cache_key``, one each for the tools, the system message
and the first user message within ``HINT_FIELD_BYTES`` of its own, and one for the whole first user message. Each
is a keyed hash under a key that is derived from the root secret."""
SYSTEM_ROLES = ("system", "developer")
"""Clients use either role for the system prompt."""
PROMPT_CACHE_KEY_FIELD = "prompt_cache_key"
CHAT_COMPLETIONS_PATH = "/chat/completions"
COMPLETIONS_PATH = "/completions"
RESPONSES_PATH = "/responses"
LENGTH_PREFIX_BYTES = 4

# The transports a request for the model list goes out over when set; tests point them at a mock. None selects
# httpx's own.
_MODELS_TRANSPORT: httpx.BaseTransport | None = None
_ASYNC_MODELS_TRANSPORT: httpx.AsyncBaseTransport | None = None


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
    """The replica's host in a caller-supplied catalog, or the label that the gateway names it by."""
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


@dataclass(frozen=True, slots=True)
class _Number:
    """A JSON number as the body writes it, so that a token does not depend on how a language prints a float."""

    token: str


def _length_prefixed(content: bytes) -> bytes:
    """``content`` behind its length as a big-endian 32-bit integer."""
    return len(content).to_bytes(LENGTH_PREFIX_BYTES, "big") + content


def cache_hints(root: str, path: str, members: Mapping[str, _cachesecret.Member], text: str, size: int) -> str:
    """The cache hints of a request to ``path`` under the root secret ``root``. ``members`` are the top-level
    members of the body ``text``, which the caller gave as ``size`` bytes. A token is left out when the body has
    nothing for it: a member that is absent, null or nested deeper than the decoder reads is missing."""
    key = _cachesecret.derive(root, HINTS_INFO)

    def value(name: str) -> object:
        member = members.get(name)
        if member is None:
            return None
        try:
            return json.loads(text[member.value_start : member.value_end], parse_int=_Number, parse_float=_Number)
        except RecursionError:
            return None

    def token(name: str, keyed: bytes) -> str:
        digest = hmac.new(key, name.encode() + b"\x00" + keyed, hashlib.sha256).digest()
        return f"; {name}={digest[:HINT_TOKEN_BYTES].hex()}"

    prompt_cache_key = value(PROMPT_CACHE_KEY_FIELD)
    system: object = None
    user: object = None
    if path.endswith(CHAT_COMPLETIONS_PATH):
        messages = value("messages")
        if isinstance(messages, list):
            system = _first_content(messages, SYSTEM_ROLES)
            user = _first_content(messages, ("user",))
    elif path.endswith(COMPLETIONS_PATH):
        user = value("prompt")
    elif path.endswith(RESPONSES_PATH):
        system = value("instructions")
        given = value("input")
        if isinstance(given, str):
            user = given
        elif isinstance(given, list):
            user = _first_content(given, ("user",))
            if system is None:
                system = _first_content(given, SYSTEM_ROLES)
    fields = (
        ("k", _cachesecret.utf8(prompt_cache_key) if isinstance(prompt_cache_key, str) else b""),
        ("t", _flattened(value("tools"), HINT_FIELD_BYTES)),
        ("s", _flattened(system, HINT_FIELD_BYTES)),
        ("u", _flattened(user, HINT_FIELD_BYTES)),
        ("c", _flattened(user, sys.maxsize)),
    )
    tokens = "".join(token(name, keyed) for name, keyed in fields if keyed)
    return f"{HINTS_VERSION}{token('p', b'')}{tokens}{HINTS_SIZE_MEMBER}{size}"


def _first_content(messages: list[object], roles: tuple[str, ...]) -> object:
    """The content of the first message whose role is one of ``roles``, or None."""
    for message in messages:
        if isinstance(message, dict) and message.get("role") in roles:
            return message.get("content")
    return None


def _flattened(value: object, room: int) -> bytes:
    """``value``, a decoded JSON value, rendered into at most ``room`` bytes that depend on nothing but the value:
    object members in the byte order of their names, and every name and scalar behind its length, so that no
    boundary can shift. A number is its token in the body, and a missing value renders as nothing. A frame is
    written only while more than its length's bytes remain, and its content is cut to the bytes that remain after
    its length, which is the length of the content kept: what lies past ``room`` changes nothing, so a prompt
    that grows keeps its token."""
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
            pending.append(_cachesecret.utf8(item))
        elif isinstance(item, _Number):
            pending.append(item.token.encode())
        elif isinstance(item, list):
            pending.extend(reversed(item))
        elif isinstance(item, dict):
            named = sorted(
                ((_cachesecret.utf8(name), member) for name, member in item.items()), key=lambda pair: pair[0]
            )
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
    eligible JSON body writes the values derived from its root secret into it and sets the cache hints, ``secret``
    being the client-level secret. ``content`` is None when the body is not in memory, in which case nothing is
    read. Raises ConfigurationError for a body that must not be routed."""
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
            root, scoped = _cachesecret.scope(text, scanned, secret)
            if root:
                headers[CACHE_HINTS_HEADER] = cache_hints(root, path, members, text, len(content))
                body = scoped.encode()
    return Prepared(headers, body)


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

    def ensure_verified_with(
        self, document: bytes, nonce: bytes, *, timeout: TimeoutTypes | UseClientDefault = ...
    ) -> VerificationReport: ...

    def reverify(self, *, timeout: TimeoutTypes | UseClientDefault = ...) -> VerificationReport: ...


class AsyncKeyed(Protocol):
    def current_verification(self) -> VerificationReport | None: ...

    def last_verification_attempt(self) -> VerificationAttempt: ...

    async def ensure_verified(self) -> VerificationReport: ...

    async def ensure_verified_with(self, document: bytes, nonce: bytes) -> VerificationReport: ...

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


def memory_key(model: str, hints: str) -> tuple[str, str]:
    """What a replica is remembered under: a request's model and its cache hints cut before their last member,
    the size of the body, which grows with a conversation, and the model alone for a request without hints. No
    credential is part of it."""
    kept, cut, _ = hints.rpartition(HINTS_SIZE_MEMBER)
    return model, kept if cut else hints


def replica_attestation_url(gateway_url: str, nonce: bytes, exclude: Sequence[str]) -> str:
    """Where the gateway at ``gateway_url``, a checked URL, is asked for a replica: ``REPLICA_ATTESTATION_PATH``
    joined under its path, whether or not that ends with a slash, with ``nonce`` in lowercase hex and, when
    ``exclude`` is not empty, the excluded labels, each query-escaped and joined by commas. Raises ValueError for a
    nonce of the wrong size."""
    if len(nonce) != NONCE_SIZE:
        raise ValueError(f"nonce must be {NONCE_SIZE} bytes, got {len(nonce)}")
    url = f"{gateway_url.removesuffix('/')}/{REPLICA_ATTESTATION_PATH}?nonce={nonce.hex()}"
    if exclude:
        url += "&exclude=" + ",".join(quote(label, safe="") for label in exclude)
    return url


def _replica_request(
    gateway_url: str, model: str, authorization: str, hints: str, nonce: bytes, exclude: Sequence[str]
) -> tuple[str, dict[str, str]]:
    """The URL and the headers that ask the gateway for a replica for a request for ``model`` under the header
    ``authorization`` with the cache ``hints``: what the gateway routes a request by, and the SDK identity
    headers. Unlike a relayed attestation fetch it carries the credential, because the gateway selects among the
    replicas that serve the credential's owner. A request that names no model is a ConfigurationError: the gateway
    has no replica to select for it."""
    if not model.strip():
        raise ConfigurationError("request names no model")
    try:
        url = replica_attestation_url(gateway_url, nonce, exclude)
    except ValueError as err:
        raise configuration_error(err) from err
    headers = {**attestation_headers(), MODEL_HEADER: model}
    if authorization:
        headers["Authorization"] = authorization
    if hints:
        headers[CACHE_HINTS_HEADER] = hints
    return url, headers


def _named_replica(answer: httpx.Headers) -> tuple[str, CatalogEntry]:
    """The label of the replica that the gateway's ``answer`` names, and the entry to verify it against. A repeated
    ``SEAL_HEADER`` would name more than one replica for one document."""
    labels = answer.get_list(SEAL_HEADER)
    if len(labels) != 1:
        raise network_error(f"gateway named {len(labels)} replicas in {SEAL_HEADER}")
    label = labels[0]
    if not is_authority(label):
        raise network_error("gateway named a replica by an invalid label: want a host name")
    return label, CatalogEntry(repo=answer.get(REPO_HEADER, ""), hosts=(label,), project=answer.get(PROJECT_HEADER, ""))


def _selection(status: int, answer: httpx.Headers, body: bytes) -> tuple[str, CatalogEntry, bytes] | httpx.Response:
    """What the gateway's answer to a request for a replica holds: the replica's label, the entry to verify it
    against and its document, or, when the status is an error, the answer itself, with its status, headers and
    body. Such an answer is the gateway's refusal to select a replica."""
    if httpx.codes.is_error(status):
        return httpx.Response(status, headers=answer, stream=httpx.ByteStream(body))
    label, entry = _named_replica(answer)
    return label, entry, body


def _unselected(refusal: httpx.Response, model: str) -> TinfoilError:
    """The failure of a verification that no request started, when the gateway refused with ``refusal`` to select
    a replica of ``model``: a ConfigurationError for a model that it does not serve, which is the caller's to fix,
    and a NetworkError for any other refusal."""
    if refusal.status_code == httpx.codes.NOT_FOUND:
        return ConfigurationError(f'model "{model}" is not served by the gateway')
    return NetworkError(
        f'gateway refused to select a replica of model "{model}": {refusal.status_code} {refusal.reason_phrase}'
    )


def fetch_replica(
    gateway_url: str,
    model: str,
    authorization: str,
    hints: str,
    nonce: bytes,
    exclude: Sequence[str],
    *,
    timeout: TimeoutTypes = DEFAULT_HTTP_TIMEOUT,
) -> tuple[str, CatalogEntry, bytes] | httpx.Response:
    """Asks the gateway at ``gateway_url``, a checked URL, for a replica for a request for ``model`` under the
    header ``authorization`` with the cache ``hints``, leaving out the replicas labelled in ``exclude``, and returns the
    replica's label, the repository and project to verify it against, and its attestation document for ``nonce``.
    All of it is untrusted. The fetch has the bounds of an attestation fetch, except that it follows no redirect,
    since it carries the credential. An answer with a client or server error status, such as 404 for a model that
    the gateway does not serve, is the gateway's refusal to select a replica, and is returned as it is. Any other
    failure is a NetworkError, including a redirect and a missing, repeated or invalid label."""
    url, headers = _replica_request(gateway_url, model, authorization, hints, nonce, exclude)
    return _selection(
        *get_bounded_answer(
            url,
            timeout=timeout,
            deadline=None,
            overall=FETCH_TIMEOUT,
            max_bytes=MAX_DOCUMENT_BYTES,
            headers=headers,
            follow_redirects=False,
            refusals=True,
        )
    )


async def fetch_replica_async(
    gateway_url: str,
    model: str,
    authorization: str,
    hints: str,
    nonce: bytes,
    exclude: Sequence[str],
    *,
    timeout: TimeoutTypes = DEFAULT_HTTP_TIMEOUT,
) -> tuple[str, CatalogEntry, bytes] | httpx.Response:
    """``fetch_replica`` on the event loop."""
    url, headers = _replica_request(gateway_url, model, authorization, hints, nonce, exclude)
    return _selection(
        *await get_bounded_answer_async(
            url,
            timeout=timeout,
            deadline=None,
            overall=FETCH_TIMEOUT,
            max_bytes=MAX_DOCUMENT_BYTES,
            headers=headers,
            follow_redirects=False,
            refusals=True,
        )
    )


class _Shared(Generic[_T]):
    """What the synchronous and asynchronous gateway transports have in common: the policy, the replica
    transports built so far, and the replica that each request's model and cache hints are remembered with.

    With a caller-supplied catalog, replica transports are retained while
    the catalog lists their host.
    Each time the catalog changes, the transports of hosts it no longer
    lists are evicted: they take no new requests and close once their
    responses in flight are done. A host that a seal redirect named but the
    catalog does not list keeps its transport until the catalog next
    changes. A request routed from the previous catalog that reaches an
    evicted transport is refused as retired, and is routed by the current
    catalog when it is sent again.

    At most ``MAX_REPLICAS`` replica transports are retained, with or
    without a catalog, those of replicas that failed verification included:
    the transport that was used least recently is given up for a new one,
    as an evicted one is, and every remembered entry that names its replica
    is dropped with it.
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
        self.enclaves: OrderedDict[_Replica, _T] = OrderedDict()
        """The replica transports that are retained, from the one used least recently to the one used last."""
        self.memory: OrderedDict[tuple[str, str], _Replica] = OrderedDict()
        """The replica that is remembered for each ``memory_key``, from the entry used least recently to the one
        used last."""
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

    def retained(self, replica: _Replica, create: Callable[[_Replica], _T]) -> tuple[_T, list[_T]]:
        """``replica``'s transport, which ``create`` makes when none is retained, as the one used last, and the
        transports given up to retain it: at ``MAX_REPLICAS`` the replica that was used least recently is given
        up, with every remembered entry that names it. The caller retires them."""
        with self.lock:
            transport = self.enclaves.get(replica)
            if transport is not None:
                self.enclaves.move_to_end(replica)
                return transport, []
            transport = create(replica)
            given_up: list[_T] = []
            while len(self.enclaves) >= MAX_REPLICAS:
                unused, idle = self.enclaves.popitem(last=False)
                given_up.append(idle)
                for key in [key for key, known in self.memory.items() if known == unused]:
                    del self.memory[key]
            self.enclaves[replica] = transport
            return transport, given_up

    def enclave_for(self, replica: _Replica, *, asynchronous: bool) -> Enclave:
        """The enclave of ``replica``, whose attestation the gateway relays under its own URL, with the replica's
        host or label as the relay's ``enclave``."""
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

    def remembered(self, key: tuple[str, str]) -> _Replica | None:
        """The replica that is remembered for ``key``, which counts as a use of the entry."""
        with self.lock:
            if key in self.memory:
                self.memory.move_to_end(key)
            return self.memory.get(key)

    def remember(self, key: tuple[str, str], replica: _Replica) -> None:
        """Remembers ``replica`` for ``key``, in place of the replica that the key had. Past ``MAX_REMEMBERED``
        entries the one that was used least recently is given up."""
        with self.lock:
            self.memory[key] = replica
            self.memory.move_to_end(key)
            if len(self.memory) > MAX_REMEMBERED:
                self.memory.popitem(last=False)

    def forget(self, key: tuple[str, str], replica: _Replica) -> None:
        """Drops the entry of ``key`` while it names ``replica``."""
        with self.lock:
            if self.memory.get(key) == replica:
                del self.memory[key]

    def resolve(self, model: str, catalog: Catalog) -> tuple[tuple[str, ...], _Replica]:
        return self.policy.resolve(model, catalog)

    def named(self, model: str, label: str, entry: CatalogEntry) -> _Replica:
        """The replica key of the replica that the gateway named ``label`` for ``model``, verified under the
        policy that ``entry``, the gateway's answer, resolves to."""
        _, replica = self.policy.resolve(model, {model: entry})
        return replace(replica, host=label)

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


def _identified(request: httpx.Request) -> httpx.Request:
    """``request`` with the SDK's name and version, which every request to the gateway carries, in place of a
    caller's values."""
    headers = request.headers.copy()
    headers.update(attestation_headers())
    return httpx.Request(
        request.method, request.url, headers=headers, stream=request.stream, extensions=request.extensions
    )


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


def _in_turn(hosts: tuple[str, ...], remembered: _Replica | None) -> list[str]:
    """``hosts`` in a random order, so that the requests that no replica is remembered for spread over them,
    behind the host of ``remembered`` when it is one of them."""
    ordered = list(hosts)
    secrets.SystemRandom().shuffle(ordered)
    if remembered is not None and remembered.host in ordered:
        ordered.remove(remembered.host)
        ordered.insert(0, remembered.host)
    return ordered


def _reroute_failure(err: TinfoilError, host: str) -> TinfoilError:
    failure = type(err)(f"following gateway route to enclave {host}: {err.message}")
    failure.__cause__ = err
    return failure


def lists_models(request: httpx.Request) -> bool:
    """Whether ``request`` asks for the model list: a GET without a body whose path ends with ``MODELS_PATH``.
    Such a request names no model to select a replica of and has nothing to seal: the gateway answers it itself,
    as a router answers it on the router route. A GET to such a path that carries a body is handled as any other
    request, so that a body is never sent unsealed."""
    return request.method == "GET" and request.url.path.endswith(MODELS_PATH) and not _has_body(request)


def _has_body(request: httpx.Request) -> bool:
    """Whether ``request`` carries a body: anything but an empty body that is in memory. A body that streams is
    one, whatever it would yield."""
    return not replayable(request) or bool(request.read())


class GatewayTransport(httpx.BaseTransport):
    """Seals each request to a verified replica of the model it names. It remembers the replica of a request by
    the request's model and cache hints, which keeps a conversation on one replica across requests. ``catalog``,
    when set, is read on every request, and a request that the transport remembers no replica for takes one of
    the entry's hosts, the first that verifies of a random order. With None the gateway selects: the transport
    asks it for a replica when it remembers none for a request. A request for the model list is sent to the
    gateway as it is. Every request to the gateway carries the SDK's name and version."""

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
        self._unsealed: httpx.BaseTransport | None = None
        self._closed = False

    @property
    def secret(self) -> str:
        return self._shared.secret

    @property
    def timeout(self) -> TimeoutTypes:
        return self._shared.timeout

    def catalog(self) -> Catalog:
        """The caller's catalog as it is now. Reading it evicts the replica transports of hosts a changed catalog
        no longer lists."""
        assert self._supplied is not None
        catalog = self._supplied()
        for transport in self._shared.evict(catalog):
            transport.chain.retire()
        return catalog

    def ensure_verified(
        self, model: str, *, timeout: TimeoutTypes | UseClientDefault = USE_CLIENT_DEFAULT
    ) -> VerificationReport:
        """The report of a valid verification of a replica serving ``model``. With a catalog, replicas are tried
        in the order of the model's entry, so repeated calls verify the same replica while it stays valid. When the
        gateway selects, the replica is the one remembered for the model alone, which the gateway gives a request
        without a credential or cache hints."""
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
        failure: TinfoilError | None = None
        if self._supplied is None:
            # No request, so no credential and no cache hints: the replica remembered for the model alone.
            for _ in range(MAX_PICK_ATTEMPTS):
                candidate = self._candidate(model, "", "", timeout)
                if isinstance(candidate, httpx.Response):
                    raise _unselected(candidate, model)
                replica, selected = candidate
                if not force:
                    return selected.keyed.ensure_verified(timeout=timeout)
                try:
                    return selected.keyed.reverify(timeout=timeout)
                except TinfoilError as err:
                    # As with a catalog: a failure that keeps a valid verification is the outcome, and one that
                    # discards it moves on to another replica.
                    if selected.keyed.current_verification() is not None:
                        raise
                    failure = err
                    self._shared.forget(memory_key(model, ""), replica)
            assert failure is not None
            raise failure
        hosts, replica = self._shared.resolve(model, self.catalog())
        for host in hosts:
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
        request = _identified(request)
        if lists_models(request):
            return self._models_transport().handle_request(request)
        content = _buffered(request)
        prepared = prepare(request.method, request.url.path, request.headers, content, self._shared.secret)
        request = _prepared_request(request, prepared)
        model = request.headers.get(MODEL_HEADER, "")
        hints = request.headers.get(CACHE_HINTS_HEADER, "")
        can_replay = replayable(request)
        candidate = self._candidate(model, request.headers.get("Authorization", ""), hints, USE_CLIENT_DEFAULT)
        if isinstance(candidate, httpx.Response):
            return candidate
        replica, transport = candidate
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
            self._shared.remember(memory_key(model, hints), replica)

    def close(self) -> None:
        with self._shared.lock:
            self._closed = True
            transports = list(self._shared.enclaves.values())
            self._shared.enclaves.clear()
            unsealed, self._unsealed = self._unsealed, None
        for transport in transports:
            transport.chain.close()
        if unsealed is not None:
            unsealed.close()

    def _check_open(self) -> None:
        if self._closed:
            raise ConfigurationError(CLIENT_CLOSED)

    def _models_transport(self) -> httpx.BaseTransport:
        """The transport that a request for the model list goes out over, which is created on first use."""
        with self._shared.lock:
            self._check_open()
            if self._unsealed is None:
                self._unsealed = _MODELS_TRANSPORT if _MODELS_TRANSPORT is not None else httpx.HTTPTransport()
            return self._unsealed

    def _transport(self, replica: _Replica) -> ReplicaTransport:
        """``replica``'s transport, which is retained as the one used last. A transport that is given up for it
        takes no new requests and closes once its responses in flight are done."""
        transport, given_up = self._shared.retained(replica, self._create)
        for idle in given_up:
            idle.chain.retire()
        return transport

    def _create(self, replica: _Replica) -> ReplicaTransport:
        self._check_open()
        return self._build(replica) if self._build is not None else self._new_transport(replica)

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

    def _candidate(
        self, model: str, authorization: str, hints: str, timeout: TimeoutTypes | UseClientDefault
    ) -> tuple[_Replica, ReplicaTransport] | httpx.Response:
        """A verified replica for a request for ``model`` with the cache ``hints``, and the replica's transport:
        the replica that is remembered for the request, while it verifies. Otherwise it is, from a catalog, the
        first that verifies of the hosts of the model's entry in a random order, and when the gateway selects, the
        replica that the gateway is asked for with ``authorization``, the request's header; that replica is then
        remembered for the request. When the gateway refuses to select a replica, its answer is returned in place
        of one."""
        key = memory_key(model, hints)
        remembered = self._shared.remembered(key)
        if self._supplied is not None:
            hosts, replica = self._shared.resolve(model, self.catalog())
            failure: TinfoilError | None = None
            for host in _in_turn(hosts, remembered):
                replica = replace(replica, host=host)
                try:
                    transport = self._verified(replica, timeout)[0]
                except TinfoilError as err:
                    failure = err
                    continue
                self._shared.remember(key, replica)
                return replica, transport
            assert failure is not None
            raise failure
        if remembered is not None:
            try:
                return remembered, self._verified(remembered, timeout)[0]
            except TinfoilError:
                self._shared.forget(key, remembered)
        picked = self._picked(model, authorization, hints, timeout)
        if not isinstance(picked, httpx.Response):
            self._shared.remember(key, picked[0])
        return picked

    def _picked(
        self, model: str, authorization: str, hints: str, timeout: TimeoutTypes | UseClientDefault
    ) -> tuple[_Replica, ReplicaTransport] | httpx.Response:
        """Asks the gateway for a replica for a request for ``model`` with the cache ``hints`` and returns it once
        its attestation document, which comes with the answer, verifies under the policy resolved for the model. A
        replica that fails is left out of the next answer, up to ``MAX_PICK_ATTEMPTS`` answers. An answer that
        refuses to select a replica is returned as it is, unless a replica has failed before it: a refusal does
        not replace that failure, which is raised."""
        fetch_timeout = self._shared.timeout if isinstance(timeout, UseClientDefault) else timeout
        exclude: list[str] = []
        failure: TinfoilError | None = None
        for _ in range(MAX_PICK_ATTEMPTS):
            self._check_open()
            nonce = random_nonce()
            answer = fetch_replica(
                self._shared.base_url, model, authorization, hints, nonce, exclude, timeout=fetch_timeout
            )
            if isinstance(answer, httpx.Response):
                if failure is not None:
                    raise failure
                return answer
            label, entry, document = answer
            replica = self._shared.named(model, label, entry)
            transport = self._transport(replica)
            try:
                # A replica that another request verified needs no more.
                transport.keyed.ensure_verified_with(document, nonce, timeout=timeout)
            except TinfoilError as err:
                failure = err
                exclude.append(label)
                continue
            return replica, transport
        assert failure is not None
        raise failure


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
        self._unsealed: httpx.AsyncBaseTransport | None = None
        self._closed = False

    @property
    def secret(self) -> str:
        return self._shared.secret

    @property
    def timeout(self) -> TimeoutTypes:
        return self._shared.timeout

    async def catalog(self) -> Catalog:
        assert self._supplied is not None
        catalog = self._supplied()
        for transport in self._shared.evict(catalog):
            await transport.chain.retire()
        return catalog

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
        failure: TinfoilError | None = None
        if self._supplied is None:
            for _ in range(MAX_PICK_ATTEMPTS):
                candidate = await self._candidate(model, "", "")
                if isinstance(candidate, httpx.Response):
                    raise _unselected(candidate, model)
                replica, selected = candidate
                if not force:
                    return await selected.keyed.ensure_verified()
                try:
                    return await selected.keyed.reverify()
                except TinfoilError as err:
                    if selected.keyed.current_verification() is not None:
                        raise
                    failure = err
                    self._shared.forget(memory_key(model, ""), replica)
            assert failure is not None
            raise failure
        hosts, replica = self._shared.resolve(model, await self.catalog())
        for host in hosts:
            transport: AsyncReplicaTransport | None = None
            try:
                transport = await self._transport(replace(replica, host=host))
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
        request = _identified(request)
        if lists_models(request):
            return await self._models_transport().handle_async_request(request)
        content = await _buffered_async(request)
        prepared = prepare(request.method, request.url.path, request.headers, content, self._shared.secret)
        request = _prepared_request(request, prepared)
        model = request.headers.get(MODEL_HEADER, "")
        hints = request.headers.get(CACHE_HINTS_HEADER, "")
        can_replay = replayable(request)
        candidate = await self._candidate(model, request.headers.get("Authorization", ""), hints)
        if isinstance(candidate, httpx.Response):
            return candidate
        replica, transport = candidate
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
            self._shared.remember(memory_key(model, hints), replica)

    async def aclose(self) -> None:
        self._closed = True
        transports = list(self._shared.enclaves.values())
        self._shared.enclaves.clear()
        unsealed, self._unsealed = self._unsealed, None
        for transport in transports:
            await transport.chain.aclose()
        if unsealed is not None:
            await unsealed.aclose()

    def _check_open(self) -> None:
        if self._closed:
            raise ConfigurationError(CLIENT_CLOSED)

    def _models_transport(self) -> httpx.AsyncBaseTransport:
        if self._unsealed is None:
            self._unsealed = (
                _ASYNC_MODELS_TRANSPORT if _ASYNC_MODELS_TRANSPORT is not None else httpx.AsyncHTTPTransport()
            )
        return self._unsealed

    async def _transport(self, replica: _Replica) -> AsyncReplicaTransport:
        transport, given_up = self._shared.retained(replica, self._create)
        for idle in given_up:
            await idle.chain.retire()
        return transport

    def _create(self, replica: _Replica) -> AsyncReplicaTransport:
        self._check_open()
        return self._build(replica) if self._build is not None else self._new_transport(replica)

    def _new_transport(self, replica: _Replica) -> AsyncReplicaTransport:
        enclave = self._shared.enclave_for(replica, asynchronous=True)
        keyed = AsyncAttestedTransport(enclave, AsyncEHBPMode(), timeout=self._shared.timeout)
        return AsyncReplicaTransport(keyed, replica_chain_async(keyed, replica.host, self._shared.base_url))

    async def _verified(self, replica: _Replica) -> tuple[AsyncReplicaTransport, VerificationReport]:
        transport = await self._transport(replica)
        return transport, await transport.keyed.ensure_verified()

    async def _candidate(
        self, model: str, authorization: str, hints: str
    ) -> tuple[_Replica, AsyncReplicaTransport] | httpx.Response:
        """``GatewayTransport._candidate`` on the event loop."""
        key = memory_key(model, hints)
        remembered = self._shared.remembered(key)
        if self._supplied is not None:
            hosts, replica = self._shared.resolve(model, await self.catalog())
            failure: TinfoilError | None = None
            for host in _in_turn(hosts, remembered):
                replica = replace(replica, host=host)
                try:
                    transport = (await self._verified(replica))[0]
                except TinfoilError as err:
                    failure = err
                    continue
                self._shared.remember(key, replica)
                return replica, transport
            assert failure is not None
            raise failure
        if remembered is not None:
            try:
                return remembered, (await self._verified(remembered))[0]
            except TinfoilError:
                self._shared.forget(key, remembered)
        picked = await self._picked(model, authorization, hints)
        if not isinstance(picked, httpx.Response):
            self._shared.remember(key, picked[0])
        return picked

    async def _picked(
        self, model: str, authorization: str, hints: str
    ) -> tuple[_Replica, AsyncReplicaTransport] | httpx.Response:
        """``GatewayTransport._picked`` on the event loop."""
        exclude: list[str] = []
        failure: TinfoilError | None = None
        for _ in range(MAX_PICK_ATTEMPTS):
            self._check_open()
            nonce = random_nonce()
            answer = await fetch_replica_async(
                self._shared.base_url, model, authorization, hints, nonce, exclude, timeout=self._shared.timeout
            )
            if isinstance(answer, httpx.Response):
                if failure is not None:
                    raise failure
                return answer
            label, entry, document = answer
            replica = self._shared.named(model, label, entry)
            transport = await self._transport(replica)
            try:
                await transport.keyed.ensure_verified_with(document, nonce)
            except TinfoilError as err:
                failure = err
                exclude.append(label)
                continue
            return replica, transport
        assert failure is not None
        raise failure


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
    "CACHE_HINTS_HEADER",
    "DEFAULT_GATEWAY_URL",
    "MODEL_HEADER",
    "SEAL_HEADER",
    "AsyncGatewayTransport",
    "Catalog",
    "CatalogEntry",
    "GatewayTransport",
    "ModelPin",
    "ReplicaVerification",
    "cache_hints",
    "fetch_catalog",
    "fetch_catalog_async",
    "fetch_replica",
    "fetch_replica_async",
    "lists_models",
    "multipart_model",
    "parse_catalog",
    "prepare",
    "replica_attestation_url",
]

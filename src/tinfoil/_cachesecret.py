"""The cache secret that scopes the prompt cache to one user: its resolution, the requests that carry it, and the
two values derived from it that are written into a request body.

Requests whose bodies carry the same values under the same API identity
share cached prompt prefixes, and requests that carry different ones cannot
observe each other's cache timing. The router and gateway clients resolve
the root secret of a request in this order; a client for an explicit enclave
has no cache-secret option and sends request bodies as they are:

1. a non-empty per-request ``user_cache_secret`` string in the body,
2. the client's ``user_cache_secret`` option,
3. a random secret that is generated in memory once per process and shared by
   every client in the process. A process created by ``os.fork`` after the
   secret exists keeps its parent's secret, so prefork workers of one
   application share a cache namespace, as they share an API identity.

The root secret never leaves the client. The body's ``user_cache_secret``
and ``cache_salt`` members are set to values derived from it alone: no
credential and no model enters a derivation, so an application must not
give one secret to callers whose caches are to be kept apart.

The SDK reads no environment variable or file for the secret. The generated
secret lasts only as long as the process, so applications that want a
stable secret across processes or machines pass ``user_cache_secret``
themselves.

Injection happens in the transport, before the body is sealed or sent over
the pinned connection, so the derived values are only ever visible to the
verified enclave.
"""

from __future__ import annotations

import base64
import json
import os
import re
import secrets
import threading
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

FIELD = "user_cache_secret"
"""The request-body field. A caller's non-empty string is the root secret of its request, and the client sends a
value derived from the root secret in its place."""
CACHE_SALT_FIELD = "cache_salt"
"""The field that carries a second derived value, which a replica that does not read ``FIELD`` yet uses."""
MODEL_FIELD = "model"
SECRET_INFO = b"tinfoil/client-cache-secret/v1"
SALT_INFO = b"tinfoil/client-cache-salt/v2"
DERIVED_BYTES = 32
_PATHS = ("/chat/completions", "/completions", "/responses")
"""The OpenAI-compatible endpoints whose bodies carry the field, matched by suffix so that custom base URLs with
a path prefix or without a /v1 root qualify. Other endpoints do not prefix-cache and may reject unknown
fields."""

# The whitespace JSON allows around the top-level value (RFC 8259); str.strip's default would also accept
# characters that a strict parser rejects.
_JSON_WHITESPACE = " \t\n\r"

_DECODER = json.JSONDecoder()
"""Decodes member keys only; a key is a string, which never nests."""

MAX_NESTING = 10_000
"""The most containers a value may nest before the body is forwarded unchanged.

The value scanner tracks open containers on an explicit stack, so the depth
a body may reach is this cap on every interpreter rather than the
call-stack limit of a recursive decoder; the cap matches the nesting limit
of the strict document parser."""

# A JSON string token (RFC 8259): no raw control character, and only the eight single-character escapes and
# ``\uXXXX``, which may spell a lone surrogate. Possessive quantifiers keep a failed match linear in the text.
_STRING = re.compile(r'"(?:[^"\\\x00-\x1f]++|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*+"')
# A JSON number token. The fraction and exponent are optional as wholes, so ``1.`` and ``1e`` end after the
# integer part and the rest is left for the caller to reject.
_NUMBER = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][-+]?[0-9]+)?")
_LITERALS = ("true", "false", "null")
"""The literal values. ``NaN`` and ``Infinity`` are not JSON and are not among them."""


def _scan_value(text: str, index: int) -> int | None:
    """The end offset of the JSON value that starts at ``index``, or None when no well-formed value starts there
    or the value nests containers deeper than ``MAX_NESTING``. Nothing is decoded; the open containers are
    tracked on an explicit stack so that depth never consumes the call stack."""
    closers: list[str] = []
    length = len(text)
    while True:
        # A value starts at index.
        if index >= length:
            return None
        char = text[index]
        if char in ("[", "{"):
            if len(closers) >= MAX_NESTING:
                return None
            closer = "]" if char == "[" else "}"
            index = _skip(text, index + 1)
            if index < length and text[index] == closer:
                index += 1
            else:
                closers.append(closer)
                if closer == "}":
                    key_end = _scan_key(text, index)
                    if key_end is None:
                        return None
                    index = key_end
                continue
        else:
            scalar_end = _scan_scalar(text, index)
            if scalar_end is None:
                return None
            index = scalar_end
        # A value ended at index: close the containers it completes, or carry on after a comma.
        while closers:
            index = _skip(text, index)
            if index >= length:
                return None
            char = text[index]
            if char == closers[-1]:
                closers.pop()
                index += 1
                continue
            if char != ",":
                return None
            index = _skip(text, index + 1)
            if closers[-1] == "}":
                key_end = _scan_key(text, index)
                if key_end is None:
                    return None
                index = key_end
            break
        else:
            return index


def _scan_key(text: str, index: int) -> int | None:
    """The offset after an object member's key and its colon, with the whitespace around them, or None."""
    key = _STRING.match(text, index)
    if key is None:
        return None
    index = _skip(text, key.end())
    if index >= len(text) or text[index] != ":":
        return None
    return _skip(text, index + 1)


def _scan_scalar(text: str, index: int) -> int | None:
    """The end offset of the string, number or literal at ``index``, or None."""
    if text[index] == '"':
        string = _STRING.match(text, index)
        return None if string is None else string.end()
    number = _NUMBER.match(text, index)
    if number is not None:
        return number.end()
    for literal in _LITERALS:
        if text.startswith(literal, index):
            return index + len(literal)
    return None


def path_eligible(method: str, path: str) -> bool:
    """Whether a request can carry the field: a POST to one of the supported endpoints."""
    return method.upper() == "POST" and path.endswith(_PATHS)


@dataclass(frozen=True, slots=True)
class Member:
    """One top-level member of a JSON object text: its decoded key and the spans of its key and value."""

    key: str
    key_start: int
    value_start: int
    value_end: int


def scan_object(text: str) -> list[Member] | None:
    """The top-level members of ``text``, which must be exactly one JSON object with optional JSON whitespace
    around it, in order; None for anything else, including trailing data and malformed nested values. Keys are
    decoded, so an escaped spelling of a name matches it."""
    i = _skip(text, 0)
    if i >= len(text) or text[i] != "{":
        return None
    members: list[Member] = []
    i = _skip(text, i + 1)
    if i < len(text) and text[i] == "}":
        return members if _skip(text, i + 1) == len(text) else None
    while True:
        i = _skip(text, i)
        if i >= len(text) or text[i] != '"':
            return None
        try:
            key, key_end = _DECODER.raw_decode(text, i)
        except ValueError:
            return None
        if not isinstance(key, str):  # pragma: no cover - a quote always decodes to a string
            return None
        j = _skip(text, key_end)
        if j >= len(text) or text[j] != ":":
            return None
        value_start = _skip(text, j + 1)
        value_end = _scan_value(text, value_start)
        if value_end is None:
            return None
        members.append(Member(key, i, value_start, value_end))
        i = _skip(text, value_end)
        if i >= len(text):
            return None
        if text[i] == ",":
            i += 1
            continue
        if text[i] == "}":
            return members if _skip(text, i + 1) == len(text) else None
        return None


def has_duplicates(members: list[Member], *keys: str) -> bool:
    """Whether any of ``keys`` appears more than once among ``members``."""
    return any(sum(1 for member in members if member.key == key) > 1 for key in keys)


_LONE_SURROGATE = re.compile("[\ud800-\udfff]")
"""A surrogate that a decoded JSON string still holds: one that ``\\u`` spelled without its pair."""
_REPLACEMENT_CHARACTER = "\ufffd"


def utf8(text: str) -> bytes:
    """``text`` in UTF-8. A lone surrogate, which a JSON string can spell and UTF-8 cannot encode, becomes the
    replacement character."""
    try:
        return text.encode()
    except UnicodeEncodeError:
        return _LONE_SURROGATE.sub(_REPLACEMENT_CHARACTER, text).encode()


def derive(root: str, info: bytes) -> bytes:
    """``DERIVED_BYTES`` bytes that depend on the root secret ``root`` and on ``info``, which names their use, and
    on nothing else."""
    return HKDF(algorithm=hashes.SHA256(), length=DERIVED_BYTES, salt=None, info=info).derive(utf8(root))


def scope(text: str, members: list[Member], client_secret: str) -> tuple[str, str]:
    """The root secret of a request whose body ``text`` has the top-level ``members``, and the body with its
    ``FIELD`` and ``CACHE_SALT_FIELD`` members set to the values derived from that secret, whatever the caller
    wrote there. The root secret is the body's non-empty string ``FIELD``, otherwise ``client_secret``; with
    neither, the secret returned is empty and nothing changes. Only the two members are spliced, so every other
    byte the caller sent, its whitespace, key order and number spelling included, stays as it is."""
    by_key = {member.key: member for member in members}
    root = client_secret
    given = by_key.get(FIELD)
    if given is not None and text[given.value_start] == '"':
        root = json.loads(text[given.value_start : given.value_end]) or client_secret
    if not root:
        return "", text
    edits: list[tuple[int, int, str]] = []
    added = ""
    for name, info in ((FIELD, SECRET_INFO), (CACHE_SALT_FIELD, SALT_INFO)):
        value = json.dumps(base64.urlsafe_b64encode(derive(root, info)).rstrip(b"=").decode())
        member = by_key.get(name)
        if member is None:
            added += f',"{name}":{value}'
        else:
            edits.append((member.value_start, member.value_end, value))
    close = text.rindex("}")
    edits.append((close, close, added if members else added.removeprefix(",")))
    # The spans do not overlap, so applying them from the end keeps the earlier offsets valid.
    for start, end, replacement in sorted(edits, reverse=True):
        text = text[:start] + replacement + text[end:]
    return root, text


def inject(raw: bytes, secret: str) -> bytes | None:
    """``raw`` with the values derived from its root secret as ``scope`` writes them, ``secret`` being the
    client-level one, or None when the body must be forwarded unchanged: it is not one JSON object, it carries
    trailing data, or it repeats the ``FIELD``, ``CACHE_SALT_FIELD`` or ``model`` member."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    members = scan_object(text)
    if members is None or has_duplicates(members, FIELD, MODEL_FIELD, CACHE_SALT_FIELD):
        return None
    return scope(text, members, secret)[1].encode()


def _skip(text: str, index: int) -> int:
    while index < len(text) and text[index] in _JSON_WHITESPACE:
        index += 1
    return index


def resolve(explicit: str | None) -> str:
    """The client-level secret: a non-empty ``explicit`` value wins, otherwise the secret that this process
    generated, which is the same for every client in the process. When the secret has to be generated and the
    operating system's random source fails, the exception that ``secrets`` raises propagates unchanged."""
    if explicit:
        return explicit
    return _process_secret_value()


def _new_secret() -> str:
    """A fresh 256-bit random secret, hex-encoded. A failure of the random source raises rather than return a
    predictable value."""
    return secrets.token_hex(32)


_process_lock = threading.Lock()
_process_secret: str | None = None


def _reset_lock_after_fork() -> None:
    """Gives a forked child a fresh lock, since the fork may have happened while another thread held it. The
    child keeps the parent's secret."""
    global _process_lock
    _process_lock = threading.Lock()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_reset_lock_after_fork)


def _process_secret_value() -> str:
    """The secret that this process generates on first use and keeps for its lifetime. It isolates the
    process's cache namespace; prompt-cache continuity resets when the process exits. A generation that raises
    records nothing, so that the next call tries again."""
    global _process_secret
    with _process_lock:
        if _process_secret is None:
            _process_secret = _new_secret()
        return _process_secret


__all__ = [
    "CACHE_SALT_FIELD",
    "FIELD",
    "MODEL_FIELD",
    "Member",
    "derive",
    "has_duplicates",
    "inject",
    "path_eligible",
    "resolve",
    "scan_object",
    "scope",
    "utf8",
]

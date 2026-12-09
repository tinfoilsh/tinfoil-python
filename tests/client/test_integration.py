"""Live tests against Tinfoil's router, enclave and gateway. VerifiedFacts needs no credential; the tests that send
inference requests run only with ``TINFOIL_API_KEY`` set. The hosts, repositories and models that they use come from
the SDK's defaults, the router's model list and the gateway's catalog, and a test is skipped when those list nothing
that it can use."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

from tinfoil import (
    DEFAULT_GATEWAY_URL,
    EHBP,
    TLS,
    AsyncOpenAIClient,
    AsyncRouterHTTPClient,
    AttestationError,
    Catalog,
    EnclaveHTTPClient,
    GatewayHTTPClient,
    ModelPin,
    OpenAIClient,
    RepoPin,
    RouterAttestationRelay,
    RouterHTTPClient,
    Transport,
    create_async_client,
    create_client,
    fetch_catalog,
)
from tinfoil._fetch import fetch_document
from tinfoil._router import DEFAULT_ROUTER_BASE_URL, DEFAULT_ROUTER_NAME, FALLBACK_HOST
from tinfoil.verifier import STEP_PASSED, VerifiedFacts

pytestmark = pytest.mark.integration

API_KEY = os.environ.get("TINFOIL_API_KEY", "")
ENCLAVE = FALLBACK_HOST
REPO = DEFAULT_ROUTER_NAME
CHAT = "/v1/chat/completions"
TRANSCRIPTIONS = "/v1/audio/transcriptions"
CACHE_SECRET = "python-live-integration-cache-secret"
AUDIO = Path(__file__).parents[1] / "jackhammer.wav"

needs_api_key = pytest.mark.skipif(not API_KEY, reason="TINFOIL_API_KEY is not set")

Models = list[dict[str, Any]]


@pytest.fixture(scope="module")
def models() -> Models:
    """The router's model list, which the tests that send inference requests take their models from."""
    with RouterHTTPClient() as router:
        reply = router.http_client.get(router.base_url + "v1/models", headers={"Authorization": f"Bearer {API_KEY}"})
    assert reply.status_code == 200
    listed: Models = reply.json()["data"]
    return listed


def serving(models: Models, kind: str, endpoint: str) -> str:
    """The model of ``kind`` that the router lists for ``endpoint``, preferring one that does not reason and that
    serves the fewest endpoints; the test is skipped when the router lists none."""
    listed = [model for model in models if model.get("type") == kind and endpoint in model.get("endpoints", ())]
    if not listed:
        pytest.skip(f"the router lists no {kind} model for {endpoint}")
    return str(min(listed, key=lambda model: (bool(model.get("reasoning")), len(model["endpoints"])))["id"])


@pytest.fixture(scope="module")
def catalog() -> Catalog:
    """The gateway's catalog, which the gateway tests take their models from. A test serves its client this one
    snapshot, so that a catalog update between two fetches cannot change what it expects."""
    return fetch_catalog(urlsplit(DEFAULT_GATEWAY_URL).netloc)


def verified_references(gateway: GatewayHTTPClient, model: str) -> set[str]:
    """Verifies a replica of ``model`` and returns the references that the verified replicas were checked against."""
    verified = gateway.ensure_verified(model).verified_facts
    assert verified is not None
    assert verified.hpke_public_key
    references = {replica.reference for replica in gateway.replicas() if replica.current is not None}
    assert references
    return references


@pytest.mark.parametrize("mode", [TLS(), EHBP()])
def test_enclave_client(mode: Transport) -> None:
    with EnclaveHTTPClient(ENCLAVE, RepoPin(REPO), transport=mode) as client:
        last, error = client.last_verification_attempt()
        assert last is not None, "the client is verified when it's returned"
        assert error is None
        assert all(step.status == STEP_PASSED for step in last.steps), "a live code release is endorsed"
        assert last.verified_facts is not None
        assert last.partial_facts is None
        before = client.ensure_verified()
        assert before is last, "the constructor's verification is reused"
        after = client.reverify()
        assert after.metadata.verified_at >= before.metadata.verified_at
        assert client.last_verification_attempt() == (after, None)
        headers = {"Authorization": f"Bearer {API_KEY}"} if API_KEY else {}
        reply = client.http_client.get(client.base_url + "v1/models", headers=headers)
        assert reply.status_code == 200


@needs_api_key
@pytest.mark.parametrize("mode", [TLS(), EHBP()])
def test_router_openai_client(mode: Transport, models: Models) -> None:
    model = serving(models, "chat", CHAT)
    attested = RouterHTTPClient(transport=mode, user_cache_secret=CACHE_SECRET)
    with OpenAIClient(attested, api_key=API_KEY) as client:
        assert client.http_client is attested
        verified = attested.ensure_verified()
        assert verified is attested.last_verification_attempt()[0], "a valid verification is reused"
        assert attested.base_url == f"https://{attested.enclave}/", "the enclave is the router discovery chose"
        completion = client.chat.completions.create(
            model=model, messages=[{"role": "user", "content": "Is this a test?"}]
        )
        assert completion.choices
        assert completion.choices[0].message.content
        reply = attested.http_client.get(
            attested.base_url + "v1/models", headers={"Authorization": f"Bearer {API_KEY}"}
        )
        assert reply.status_code == 200


@needs_api_key
def test_drop_in_client_streams_and_transcribes(models: Models) -> None:
    chat, transcriber = serving(models, "chat", CHAT), serving(models, "audio", TRANSCRIPTIONS)
    with create_client(api_key=API_KEY) as client:
        stream = client.chat.completions.create(
            model=chat,
            messages=[
                {"role": "system", "content": "No matter what the user says, only respond with: Done."},
                {"role": "user", "content": "Is this a test?"},
            ],
            stream=True,
        )
        collected = "".join(chunk.choices[0].delta.content or "" for chunk in stream if chunk.choices)
        assert collected
        with AUDIO.open("rb") as audio:
            transcription = client.audio.transcriptions.create(file=audio, model=transcriber)
        assert "stale smell of old beer" in transcription.text.lower()


def test_verification_check_rejects_once() -> None:
    seen: list[str | None] = []

    def check(verified: VerifiedFacts) -> None:
        seen.append(verified.tls_public_key_fp)
        raise RuntimeError("rejected by the test")

    with pytest.raises(AttestationError, match="rejected by the test"):
        EnclaveHTTPClient(ENCLAVE, RepoPin(REPO), verification_check=check)
    assert len(seen) == 1, "a rejection isn't retried"


@needs_api_key
@pytest.mark.asyncio
async def test_async_router_client(models: Models) -> None:
    chat, transcriber = serving(models, "chat", CHAT), serving(models, "audio", TRANSCRIPTIONS)
    router = await AsyncRouterHTTPClient.create(transport=EHBP())
    client = AsyncOpenAIClient(router, api_key=API_KEY)
    try:
        stream = await client.chat.completions.create(
            model=chat, messages=[{"role": "user", "content": "Hello from the async integration test"}], stream=True
        )
        collected = "".join([chunk.choices[0].delta.content or "" async for chunk in stream if chunk.choices])
        assert collected
        assert router.last_verification_attempt()[0] is not None
    finally:
        await client.close()
    drop_in = await create_async_client(api_key=API_KEY)
    try:
        with AUDIO.open("rb") as audio:
            transcription = await drop_in.audio.transcriptions.create(file=audio, model=transcriber)
        assert "stale smell of old beer" in transcription.text.lower()
    finally:
        await drop_in.close()


def test_router_discovery() -> None:
    with RouterHTTPClient(transport=EHBP()) as client:
        last, _ = client.last_verification_attempt()
        assert last is not None
        assert client.base_url == f"https://{client.enclave}/"
        assert client.ensure_verified() is last


def test_router_discovery_through_a_router_attestation_relay() -> None:
    """Tinfoil's endpoint serves the relay protocol's router path, so a relay helper pointed at it proposes the
    router that the client keeps; the candidate's document comes with it, and re-verification goes through
    ``fetch_attestation``."""
    relay = RouterAttestationRelay(DEFAULT_ROUTER_BASE_URL)
    proposed: list[str] = []
    fetched: list[str] = []

    def fetch_router(nonce: bytes, exclude: list[str]) -> tuple[str, bytes]:
        host, document = relay.fetch(nonce, exclude)
        proposed.append(host)
        return host, document

    def fetch_attestation(host: str, nonce: bytes) -> bytes:
        fetched.append(host)
        return fetch_document(host, "", nonce)

    with RouterHTTPClient(
        transport=EHBP(), fetch_attestation=fetch_attestation, fetch_router_attestation=fetch_router
    ) as client:
        assert proposed, "the endpoint proposed a router"
        assert client.enclave == proposed[-1], "the client uses the router that the relay proposed"
        assert fetched == [], "the candidate's document came with it"
        client.reverify()
        assert fetched == [client.enclave], "re-verification goes through fetch_attestation"


@pytest.mark.asyncio
async def test_async_router_discovery_through_a_router_attestation_relay() -> None:
    relay = RouterAttestationRelay(DEFAULT_ROUTER_BASE_URL)
    proposed: list[str] = []

    async def fetch_router(nonce: bytes, exclude: list[str]) -> tuple[str, bytes]:
        host, document = await relay.fetch_async(nonce, exclude)
        proposed.append(host)
        return host, document

    router = await AsyncRouterHTTPClient.create(transport=EHBP(), fetch_router_attestation=fetch_router)
    try:
        assert proposed, "the endpoint proposed a router"
        assert router.enclave == proposed[-1], "the client uses the router that the relay proposed"
        current = router.current_verification()
        assert current is not None
        assert current.metadata.host == router.enclave
    finally:
        await router.close()


def test_gateway_serves_a_pinned_model(catalog: Catalog) -> None:
    # Pin each model that the catalog names a project for to that project.
    pins = {model: ModelPin(project=entry.project) for model, entry in catalog.items() if entry.trusted_project()}
    if not pins:
        pytest.skip("the gateway's catalog names no project")
    with GatewayHTTPClient(model_pins=pins, catalog=lambda: catalog, user_cache_secret=CACHE_SECRET) as gateway:
        assert gateway.models() == sorted(pins)
        model = min(pins)
        assert verified_references(gateway, model) == {catalog[model].project}


@pytest.mark.filterwarnings("ignore:ModelPin.repo is deprecated:DeprecationWarning")
def test_gateway_serves_a_model_pinned_to_a_repository(catalog: Catalog) -> None:
    # Pin each model that the catalog names no project for to the repository that it names.
    pins = {model: ModelPin(entry.repo) for model, entry in catalog.items() if not entry.trusted_project()}
    if not pins:
        pytest.skip("the gateway's catalog lists no model by a repository alone")
    with GatewayHTTPClient(model_pins=pins, catalog=lambda: catalog, user_cache_secret=CACHE_SECRET) as gateway:
        assert gateway.models() == sorted(catalog)
        model = min(pins)
        assert verified_references(gateway, model) == {catalog[model].repo}


def test_gateway_serves_an_unpinned_model_from_its_project(catalog: Catalog) -> None:
    projects = {model: entry.project for model, entry in catalog.items() if entry.trusted_project()}
    if not projects:
        pytest.skip("the gateway's catalog names no project")
    with GatewayHTTPClient(catalog=lambda: catalog, user_cache_secret=CACHE_SECRET) as gateway:
        assert gateway.models() == sorted(projects)
        model = min(projects)
        assert verified_references(gateway, model) == {projects[model]}

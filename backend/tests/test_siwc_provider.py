"""Offline security and transport tests for the owner-controlled SIWC provider."""

from __future__ import annotations

import json
import base64
import builtins
import hashlib
import io
import os
import stat
import threading
import time
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import parse_qs

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from deerflow.siwc_auth import (
    CredentialStore,
    DISCOVERY_URL,
    REQUIRED_SCOPES,
    ReauthenticationRequired,
    SiwcAuthError,
    require_direct_use_scope,
    validate_id_token,
)
from deerflow.models.siwc_provider import SIWCChatModel, SiwcResponseError
from deerflow.siwc_cli import (
    _read_profile,
    build_authorization_request,
    complete_authorization,
    complete_import_profile,
    validate_callback_params,
)


def _profile(**updates):
    value = {
        "client_id": "oaiapp_test-client",
        "subject": "acct-test-subject",
        "issuer": "https://auth.openai.com",
        "email": "owner@example.test",
        "id_token": "id-token",
        "access_token": "access-token",
        "refresh_token": "refresh-token",
        "scopes": sorted(REQUIRED_SCOPES),
        "expires_at": time.time() + 3600,
        "token_type": "Bearer",
    }
    value.update(updates)
    return value


def test_missing_direct_use_scope_is_rejected_before_credentials_are_saved():
    with pytest.raises(ValueError, match="chatgpt.tokens.use.direct"):
        require_direct_use_scope([scope for scope in REQUIRED_SCOPES if scope != "chatgpt.tokens.use.direct"])


def test_granted_scope_string_is_parsed_and_all_required_scopes_are_returned():
    scopes = require_direct_use_scope(" ".join(sorted(REQUIRED_SCOPES)))
    assert scopes == REQUIRED_SCOPES


def test_id_token_is_verified_against_published_jwks_and_nonce():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    public_jwk.update({"kid": "test-key", "use": "sig", "alg": "RS256"})
    token = jwt.encode(
        {
            "iss": "https://auth.openai.com",
            "aud": "oaiapp_test-client",
            "sub": "acct-test-subject",
            "nonce": "request-nonce",
            "iat": int(time.time()),
            "exp": int(time.time()) + 600,
            "email": "owner@example.test",
        },
        private_key,
        algorithm="RS256",
        headers={"kid": "test-key"},
    )

    claims = validate_id_token(token, {"keys": [public_jwk]}, client_id="oaiapp_test-client", nonce="request-nonce")

    assert claims["sub"] == "acct-test-subject"
    assert claims["email"] == "owner@example.test"


@pytest.mark.parametrize(
    ("audience", "authorized_party", "accepted"),
    [
        (["oaiapp_test-client", "another-client"], None, False),
        (["oaiapp_test-client", "another-client"], "another-client", False),
        (["oaiapp_test-client", "another-client"], "oaiapp_test-client", True),
        ("oaiapp_test-client", "another-client", False),
    ],
)
def test_id_token_enforces_authorized_party_for_client(audience, authorized_party, accepted):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    public_jwk.update({"kid": "test-key", "use": "sig", "alg": "RS256"})
    payload = {
        "iss": "https://auth.openai.com",
        "aud": audience,
        "sub": "acct-test-subject",
        "iat": int(time.time()),
        "exp": int(time.time()) + 600,
    }
    if authorized_party is not None:
        payload["azp"] = authorized_party
    token = jwt.encode(payload, private_key, algorithm="RS256", headers={"kid": "test-key"})

    if accepted:
        claims = validate_id_token(token, {"keys": [public_jwk]}, client_id="oaiapp_test-client")
        assert claims["azp"] == "oaiapp_test-client"
    else:
        with pytest.raises(SiwcAuthError, match="authorized party"):
            validate_id_token(token, {"keys": [public_jwk]}, client_id="oaiapp_test-client")


@pytest.mark.parametrize(
    ("claim", "value"),
    [("nonce", "wrong"), ("iss", "https://attacker.example"), ("aud", "other-client")],
)
def test_id_token_rejects_wrong_nonce_issuer_or_client(claim, value):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    public_jwk.update({"kid": "test-key", "use": "sig", "alg": "RS256"})
    payload = {
        "iss": "https://auth.openai.com",
        "aud": "oaiapp_test-client",
        "sub": "acct-test-subject",
        "nonce": "request-nonce",
        "iat": int(time.time()),
        "exp": int(time.time()) + 600,
    }
    payload[claim] = value
    token = jwt.encode(payload, private_key, algorithm="RS256", headers={"kid": "test-key"})

    with pytest.raises(Exception):
        validate_id_token(token, {"keys": [public_jwk]}, client_id="oaiapp_test-client", nonce="request-nonce")


def test_credential_store_is_owner_only_and_round_trips_profile(tmp_path):
    store = CredentialStore(tmp_path / "siwc" / "credentials.json")
    store.save(_profile())

    directory_mode = stat.S_IMODE(store.path.parent.stat().st_mode)
    file_mode = stat.S_IMODE(store.path.stat().st_mode)
    assert directory_mode == 0o700
    assert file_mode == 0o600
    assert store.load()["subject"] == "acct-test-subject"


def test_credential_store_default_path_does_not_require_full_config_package(tmp_path, monkeypatch):
    monkeypatch.delenv("DEER_FLOW_SIWC_CREDENTIAL_PATH", raising=False)
    monkeypatch.delenv("DEER_FLOW_HOME", raising=False)
    monkeypatch.setenv("DEER_FLOW_PROJECT_ROOT", str(tmp_path))
    original_import = builtins.__import__

    def reject_config_import(name, *args, **kwargs):
        if name == "deerflow.config.runtime_paths":
            raise ModuleNotFoundError("full DeerFlow config dependencies are unavailable")
        return original_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", reject_config_import)
    store = CredentialStore()

    host_id = store.prepare_host_id()

    assert store.path == tmp_path / ".deer-flow" / "siwc" / "credentials.json"
    assert host_id.startswith("urn:uuid:")
    assert store.host_id_path.read_text(encoding="utf-8").strip() == host_id


def test_credential_store_refuses_a_profile_without_direct_use_scope(tmp_path):
    store = CredentialStore(tmp_path / "siwc" / "credentials.json")

    with pytest.raises(ValueError, match="chatgpt.tokens.use.direct"):
        store.save(_profile(scopes=["openid", "offline_access"]))

    assert not store.path.exists()


def test_credential_store_rejects_symlinked_profile(tmp_path):
    store = CredentialStore(tmp_path / "siwc" / "credentials.json")
    store.path.parent.mkdir(mode=0o700, parents=True)
    target = tmp_path / "outside.json"
    target.write_text(json.dumps(_profile()), encoding="utf-8")
    store.path.symlink_to(target)

    with pytest.raises(SiwcAuthError, match="regular"):
        store.load()

    assert os.path.islink(store.path)


def test_parallel_expired_requests_refresh_once_and_persist_rotation(tmp_path):
    now = time.time()
    store = CredentialStore(tmp_path / "siwc" / "credentials.json")
    store.save(_profile(expires_at=now - 10))
    barrier = threading.Barrier(3)
    calls = []

    def handle(request):
        calls.append(request)
        time.sleep(0.05)
        return httpx.Response(
            200,
            json={
                "access_token": "rotated-access",
                "refresh_token": "rotated-refresh",
                "expires_in": 3600,
                "scope": " ".join(sorted(REQUIRED_SCOPES)),
            },
        )

    client = httpx.Client(transport=httpx.MockTransport(handle))

    def refresh():
        barrier.wait()
        return store.access_token(now=now, client=client)

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(refresh) for _ in range(2)]
        barrier.wait()
        results = [future.result() for future in futures]

    assert results == ["rotated-access", "rotated-access"]
    assert len(calls) == 1
    assert store.load()["refresh_token"] == "rotated-refresh"
    client.close()


def test_invalid_grant_requires_user_to_sign_in_again_without_fallback(tmp_path):
    now = time.time()
    store = CredentialStore(tmp_path / "siwc" / "credentials.json")
    store.save(_profile(expires_at=now - 10))
    client = httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(400, json={"error": "invalid_grant"})))

    with pytest.raises(ReauthenticationRequired, match="sign in again"):
        store.access_token(now=now, client=client)

    assert store.load()["refresh_token"] == "refresh-token"
    client.close()


def test_refresh_without_scope_retains_original_grant(tmp_path):
    now = time.time()
    store = CredentialStore(tmp_path / "siwc" / "credentials.json")
    store.save(_profile(expires_at=now - 10))
    requests = []

    def handle(request):
        requests.append(request)
        return httpx.Response(200, json={"access_token": "new-access", "refresh_token": "new-refresh", "expires_in": 3600})

    client = httpx.Client(transport=httpx.MockTransport(handle))

    assert store.access_token(now=now, client=client) == "new-access"
    assert "scope" not in parse_qs(requests[0].content.decode())
    assert store.load()["scopes"] == sorted(REQUIRED_SCOPES)
    client.close()


def test_revoke_uses_discovery_and_deletes_local_profile_only_after_success(tmp_path):
    store = CredentialStore(tmp_path / "siwc" / "credentials.json")
    store.save(_profile())
    calls = []

    def handle(request):
        calls.append(request)
        if request.url == DISCOVERY_URL:
            return httpx.Response(200, json={"revocation_endpoint": "https://auth.openai.com/api/accounts/oauth/revoke"})
        return httpx.Response(200)

    client = httpx.Client(transport=httpx.MockTransport(handle))

    store.revoke(client=client)

    assert len(calls) == 2
    assert calls[1].url.host == "auth.openai.com"
    assert parse_qs(calls[1].content.decode()) == {
        "token": ["refresh-token"],
        "token_type_hint": ["refresh_token"],
        "client_id": ["oaiapp_test-client"],
    }
    assert not store.path.exists()
    client.close()


def test_revoke_reads_profile_and_revokes_while_holding_refresh_lock(tmp_path, monkeypatch):
    store = CredentialStore(tmp_path / "siwc" / "credentials.json")
    store.save(_profile())
    original_locked = store.locked
    lock_held = threading.Event()

    @contextmanager
    def tracking_lock():
        with original_locked():
            lock_held.set()
            try:
                yield
            finally:
                lock_held.clear()

    original_load = store.load

    def load_while_locked():
        assert lock_held.is_set(), "revoke must read the refresh token under the shared lock"
        return original_load()

    monkeypatch.setattr(store, "locked", tracking_lock)
    monkeypatch.setattr(store, "load", load_while_locked)

    def handle(request):
        assert lock_held.is_set(), "revoke must keep the shared lock through the remote request"
        if request.url == DISCOVERY_URL:
            return httpx.Response(200, json={"revocation_endpoint": "https://auth.openai.com/api/accounts/oauth/revoke"})
        return httpx.Response(200)

    client = httpx.Client(transport=httpx.MockTransport(handle))

    store.revoke(client=client)

    assert not store.path.exists()
    client.close()


def _completed_sse(text="hello"):
    response = {
        "id": "resp-test",
        "object": "response",
        "status": "completed",
        "model": "gpt-6.2-sol",
        "output": [{"id": "msg-test", "type": "message", "role": "assistant", "content": [{"type": "output_text", "text": text, "annotations": []}]}],
        "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2},
    }
    return (
        'event: response.created\ndata: {"type":"response.created","response":{"id":"resp-test","object":"response","status":"in_progress"}}\n\n'
        f'event: response.output_text.delta\ndata: {{"type":"response.output_text.delta","item_id":"msg-test","output_index":0,"content_index":0,"delta":"{text}"}}\n\n'
        f'event: response.completed\ndata: {json.dumps({"type": "response.completed", "response": response})}\n\n'
    ).encode()


def _function_call_sse():
    function_call = {
        "id": "fc-test",
        "type": "function_call",
        "status": "completed",
        "call_id": "call-test",
        "name": "lookup",
        "arguments": '{"query":"test"}',
    }
    response = {
        "id": "resp-tool-test",
        "object": "response",
        "status": "completed",
        "model": "gpt-6.2-sol",
        "output": [function_call],
        "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2},
    }
    events = [
        {"type": "response.created", "response": {"id": "resp-tool-test", "object": "response", "status": "in_progress"}},
        {"type": "response.output_item.added", "output_index": 0, "item": {**function_call, "arguments": ""}},
        {"type": "response.function_call_arguments.delta", "item_id": "fc-test", "output_index": 0, "delta": '{"query":"test"}'},
        {"type": "response.function_call_arguments.done", "item_id": "fc-test", "output_index": 0, "arguments": '{"query":"test"}'},
        {"type": "response.output_item.done", "output_index": 0, "item": function_call},
        {"type": "response.completed", "response": response},
    ]
    return "\n".join(f"event: {event['type']}\ndata: {json.dumps(event)}\n" for event in events).encode() + b"\n"


def test_siwc_provider_sends_only_official_streaming_nonstored_responses_request(tmp_path, monkeypatch):
    store = CredentialStore(tmp_path / "siwc" / "credentials.json")
    store.save(_profile())
    monkeypatch.setenv("DEER_FLOW_SIWC_CREDENTIAL_PATH", str(store.path))
    requests = []
    real_client = httpx.Client

    def handle(request):
        requests.append((request, json.loads(request.read())))
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=_completed_sse())

    class MockClient(real_client):
        def __init__(self, *args, **kwargs):
            kwargs["transport"] = httpx.MockTransport(handle)
            super().__init__(*args, **kwargs)

    monkeypatch.setattr("deerflow.models.siwc_provider.httpx.Client", MockClient)
    model = SIWCChatModel(model="gpt-6.2-sol")

    result = model.invoke("Say hello")

    assert result.text == "hello"
    assert len(requests) == 1
    request, payload = requests[0]
    assert str(request.url) == "https://api.openai.com/v1/responses"
    assert request.headers["authorization"] == "Bearer access-token"
    assert payload["stream"] is True
    assert payload["store"] is False


def test_siwc_provider_uses_responses_function_tools_and_returns_tool_call(tmp_path, monkeypatch):
    store = CredentialStore(tmp_path / "siwc" / "credentials.json")
    store.save(_profile())
    monkeypatch.setenv("DEER_FLOW_SIWC_CREDENTIAL_PATH", str(store.path))
    requests = []
    real_client = httpx.Client

    def handle(request):
        requests.append(json.loads(request.read()))
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=_function_call_sse())

    class MockClient(real_client):
        def __init__(self, *args, **kwargs):
            kwargs["transport"] = httpx.MockTransport(handle)
            super().__init__(*args, **kwargs)

    monkeypatch.setattr("deerflow.models.siwc_provider.httpx.Client", MockClient)
    model = SIWCChatModel(model="gpt-6.2-sol")
    tools = [{"type": "function", "function": {"name": "lookup", "description": "Search", "parameters": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]}}}]

    result = model.bind_tools(tools).invoke("Look up test")

    assert result.tool_calls == [{"name": "lookup", "args": {"query": "test"}, "id": "call-test", "type": "tool_call"}]
    assert requests[0]["tools"][0]["name"] == "lookup"
    assert requests[0]["stream"] is True
    assert requests[0]["store"] is False


@pytest.mark.anyio
async def test_siwc_provider_async_path_uses_official_endpoint_and_dynamic_bearer(tmp_path, monkeypatch):
    store = CredentialStore(tmp_path / "siwc" / "credentials.json")
    store.save(_profile())
    monkeypatch.setenv("DEER_FLOW_SIWC_CREDENTIAL_PATH", str(store.path))
    requests = []
    real_async_client = httpx.AsyncClient

    async def handle(request):
        requests.append((request, json.loads(await request.aread())))
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=_completed_sse())

    class MockAsyncClient(real_async_client):
        def __init__(self, *args, **kwargs):
            kwargs["transport"] = httpx.MockTransport(handle)
            super().__init__(*args, **kwargs)

    monkeypatch.setattr("deerflow.models.siwc_provider.httpx.AsyncClient", MockAsyncClient)
    model = SIWCChatModel(model="gpt-6.2-sol")

    result = await model.ainvoke("Say hello")

    assert result.text == "hello"
    request, payload = requests[0]
    assert str(request.url) == "https://api.openai.com/v1/responses"
    assert request.headers["authorization"] == "Bearer access-token"
    assert payload["stream"] is True
    assert payload["store"] is False


def test_siwc_provider_rejects_incomplete_terminal_response(tmp_path, monkeypatch):
    store = CredentialStore(tmp_path / "siwc" / "credentials.json")
    store.save(_profile())
    monkeypatch.setenv("DEER_FLOW_SIWC_CREDENTIAL_PATH", str(store.path))
    incomplete = {"type": "response.incomplete", "response": {"id": "resp-incomplete", "object": "response", "status": "incomplete", "model": "gpt-6.2-sol", "output": [], "usage": {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0}}}
    body = f"event: response.incomplete\ndata: {json.dumps(incomplete)}\n\n".encode()
    real_client = httpx.Client

    class MockClient(real_client):
        def __init__(self, *args, **kwargs):
            kwargs["transport"] = httpx.MockTransport(lambda request: httpx.Response(200, headers={"content-type": "text/event-stream"}, content=body))
            super().__init__(*args, **kwargs)

    monkeypatch.setattr("deerflow.models.siwc_provider.httpx.Client", MockClient)
    model = SIWCChatModel(model="gpt-6.2-sol")

    with pytest.raises(SiwcResponseError, match="incomplete"):
        model.invoke("Say hello")


def test_siwc_provider_rejects_non_official_endpoint_and_api_key(tmp_path, monkeypatch):
    store = CredentialStore(tmp_path / "siwc" / "credentials.json")
    store.save(_profile())
    monkeypatch.setenv("DEER_FLOW_SIWC_CREDENTIAL_PATH", str(store.path))

    with pytest.raises(ValueError, match="official OpenAI endpoint"):
        SIWCChatModel(model="gpt-6.2-sol", base_url="https://proxy.example/v1")
    with pytest.raises(ValueError, match="does not accept API keys"):
        SIWCChatModel(model="gpt-6.2-sol", api_key="paid-api-key")


def test_siwc_provider_rejects_stream_without_response_completed(tmp_path, monkeypatch):
    store = CredentialStore(tmp_path / "siwc" / "credentials.json")
    store.save(_profile())
    monkeypatch.setenv("DEER_FLOW_SIWC_CREDENTIAL_PATH", str(store.path))
    real_client = httpx.Client
    failed_body = b'event: response.output_text.delta\ndata: {"type":"response.output_text.delta","item_id":"msg-test","output_index":0,"content_index":0,"delta":"partial"}\n\n'

    class MockClient(real_client):
        def __init__(self, *args, **kwargs):
            kwargs["transport"] = httpx.MockTransport(lambda request: httpx.Response(200, headers={"content-type": "text/event-stream"}, content=failed_body))
            super().__init__(*args, **kwargs)

    monkeypatch.setattr("deerflow.models.siwc_provider.httpx.Client", MockClient)
    model = SIWCChatModel(model="gpt-6.2-sol")

    with pytest.raises(SiwcResponseError, match="response.completed"):
        model.invoke("Say hello")


def test_siwc_login_uses_loopback_pkce_and_explicit_deerflow_identity():
    authorization = build_authorization_request("urn:uuid:vm-test-host")
    parsed = httpx.URL(authorization.url)
    query = dict(parsed.params)

    assert str(parsed).startswith("https://auth.openai.com/api/accounts/authorize?")
    assert query["client_id"] == "dynamic_agent_client"
    assert query["agent_name_hint"] == "DeerFlow"
    assert query["ext_agent_host_id"] == "urn:uuid:vm-test-host"
    assert query["redirect_uri"].startswith("http://127.0.0.1:")
    assert query["redirect_uri"].endswith("/auth/callback")
    assert query["code_challenge_method"] == "S256"
    expected_challenge = base64.urlsafe_b64encode(hashlib.sha256(authorization.code_verifier.encode()).digest()).rstrip(b"=").decode()
    assert query["code_challenge"] == expected_challenge
    assert query["scope"] == "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct"
    assert authorization.code_verifier not in authorization.url


def test_siwc_callback_requires_matching_state_and_issued_client_id():
    callback = "http://127.0.0.1:1455/auth/callback?code=one-time-code&state=state-ok&client_id=oaiapp_issued"

    code, client_id = validate_callback_params(callback, expected_state="state-ok", requested_client_id=None)

    assert (code, client_id) == ("one-time-code", "oaiapp_issued")
    with pytest.raises(SiwcAuthError, match="state"):
        validate_callback_params(callback.replace("state-ok", "attacker"), expected_state="state-ok", requested_client_id=None)
    with pytest.raises(SiwcAuthError, match="issued client_id"):
        validate_callback_params(callback.replace("&client_id=oaiapp_issued", ""), expected_state="state-ok", requested_client_id=None)
    with pytest.raises(SiwcAuthError, match="different client_id"):
        validate_callback_params(callback, expected_state="state-ok", requested_client_id="oaiapp_other")


def test_siwc_signin_exchanges_code_and_verifies_openid_identity_and_scope():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    public_jwk.update({"kid": "signin-key", "use": "sig", "alg": "RS256"})
    authorization = build_authorization_request("urn:uuid:vm-test-host", redirect_uri="http://127.0.0.1:1455/auth/callback")
    issued_client_id = "oaiapp_issued"
    id_token = jwt.encode(
        {
            "iss": "https://auth.openai.com",
            "aud": issued_client_id,
            "sub": "owner-subject",
            "email": "owner@example.test",
            "nonce": authorization.nonce,
            "iat": int(time.time()),
            "exp": int(time.time()) + 600,
        },
        private_key,
        algorithm="RS256",
        headers={"kid": "signin-key"},
    )
    requests = []

    def handle(request):
        requests.append(request)
        if request.url == httpx.URL(DISCOVERY_URL):
            return httpx.Response(200, json={"issuer": "https://auth.openai.com", "token_endpoint": "https://auth.openai.com/api/accounts/oauth/token", "jwks_uri": "https://auth.openai.com/.well-known/jwks.json"})
        if request.url.path == "/api/accounts/oauth/token":
            assert "client_secret" not in request.content.decode()
            assert "grant_type=authorization_code" in request.content.decode()
            assert f"code_verifier={authorization.code_verifier}" in request.content.decode()
            return httpx.Response(200, json={"access_token": "access", "refresh_token": "refresh", "id_token": id_token, "expires_in": 3600, "scope": " ".join(sorted(REQUIRED_SCOPES))})
        if request.url.path == "/.well-known/jwks.json":
            return httpx.Response(200, json={"keys": [public_jwk]})
        raise AssertionError(f"unexpected SIWC request: {request.url}")

    callback = f"{authorization.redirect_uri}?code=one-time-code&state={authorization.state}&client_id={issued_client_id}"
    with httpx.Client(transport=httpx.MockTransport(handle), follow_redirects=False) as client:
        profile = complete_authorization(callback, authorization, client=client)

    assert profile["client_id"] == issued_client_id
    assert profile["subject"] == "owner-subject"
    assert profile["email"] == "owner@example.test"
    assert profile["ext_agent_host_id"] == "urn:uuid:vm-test-host"
    assert profile["scopes"] == sorted(REQUIRED_SCOPES)
    assert len(requests) == 3


def test_siwc_import_revalidates_signed_subject_and_scope():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    public_jwk.update({"kid": "import-key", "use": "sig", "alg": "RS256"})
    id_token = jwt.encode(
        {"iss": "https://auth.openai.com", "aud": "oaiapp_import", "sub": "owner-subject", "email": "owner@example.test", "iat": int(time.time()), "exp": int(time.time()) + 600},
        private_key,
        algorithm="RS256",
        headers={"kid": "import-key"},
    )
    profile = _profile(client_id="oaiapp_import", subject="owner-subject", email="owner@example.test", id_token=id_token, ext_agent_host_id="urn:uuid:vm-test-host")

    def handle(request):
        if request.url == httpx.URL(DISCOVERY_URL):
            return httpx.Response(200, json={"issuer": "https://auth.openai.com", "jwks_uri": "https://auth.openai.com/.well-known/jwks.json"})
        return httpx.Response(200, json={"keys": [public_jwk]})

    with httpx.Client(transport=httpx.MockTransport(handle), follow_redirects=False) as client:
        imported = complete_import_profile(profile, client=client)
        with pytest.raises(SiwcAuthError, match="identity"):
            complete_import_profile({**profile, "subject": "other-subject"}, client=client)

    assert imported["subject"] == "owner-subject"


def test_siwc_import_accepts_profile_from_stdin(monkeypatch):
    monkeypatch.setattr("deerflow.siwc_cli.sys.stdin", io.StringIO('{"subject":"owner-subject"}'))

    assert _read_profile("-") == {"subject": "owner-subject"}

"""Owner-operated Sign in with ChatGPT flow and VM profile management."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import secrets
import sys
import threading
import time
import webbrowser
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx

from deerflow.siwc_auth import (
    DISCOVERY_URL,
    ISSUER,
    RESOURCE,
    CredentialStore,
    SiwcAuthError,
    require_direct_use_scope,
    validate_id_token,
)

AUTHORIZE_URL = f"{ISSUER}/api/accounts/authorize"
CALLBACK_PATH = "/auth/callback"
OAUTH_SCOPES = "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct"
CALLBACK_WAIT_SECONDS = 300
DEFAULT_LOCAL_PROFILE = Path.home() / ".local" / "share" / "deer-flow-siwc" / "profile.json"


@dataclass(frozen=True)
class AuthorizationRequest:
    url: str
    redirect_uri: str
    state: str
    nonce: str
    code_verifier: str
    host_id: str
    requested_client_id: str | None


def build_authorization_request(
    host_id: str,
    *,
    redirect_uri: str = "http://127.0.0.1:1455/auth/callback",
    client_id: str | None = None,
) -> AuthorizationRequest:
    """Build the official loopback Authorization Code + PKCE request."""
    if not host_id.startswith("urn:uuid:"):
        raise ValueError("ext_agent_host_id must be the stable VM urn:uuid value")
    parsed_redirect = urlsplit(redirect_uri)
    if (
        parsed_redirect.scheme != "http"
        or parsed_redirect.hostname != "127.0.0.1"
        or parsed_redirect.port is None
        or parsed_redirect.username is not None
        or parsed_redirect.password is not None
        or parsed_redirect.query
        or parsed_redirect.fragment
        or parsed_redirect.path != CALLBACK_PATH
    ):
        raise ValueError("SIWC callback must use http://127.0.0.1:<port>/auth/callback")
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
    query = {
        "client_id": client_id or "dynamic_agent_client",
        "response_type": "code",
        "redirect_uri": redirect_uri,
        "scope": OAUTH_SCOPES,
        "resource": RESOURCE,
        "state": state,
        "nonce": nonce,
        "code_challenge_method": "S256",
        "code_challenge": challenge,
        "ext_agent_host_id": host_id,
    }
    if client_id is None:
        query["agent_name_hint"] = "DeerFlow"
    return AuthorizationRequest(
        url=f"{AUTHORIZE_URL}?{urlencode(query)}",
        redirect_uri=redirect_uri,
        state=state,
        nonce=nonce,
        code_verifier=verifier,
        host_id=host_id,
        requested_client_id=client_id,
    )


def validate_callback_params(
    callback_url: str,
    *,
    expected_state: str,
    requested_client_id: str | None,
    expected_redirect_uri: str | None = None,
) -> tuple[str, str]:
    """Validate state and client binding before exchanging a callback code."""
    parsed = urlsplit(callback_url)
    if parsed.scheme != "http" or parsed.hostname != "127.0.0.1" or parsed.path != CALLBACK_PATH:
        raise SiwcAuthError("SIWC callback did not use the expected loopback path")
    if expected_redirect_uri is not None and f"{parsed.scheme}://{parsed.netloc}{parsed.path}" != expected_redirect_uri:
        raise SiwcAuthError("SIWC callback URI does not match the authorization request")
    query = parse_qs(parsed.query, keep_blank_values=True, strict_parsing=False)
    if len(query.get("state", [])) != 1 or not secrets.compare_digest(query["state"][0], expected_state):
        raise SiwcAuthError("SIWC callback state did not match the pending authorization")
    errors = query.get("error", [])
    if errors:
        if len(errors) != 1 or errors[0] != "access_denied":
            raise SiwcAuthError("SIWC authorization returned an OAuth error")
        raise SiwcAuthError("ChatGPT sign-in was declined; no credentials were saved")
    codes = query.get("code", [])
    if len(codes) != 1 or not codes[0]:
        raise SiwcAuthError("SIWC callback did not contain one authorization code")
    returned_ids = query.get("client_id", [])
    if len(returned_ids) > 1:
        raise SiwcAuthError("SIWC callback contained multiple client IDs")
    returned_id = returned_ids[0] if returned_ids else None
    if requested_client_id is None:
        if not returned_id or returned_id == "dynamic_agent_client":
            raise SiwcAuthError("SIWC registration did not return an issued client_id")
        issued_client_id = returned_id
    else:
        if returned_id and returned_id != requested_client_id:
            raise SiwcAuthError("SIWC callback returned a different client_id")
        issued_client_id = requested_client_id
    return codes[0], issued_client_id


def complete_authorization(
    callback_url: str,
    authorization: AuthorizationRequest,
    *,
    client: httpx.Client | None = None,
    expected_subject: str | None = None,
) -> dict[str, Any]:
    """Exchange a validated loopback code and build a verified profile."""
    code, client_id = validate_callback_params(
        callback_url,
        expected_state=authorization.state,
        requested_client_id=authorization.requested_client_id,
        expected_redirect_uri=authorization.redirect_uri,
    )
    owned_client = client is None
    client = client or httpx.Client(timeout=30.0, follow_redirects=False, trust_env=False)
    try:
        discovery_response = client.get(DISCOVERY_URL)
        discovery_response.raise_for_status()
        discovery = discovery_response.json()
        if discovery.get("issuer") != ISSUER:
            raise SiwcAuthError("OpenAI discovery issuer is not trusted")
        token_endpoint = _trusted_openai_url(discovery.get("token_endpoint"), "token")
        jwks_uri = _trusted_openai_url(discovery.get("jwks_uri"), "JWKS")
        token_response = client.post(
            token_endpoint,
            data={
                "grant_type": "authorization_code",
                "client_id": client_id,
                "code": code,
                "code_verifier": authorization.code_verifier,
                "redirect_uri": authorization.redirect_uri,
                "resource": RESOURCE,
            },
        )
        token_response.raise_for_status()
        token_data = token_response.json()
        access_token = token_data.get("access_token")
        refresh_token = token_data.get("refresh_token")
        id_token = token_data.get("id_token")
        expires_in = token_data.get("expires_in")
        if not all(isinstance(value, str) and value for value in (access_token, refresh_token, id_token)):
            raise SiwcAuthError("OpenAI token response was incomplete")
        if not isinstance(expires_in, int) or expires_in <= 0:
            raise SiwcAuthError("OpenAI token response had an invalid expiry")
        try:
            scopes = require_direct_use_scope(token_data.get("scope", ""))
        except ValueError as exc:
            raise SiwcAuthError(str(exc)) from exc
        jwks_response = client.get(jwks_uri)
        jwks_response.raise_for_status()
        claims = validate_id_token(id_token, jwks_response.json(), client_id=client_id, nonce=authorization.nonce)
        if expected_subject is not None and claims["sub"] != expected_subject:
            raise SiwcAuthError("Signed-in ChatGPT account did not match the selected account")
        email = claims.get("email")
        if email is not None and not isinstance(email, str):
            raise SiwcAuthError("OpenAI ID token contained an invalid email claim")
        return {
            "client_id": client_id,
            "subject": claims["sub"],
            "issuer": ISSUER,
            "id_token": id_token,
            "access_token": access_token,
            "refresh_token": refresh_token,
            "email": email,
            "scopes": sorted(scopes),
            "expires_at": time.time() + expires_in,
            "token_type": token_data.get("token_type", "Bearer"),
            "ext_agent_host_id": authorization.host_id,
        }
    except httpx.HTTPError as exc:
        raise SiwcAuthError(f"OpenAI SIWC sign-in failed ({exc.__class__.__name__})") from exc
    finally:
        if owned_client:
            client.close()


def _trusted_openai_url(value: Any, label: str) -> str:
    parsed = urlsplit(value if isinstance(value, str) else "")
    if parsed.scheme != "https" or parsed.hostname != "auth.openai.com" or parsed.username or parsed.password:
        raise SiwcAuthError(f"OpenAI discovery returned an untrusted {label} endpoint")
    return value


class _LoopbackCallbackHandler(BaseHTTPRequestHandler):
    callback_url: str | None = None
    done: threading.Event | None = None

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        host = self.headers.get("Host", "").split(":", 1)[0]
        if host != "127.0.0.1" or urlsplit(self.path).path != CALLBACK_PATH:
            self.send_error(404)
            return
        type(self).callback_url = f"http://127.0.0.1:{self.server.server_port}{self.path}"
        body = b"Sign-in callback received. You may close this tab and return to DeerFlow setup.\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)
        assert type(self).done is not None
        type(self).done.set()

    def log_message(self, format: str, *args: Any) -> None:
        return


def _run_login(args: argparse.Namespace) -> int:
    host_id = args.host_id
    callback = _LoopbackCallbackHandler
    callback.callback_url = None
    callback.done = threading.Event()
    server = HTTPServer(("127.0.0.1", 0), callback)
    server.timeout = 1.0
    redirect_uri = f"http://127.0.0.1:{server.server_port}{CALLBACK_PATH}"
    authorization = build_authorization_request(host_id, redirect_uri=redirect_uri, client_id=args.client_id)
    print("Откроется официальный вход ChatGPT. Проверьте, что выдаёте разрешение приложению DeerFlow и нужные scope.")
    if not webbrowser.open(authorization.url):
        print(f"Откройте в браузере: {authorization.url}")
    print("Ожидаю возврат браузера на этот компьютер (до 5 минут)…")
    deadline = time.monotonic() + CALLBACK_WAIT_SECONDS
    try:
        while not callback.done.is_set() and time.monotonic() < deadline:
            server.handle_request()
        if callback.callback_url is None:
            raise SiwcAuthError("Loopback sign-in timed out; no credentials were saved")
        profile = complete_authorization(
            callback.callback_url,
            authorization,
            expected_subject=args.expected_subject,
        )
        saved = CredentialStore(args.output).save(profile)
        print(f"Профиль сохранён локально с правами 0600: {args.output}")
        print(f"Зарегистрированный client_id: {saved['client_id']}; разрешённые scope проверены.")
        print("Не отправляйте этот файл в чат или GitHub; передавайте на VM только защищённым SSH-каналом.")
        return 0
    finally:
        server.server_close()


def _read_profile(source: str) -> dict[str, Any]:
    try:
        if source == "-":
            raw = sys.stdin.read()
        else:
            path = Path(source)
            info = path.lstat()
            if not path.is_file() or path.is_symlink() or info.st_mode & 0o077:
                raise SiwcAuthError("Transferred SIWC profile file must be regular and mode 0600")
            raw = path.read_text(encoding="utf-8")
        profile = json.loads(raw)
    except SiwcAuthError:
        raise
    except (OSError, json.JSONDecodeError) as exc:
        raise SiwcAuthError("SIWC profile input is missing or invalid JSON") from exc
    if not isinstance(profile, dict):
        raise SiwcAuthError("SIWC profile input must be a JSON object")
    return profile


def _run_import(args: argparse.Namespace) -> int:
    store = CredentialStore()
    profile = _read_profile(args.source)
    host_id = store.prepare_host_id()
    if profile.get("ext_agent_host_id") != host_id:
        raise SiwcAuthError("SIWC profile belongs to a different host_id; request a new owner sign-in for this VM")
    saved = complete_import_profile(profile)
    store.save(saved)
    print(f"SIWC профиль установлен для subject {saved['subject']} и host_id; файл закрыт режимом 0600.")
    return 0


def complete_import_profile(profile: dict[str, Any], *, client: httpx.Client | None = None) -> dict[str, Any]:
    """Re-validate scopes and signed ID token before a transferred profile is installed."""
    from deerflow.siwc_auth import _validate_profile

    normalized = _validate_profile(profile)
    owned_client = client is None
    client = client or httpx.Client(timeout=30.0, follow_redirects=False, trust_env=False)
    try:
        response = client.get(DISCOVERY_URL)
        response.raise_for_status()
        discovery = response.json()
        if discovery.get("issuer") != ISSUER:
            raise SiwcAuthError("OpenAI discovery issuer is not trusted")
        jwks_uri = _trusted_openai_url(discovery.get("jwks_uri"), "JWKS")
        jwks_response = client.get(jwks_uri)
        jwks_response.raise_for_status()
        claims = validate_id_token(normalized["id_token"], jwks_response.json(), client_id=normalized["client_id"])
        if claims["sub"] != normalized["subject"] or claims.get("email") != normalized.get("email"):
            raise SiwcAuthError("Transferred SIWC profile identity did not match its signed ID token")
        return normalized
    except httpx.HTTPError as exc:
        raise SiwcAuthError(f"OpenAI SIWC import validation failed ({exc.__class__.__name__})") from exc
    finally:
        if owned_client:
            client.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="DeerFlow Sign in with ChatGPT profile manager")
    commands = parser.add_subparsers(dest="command", required=True)
    login = commands.add_parser("login", help="complete official ChatGPT sign-in on this computer")
    login.add_argument("--host-id", required=True)
    login.add_argument("--output", default=str(DEFAULT_LOCAL_PROFILE))
    login.add_argument("--client-id", help="issued client_id for reauthorization")
    login.add_argument("--expected-subject", help="reject a different account during reauthorization")
    login.set_defaults(handler=_run_login)
    host = commands.add_parser("host-id", help="print or create this VM's stable SIWC host ID")
    host.set_defaults(handler=lambda _: print(CredentialStore().prepare_host_id()) or 0)
    import_cmd = commands.add_parser("import", help="verify and install a locally authorized profile")
    import_cmd.add_argument("source", help="profile path or '-' to read the profile from stdin")
    import_cmd.set_defaults(handler=_run_import)
    status = commands.add_parser("status", help="show sanitized SIWC connection status")
    status.set_defaults(handler=lambda _: _print_status())
    models = commands.add_parser("models", help="list models available to the signed-in account")
    models.set_defaults(handler=lambda _: _print_models())
    revoke = commands.add_parser("revoke", help="revoke the ChatGPT session and remove local credentials")
    revoke.set_defaults(handler=lambda _: _run_revoke())
    args = parser.parse_args(argv)
    try:
        if args.command == "login" and args.client_id and not args.expected_subject:
            raise ValueError("reauthorization requires --expected-subject to prevent replacing the selected ChatGPT account")
        result = args.handler(args)
        return int(result or 0)
    except (SiwcAuthError, ValueError) as exc:
        print(f"Ошибка SIWC: {exc}", file=sys.stderr)
        return 2


def _print_status() -> int:
    profile = CredentialStore().load()
    print(json.dumps({key: profile.get(key) for key in ("client_id", "subject", "issuer", "email", "scopes", "expires_at", "ext_agent_host_id")}, ensure_ascii=False, indent=2))
    return 0


def _print_models() -> int:
    models = CredentialStore().list_models()
    print(json.dumps(models, ensure_ascii=False, indent=2))
    return 0


def _run_revoke() -> int:
    CredentialStore().revoke()
    print("Сессия отозвана, локальный профиль удалён.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

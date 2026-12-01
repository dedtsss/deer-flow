"""Local Sign in with ChatGPT credentials for one owner-controlled DeerFlow VM."""

from __future__ import annotations

import json
import os
import stat
import tempfile
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import urlparse

import httpx
import jwt

ISSUER = "https://auth.openai.com"
DISCOVERY_URL = f"{ISSUER}/.well-known/openid-configuration"
TOKEN_URL = f"{ISSUER}/api/accounts/oauth/token"
RESOURCE = "https://api.openai.com/v1"
API_BASE_URL = "https://api.openai.com/v1"
REQUIRED_SCOPES = frozenset({"openid", "profile", "email", "offline_access", "resource.invoke", "chatgpt.tokens.use.direct"})
REFRESH_SKEW_SECONDS = 60


class SiwcAuthError(RuntimeError):
    """An OAuth profile is missing, invalid, expired, or not permitted for inference."""


class ReauthenticationRequired(SiwcAuthError):
    """The renewable SIWC session cannot be refreshed and needs user consent again."""


def _runtime_home() -> Path:
    """Resolve runtime storage without importing DeerFlow's full config package."""
    if env_home := os.getenv("DEER_FLOW_HOME"):
        return Path(env_home).resolve()

    env_root = os.getenv("DEER_FLOW_PROJECT_ROOT")
    root = Path(env_root).resolve() if env_root else Path.cwd().resolve()
    if not root.exists():
        raise ValueError(f"DEER_FLOW_PROJECT_ROOT is set to '{env_root}', but the resolved path '{root}' does not exist.")
    if not root.is_dir():
        raise ValueError(f"DEER_FLOW_PROJECT_ROOT is set to '{env_root}', but the resolved path '{root}' is not a directory.")
    return root / ".deer-flow"


def require_direct_use_scope(scopes: str | list[str] | tuple[str, ...] | set[str]) -> frozenset[str]:
    """Parse granted scopes and fail closed unless plan inference is authorized."""
    parsed = frozenset(scopes.split()) if isinstance(scopes, str) else frozenset(scopes)
    if not all(isinstance(scope, str) for scope in parsed):
        raise ValueError("Granted OAuth scopes must be strings")
    missing = REQUIRED_SCOPES.difference(parsed)
    if "chatgpt.tokens.use.direct" in missing:
        raise ValueError("ChatGPT plan usage requires the chatgpt.tokens.use.direct scope")
    if missing:
        raise ValueError(f"SIWC profile is missing required scopes: {', '.join(sorted(missing))}")
    return parsed


def validate_id_token(id_token: str, jwks: dict[str, Any], *, client_id: str, nonce: str | None = None) -> dict[str, Any]:
    """Verify an OpenAI ID token against the published JWKS and expected client."""
    try:
        header = jwt.get_unverified_header(id_token)
    except jwt.InvalidTokenError as exc:
        raise SiwcAuthError("OpenAI returned an invalid ID token") from exc
    key_id = header.get("kid")
    key_data = next(
        (
            key
            for key in jwks.get("keys", [])
            if key.get("kid") == key_id and key.get("use", "sig") == "sig" and key.get("alg", "RS256") == "RS256" and key.get("kty") == "RSA"
        ),
        None,
    )
    if key_data is None or header.get("alg") != "RS256":
        raise SiwcAuthError("OpenAI ID token signing key is not trusted")
    try:
        claims = jwt.decode(
            id_token,
            jwt.PyJWK.from_dict(key_data, algorithm="RS256").key,
            algorithms=["RS256"],
            audience=client_id,
            issuer=ISSUER,
            options={"require": ["exp", "iat", "iss", "aud", "sub"]},
        )
    except jwt.InvalidTokenError as exc:
        raise SiwcAuthError("OpenAI ID token validation failed") from exc
    audiences = claims.get("aud")
    audience_count = len(audiences) if isinstance(audiences, list) else 1
    authorized_party = claims.get("azp")
    if (
        (audience_count > 1 and authorized_party != client_id)
        or (authorized_party is not None and authorized_party != client_id)
    ):
        raise SiwcAuthError("OpenAI ID token authorized party does not match the client")
    if not isinstance(claims.get("sub"), str) or not claims["sub"].strip():
        raise SiwcAuthError("OpenAI ID token has no subject")
    if nonce is not None and claims.get("nonce") != nonce:
        raise SiwcAuthError("OpenAI ID token nonce does not match the authorization request")
    return claims


def _validate_profile(profile: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(profile, dict):
        raise ValueError("SIWC credential profile must be an object")
    required = ("client_id", "subject", "issuer", "id_token", "access_token", "refresh_token", "expires_at")
    if any(not isinstance(profile.get(key), str) or not profile[key].strip() for key in required[:-1]):
        raise ValueError("SIWC credential profile is incomplete")
    if profile["client_id"] == "dynamic_agent_client":
        raise ValueError("The issued SIWC client_id is required; dynamic_agent_client is only for first registration")
    if profile["issuer"] != ISSUER:
        raise ValueError("SIWC credential profile issuer is not trusted")
    try:
        expires_at = float(profile["expires_at"])
    except (TypeError, ValueError) as exc:
        raise ValueError("SIWC credential profile has an invalid expiry") from exc
    if expires_at <= 0:
        raise ValueError("SIWC credential profile has an invalid expiry")
    scopes = require_direct_use_scope(profile.get("scopes", []))
    normalized = dict(profile)
    normalized["scopes"] = sorted(scopes)
    normalized["expires_at"] = expires_at
    normalized["token_type"] = "Bearer"
    return normalized


class CredentialStore:
    """One protected local SIWC profile, with a stable host ID and refresh lock."""

    def __init__(self, path: str | os.PathLike[str] | None = None):
        configured_path = os.getenv("DEER_FLOW_SIWC_CREDENTIAL_PATH")
        if path is None and configured_path is None:
            configured_path = _runtime_home() / "siwc" / "credentials.json"
        selected_path = path or configured_path
        self.path = Path(selected_path).expanduser()
        self.host_id_path = self.path.parent / "host_id"
        self.lock_path = self.path.parent / "credentials.lock"

    def prepare_host_id(self) -> str:
        self._ensure_private_directory()
        if self.host_id_path.exists() or self.host_id_path.is_symlink():
            return self._read_private_text(self.host_id_path).strip()
        host_id = f"urn:uuid:{uuid.uuid4()}"
        self._atomic_write(self.host_id_path, (host_id + "\n").encode("utf-8"))
        return host_id

    def save(self, profile: dict[str, Any]) -> dict[str, Any]:
        normalized = _validate_profile(profile)
        normalized["ext_agent_host_id"] = profile.get("ext_agent_host_id") or self.prepare_host_id()
        self._ensure_private_directory()
        self._atomic_write(self.path, (json.dumps(normalized, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8"))
        return normalized

    def load(self) -> dict[str, Any]:
        raw = self._read_private_text(self.path)
        try:
            profile = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise SiwcAuthError("Local SIWC credential profile is not valid JSON") from exc
        try:
            return _validate_profile(profile)
        except ValueError as exc:
            raise SiwcAuthError(str(exc)) from exc

    @contextmanager
    def locked(self) -> Iterator[None]:
        self._ensure_private_directory()
        fd = os.open(self.lock_path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            os.fchmod(fd, 0o600)
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def access_token(self, *, now: float | None = None, client: httpx.Client | None = None) -> str:
        """Return a fresh token and serialize all refresh-token rotations."""
        current_time = time.time() if now is None else now
        with self.locked():
            profile = self.load()
            if profile["expires_at"] > current_time + REFRESH_SKEW_SECONDS:
                return profile["access_token"]
            if not profile.get("refresh_token"):
                raise ReauthenticationRequired("SIWC session expired; sign in again with ChatGPT")
            owned_client = client is None
            client = client or httpx.Client(timeout=30.0, follow_redirects=False, trust_env=False)
            try:
                response = client.post(
                    TOKEN_URL,
                    data={
                        "grant_type": "refresh_token",
                        "refresh_token": profile["refresh_token"],
                        "client_id": profile["client_id"],
                        "resource": RESOURCE,
                    },
                )
                if response.status_code == 400:
                    body = response.json() if response.content else {}
                    if body.get("error") == "invalid_grant":
                        raise ReauthenticationRequired("SIWC refresh was rejected; sign in again with ChatGPT")
                response.raise_for_status()
                token_data = response.json()
                if "scope" in token_data:
                    try:
                        scopes = require_direct_use_scope(token_data["scope"])
                    except ValueError as exc:
                        raise SiwcAuthError(str(exc)) from exc
                else:
                    scopes = frozenset(profile["scopes"])
                access_token = token_data.get("access_token")
                refresh_token = token_data.get("refresh_token")
                expires_in = token_data.get("expires_in")
                if not all(isinstance(value, str) and value for value in (access_token, refresh_token)) or not isinstance(expires_in, int) or expires_in <= 0:
                    raise SiwcAuthError("OpenAI returned an incomplete SIWC refresh response")
                updated = dict(profile)
                updated.update(
                    access_token=access_token,
                    refresh_token=refresh_token,
                    expires_at=current_time + expires_in,
                    scopes=sorted(scopes),
                )
                self.save(updated)
                return access_token
            except httpx.HTTPError as exc:
                raise SiwcAuthError(f"OpenAI SIWC refresh failed ({exc.__class__.__name__})") from exc
            finally:
                if owned_client:
                    client.close()

    def list_models(self, *, client: httpx.Client | None = None) -> list[dict[str, str]]:
        owned_client = client is None
        client = client or httpx.Client(timeout=30.0, follow_redirects=False, trust_env=False)
        try:
            response = client.get(f"{API_BASE_URL}/models", headers={"Authorization": f"Bearer {self.access_token(client=client)}"})
            response.raise_for_status()
            models = response.json().get("models", [])
            return [
                {"slug": model["slug"], "display_name": model.get("display_name", model["slug"])}
                for model in models
                if isinstance(model, dict) and model.get("visibility") == "list" and isinstance(model.get("slug"), str)
            ]
        except httpx.HTTPError as exc:
            raise SiwcAuthError(f"OpenAI model catalog request failed ({exc.__class__.__name__})") from exc
        finally:
            if owned_client:
                client.close()

    def revoke(self, *, client: httpx.Client | None = None) -> None:
        """Revoke the renewable session through discovery, then delete local tokens."""
        with self.locked():
            profile = self.load()
            owned_client = client is None
            client = client or httpx.Client(timeout=30.0, follow_redirects=False, trust_env=False)
            try:
                discovery = client.get(DISCOVERY_URL)
                discovery.raise_for_status()
                endpoint = discovery.json().get("revocation_endpoint")
                parsed = urlparse(endpoint or "")
                if parsed.scheme != "https" or parsed.hostname != "auth.openai.com":
                    raise SiwcAuthError("OpenAI discovery returned an untrusted revocation endpoint")
                response = client.post(
                    endpoint,
                    data={"token": profile["refresh_token"], "token_type_hint": "refresh_token", "client_id": profile["client_id"]},
                )
                response.raise_for_status()
                self.path.unlink(missing_ok=True)
            except httpx.HTTPError as exc:
                raise SiwcAuthError(f"OpenAI SIWC revocation failed ({exc.__class__.__name__})") from exc
            finally:
                if owned_client:
                    client.close()

    def _ensure_private_directory(self) -> None:
        parent = self.path.parent
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
            raise SiwcAuthError("SIWC credential directory must be a real directory owned by the DeerFlow service user")
        os.chmod(parent, 0o700)

    def _read_private_text(self, path: Path) -> str:
        try:
            info = path.lstat()
        except FileNotFoundError as exc:
            raise SiwcAuthError("SIWC credential profile is not installed") from exc
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
            raise SiwcAuthError("SIWC credential file must be regular, owned by the DeerFlow service user, and mode 0600")
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            with os.fdopen(fd, "r", encoding="utf-8") as handle:
                return handle.read()
        except OSError as exc:
            raise SiwcAuthError("SIWC credential file could not be read") from exc

    def _atomic_write(self, path: Path, data: bytes) -> None:
        fd, temporary_name = tempfile.mkstemp(prefix=".siwc-", dir=path.parent)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary_name, path)
            directory_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        finally:
            if os.path.exists(temporary_name):
                os.unlink(temporary_name)

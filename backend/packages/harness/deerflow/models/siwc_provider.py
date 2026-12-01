"""ChatGPT plan model provider using SIWC tokens and the public Responses API."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Iterator
from typing import Any

import httpx
from langchain_core.callbacks import AsyncCallbackManagerForLLMRun, CallbackManagerForLLMRun
from langchain_core.messages import BaseMessage
from langchain_core.outputs import ChatGenerationChunk
from langchain_openai import ChatOpenAI
from pydantic import PrivateAttr

from deerflow.siwc_auth import API_BASE_URL, CredentialStore, SiwcAuthError


class SiwcResponseError(SiwcAuthError):
    """A SIWC Responses stream did not complete successfully."""


class _DynamicBearerAuth(httpx.Auth):
    """Refresh and attach the user token for each sync or async API request."""

    def __init__(self, store: CredentialStore):
        self.store = store

    def auth_flow(self, request: httpx.Request) -> Iterator[httpx.Request]:
        request.headers["Authorization"] = f"Bearer {self.store.access_token()}"
        yield request

    async def async_auth_flow(self, request: httpx.Request) -> AsyncIterator[httpx.Request]:
        token = await asyncio.to_thread(self.store.access_token)
        request.headers["Authorization"] = f"Bearer {token}"
        yield request


class SIWCChatModel(ChatOpenAI):
    """One-owner DeerFlow model backed by an explicitly authorized ChatGPT plan."""

    _siwc_store: CredentialStore = PrivateAttr()

    def __init__(self, **kwargs: Any):
        requested_base = kwargs.get("base_url", kwargs.get("openai_api_base"))
        if requested_base and str(requested_base).rstrip("/") != API_BASE_URL:
            raise ValueError("SIWC provider is locked to the official OpenAI endpoint")
        if kwargs.get("api_key") or kwargs.get("openai_api_key"):
            raise ValueError("SIWC provider does not accept API keys; use the separate ChatGPT sign-in")
        if kwargs.get("http_client") is not None or kwargs.get("http_async_client") is not None:
            raise ValueError("SIWC provider does not accept custom HTTP clients")

        store = CredentialStore()
        store.load()  # Fail during model construction, before a run can be accepted.
        auth = _DynamicBearerAuth(store)
        kwargs.pop("openai_api_base", None)
        kwargs.update(
            api_key="siwc-oauth-token-managed-locally",
            base_url=API_BASE_URL,
            http_client=httpx.Client(auth=auth, timeout=120.0, follow_redirects=False, trust_env=False),
            http_async_client=httpx.AsyncClient(auth=auth, timeout=120.0, follow_redirects=False, trust_env=False),
            use_responses_api=True,
            output_version="responses/v1",
            streaming=True,
            store=False,
            max_retries=0,
        )
        super().__init__(**kwargs)
        self._siwc_store = store

    def _get_request_payload(self, input_: Any, *, stop: list[str] | None = None, **kwargs: Any) -> dict[str, Any]:
        payload = super()._get_request_payload(input_, stop=stop, **kwargs)
        if not self._use_responses_api(payload):
            raise SiwcResponseError("SIWC requests must use the official Responses API")
        payload["stream"] = True
        payload["store"] = False
        return payload

    def _stream(self, *args: Any, **kwargs: Any) -> Iterator[ChatGenerationChunk]:
        # ChatOpenAI._stream uses super()._stream_responses(), which bypasses
        # subclass overrides. Route explicitly so terminal SIWC events are checked.
        return self._stream_responses(*args, **kwargs)

    async def _astream(self, *args: Any, **kwargs: Any) -> AsyncIterator[ChatGenerationChunk]:
        async for chunk in self._astream_responses(*args, **kwargs):
            yield chunk

    def _stream_responses(
        self,
        messages: list[BaseMessage],
        stop: list[str] | None = None,
        run_manager: CallbackManagerForLLMRun | None = None,
        **kwargs: Any,
    ) -> Iterator[ChatGenerationChunk]:
        completed = False
        for chunk in super()._stream_responses(messages, stop=stop, run_manager=run_manager, **kwargs):
            if chunk.message.chunk_position == "last":
                status = chunk.message.response_metadata.get("status")
                if status != "completed":
                    raise SiwcResponseError(f"SIWC Responses ended with status {status or 'unknown'}")
                completed = True
            yield chunk
        if not completed:
            raise SiwcResponseError("SIWC Responses stream ended without response.completed")

    async def _astream_responses(
        self,
        messages: list[BaseMessage],
        stop: list[str] | None = None,
        run_manager: AsyncCallbackManagerForLLMRun | None = None,
        **kwargs: Any,
    ) -> AsyncIterator[ChatGenerationChunk]:
        completed = False
        async for chunk in super()._astream_responses(messages, stop=stop, run_manager=run_manager, **kwargs):
            if chunk.message.chunk_position == "last":
                status = chunk.message.response_metadata.get("status")
                if status != "completed":
                    raise SiwcResponseError(f"SIWC Responses ended with status {status or 'unknown'}")
                completed = True
            yield chunk
        if not completed:
            raise SiwcResponseError("SIWC Responses stream ended without response.completed")

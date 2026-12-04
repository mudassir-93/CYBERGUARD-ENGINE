"""LLM provider backed by a local Ollama instance."""
from __future__ import annotations

import ipaddress
import json
import os
from abc import ABC, abstractmethod
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen


class LLMProvider(ABC):
    """Generates text from a prompt."""

    @abstractmethod
    def complete(self, system: str, user: str) -> str:
        """Return the model's text completion for the given messages."""


class OllamaLLMProvider(LLMProvider):
    """Calls Ollama's local /api/chat endpoint."""

    def __init__(
        self,
        base_url: str | None = None,
        model: str | None = None,
        timeout: float | None = None,
        opener: Any = urlopen,
    ) -> None:
        self.base_url = (base_url or os.environ.get(
            "CYBERGUARD_OLLAMA_URL", "http://127.0.0.1:11434"
        )).rstrip("/")
        self.model = model or os.environ.get(
            "CYBERGUARD_OLLAMA_MODEL", "llama3.2:3b"
        )
        self.timeout = timeout if timeout is not None else float(
            os.environ.get("CYBERGUARD_OLLAMA_TIMEOUT", "180")
        )
        self._opener = opener
        parsed = urlsplit(self.base_url)
        try:
            is_loopback = parsed.hostname == "localhost" or (
                parsed.hostname is not None and ipaddress.ip_address(parsed.hostname).is_loopback
            )
        except ValueError:
            is_loopback = False
        if parsed.scheme != "http" or not is_loopback or parsed.username or parsed.password:
            raise ValueError("Ollama must use an HTTP loopback URL without credentials")
        if not self.model.strip():
            raise ValueError("Ollama model name cannot be empty")

    def complete(self, system: str, user: str) -> str:
        payload = {
            "model": self.model,
            "stream": False,
            "keep_alive": "30m",
            "options": {"temperature": 0.2},
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        }
        request = Request(
            self.base_url + "/api/chat",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with self._opener(request, timeout=self.timeout) as response:
                result = json.loads(response.read().decode("utf-8"))
        except (HTTPError, URLError, TimeoutError, OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
            raise RuntimeError(
                "Local Ollama is unavailable or returned an invalid response; start Ollama and pull the configured model"
            ) from error
        message = result.get("message", {}) if isinstance(result, dict) else {}
        content = message.get("content") if isinstance(message, dict) else None
        if not isinstance(content, str) or not content.strip():
            raise RuntimeError("Ollama returned no completion")
        return content.strip()

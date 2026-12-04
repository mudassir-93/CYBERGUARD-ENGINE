"""Embedding provider backed by a local Ollama instance."""
from __future__ import annotations

import ipaddress
import json
import os
from abc import ABC, abstractmethod
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen


class EmbeddingProvider(ABC):
    """Produces vector embeddings for text."""

    @abstractmethod
    def embed(self, text: str) -> list[float]:
        """Return a dense vector for the given text."""


class OllamaEmbeddingProvider(EmbeddingProvider):
    """Calls Ollama's local /api/embeddings endpoint."""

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
            "CYBERGUARD_OLLAMA_EMBED_MODEL", "nomic-embed-text"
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
            raise ValueError("Ollama embedding model name cannot be empty")

    def embed(self, text: str) -> list[float]:
        if not isinstance(text, str) or not text.strip():
            raise ValueError("Embedding text must be non-empty")
        payload = {"model": self.model, "prompt": text[:8000], "keep_alive": "30m"}
        request = Request(
            self.base_url + "/api/embeddings",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with self._opener(request, timeout=self.timeout) as response:
                result = json.loads(response.read().decode("utf-8"))
        except (HTTPError, URLError, TimeoutError, OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
            raise RuntimeError(
                "Local Ollama embeddings are unavailable; start Ollama and pull the configured embedding model"
            ) from error
        embedding = result.get("embedding") if isinstance(result, dict) else None
        if not isinstance(embedding, list) or not embedding:
            raise RuntimeError("Ollama returned no embedding")
        return [float(value) for value in embedding]

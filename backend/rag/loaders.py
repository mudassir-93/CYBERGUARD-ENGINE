"""Document loading and normalization for the RAG knowledge engine."""
from __future__ import annotations

import hashlib
import re
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

from .models import Document

TEXT_DOCUMENT_EXTENSIONS = frozenset({".md", ".txt", ".rst", ".json", ".yaml", ".yml", ".csv"})


class KnowledgeSource(ABC):
    """A source of documents that can be enumerated and read."""

    @abstractmethod
    def list_documents(self) -> list[str]:
        """Return identifiers for all documents in this source."""

    @abstractmethod
    def read_document(self, identifier: str) -> str:
        """Return the raw text of one document."""


class DirectoryKnowledgeSource(KnowledgeSource):
    """Reads text documents from a local directory tree."""

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root)

    def list_documents(self) -> list[str]:
        if not self.root.is_dir():
            return []
        return sorted(
            str(path.relative_to(self.root))
            for path in self.root.rglob("*")
            if path.is_file() and path.suffix.lower() in TEXT_DOCUMENT_EXTENSIONS
        )

    def read_document(self, identifier: str) -> str:
        path = (self.root / identifier).resolve()
        if not path.is_relative_to(self.root.resolve()) or not path.is_file():
            raise FileNotFoundError(f"Document not found: {identifier}")
        return path.read_text(encoding="utf-8", errors="replace")


class DocumentNormalizer:
    """Normalizes raw text into a clean Document with metadata."""

    def __init__(self, max_length: int = 200_000) -> None:
        self.max_length = max_length

    def normalize(self, source: str, title: str, raw: str, metadata: dict[str, Any] | None = None) -> Document:
        content = self._clean(raw)
        if len(content) > self.max_length:
            content = content[: self.max_length]
        meta = dict(metadata or {})
        meta.setdefault("source", source)
        meta.setdefault("title", title)
        meta.setdefault("sha256", hashlib.sha256(content.encode("utf-8")).hexdigest())
        return Document(source=source, title=title, content=content, metadata=meta)

    @staticmethod
    def _clean(text: str) -> str:
        # Collapse excessive blank lines and strip surrounding whitespace.
        text = re.sub(r"\n{3,}", "\n\n", text)
        return text.strip()

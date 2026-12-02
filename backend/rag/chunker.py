"""Document chunking for the RAG knowledge engine."""
from __future__ import annotations

import hashlib
import re
from typing import Any

from .models import Chunk, Document


class DocumentChunker:
    """Splits a normalized document into overlapping text chunks."""

    def __init__(self, chunk_size: int = 800, overlap: int = 120) -> None:
        if chunk_size < 100 or overlap < 0 or overlap >= chunk_size:
            raise ValueError("chunk_size must be >= 100 and overlap must be in [0, chunk_size)")
        self.chunk_size = chunk_size
        self.overlap = overlap

    def chunk(self, document: Document) -> list[Chunk]:
        paragraphs = self._split_paragraphs(document.content)
        chunks: list[Chunk] = []
        counter = [0]
        buffer = ""
        for paragraph in paragraphs:
            if len(buffer) + len(paragraph) + 1 <= self.chunk_size:
                buffer = f"{buffer}\n\n{paragraph}".strip() if buffer else paragraph
                continue
            if buffer:
                chunks.append(self._make_chunk(document, buffer, counter))
            if len(paragraph) > self.chunk_size:
                chunks.extend(self._split_long(document, paragraph, counter))
                buffer = ""
            else:
                buffer = paragraph
        if buffer:
            chunks.append(self._make_chunk(document, buffer, counter))
        return chunks

    def _make_chunk(self, document: Document, content: str, counter: list[int]) -> Chunk:
        chunk_id = hashlib.sha256(
            f"{document.source}::{content[:200]}".encode("utf-8")
        ).hexdigest()[:16]
        metadata: dict[str, Any] = dict(document.metadata)
        metadata["chunk_index"] = counter[0]
        counter[0] += 1
        return Chunk(
            id=chunk_id,
            source=document.source,
            title=document.title,
            content=content,
            metadata=metadata,
        )

    @staticmethod
    def _split_paragraphs(text: str) -> list[str]:
        return [p.strip() for p in re.split(r"\n\s*\n", text) if p.strip()]

    def _split_long(self, document: Document, paragraph: str, counter: list[int]) -> list[Chunk]:
        chunks: list[Chunk] = []
        start = 0
        while start < len(paragraph):
            end = min(start + self.chunk_size, len(paragraph))
            chunks.append(self._make_chunk(document, paragraph[start:end], counter))
            if end >= len(paragraph):
                break
            start = end - self.overlap
        return chunks

"""Data models for the local RAG knowledge engine."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class Document:
    """A normalized source document ready for chunking."""
    source: str
    title: str
    content: str
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class Chunk:
    """A single retrievable text chunk with its source metadata."""
    id: str
    source: str
    title: str
    content: str
    metadata: dict[str, Any] = field(default_factory=dict)
    embedding: list[float] | None = None


@dataclass
class RetrievalResult:
    """A retrieved chunk with a relevance score."""
    chunk: Chunk
    score: float
    method: str  # "vector", "keyword", or "hybrid"


@dataclass
class GroundedAnswer:
    """A grounded answer with its supporting citations."""
    answer: str
    citations: list[str]
    evidence_sufficient: bool
    model: str

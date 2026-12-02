"""Retrieval strategies for the RAG knowledge engine."""
from __future__ import annotations

import math
import re
from abc import ABC, abstractmethod
from collections import Counter
from typing import Any

from .models import Chunk, RetrievalResult
from .vector_store import VectorStore


def _tokenize(text: str) -> list[str]:
    return re.findall(r"[a-z0-9]+", text.lower())


class VectorRetriever(ABC):
    """Retrieves chunks by embedding similarity."""

    @abstractmethod
    def retrieve(self, query_embedding: list[float], limit: int = 5) -> list[RetrievalResult]:
        """Return the most similar chunks to the query embedding."""


class StoreVectorRetriever(VectorRetriever):
    def __init__(self, store: VectorStore) -> None:
        self.store = store

    def retrieve(self, query_embedding: list[float], limit: int = 5) -> list[RetrievalResult]:
        return [
            RetrievalResult(chunk=chunk, score=score, method="vector")
            for chunk, score in self.store.search_vector(query_embedding, limit=limit)
        ]


class KeywordRetriever(ABC):
    """Retrieves chunks by lexical keyword overlap."""

    @abstractmethod
    def retrieve(self, query: str, limit: int = 5) -> list[RetrievalResult]:
        """Return the most relevant chunks by keyword score."""


class StoreKeywordRetriever(KeywordRetriever):
    def __init__(self, store: VectorStore) -> None:
        self.store = store

    def retrieve(self, query: str, limit: int = 5) -> list[RetrievalResult]:
        query_terms = Counter(_tokenize(query))
        if not query_terms:
            return []
        chunks = self.store.all_chunks()
        scored: list[tuple[Chunk, float]] = []
        for chunk in chunks:
            doc_terms = Counter(_tokenize(chunk.content))
            score = 0.0
            for term, qcount in query_terms.items():
                if term in doc_terms:
                    # Simple TF weighting with a small idf-like boost for rarer terms.
                    score += qcount * (1.0 + math.log1p(doc_terms[term]))
            if score > 0:
                scored.append((chunk, score))
        scored.sort(key=lambda item: item[1], reverse=True)
        return [
            RetrievalResult(chunk=chunk, score=score, method="keyword")
            for chunk, score in scored[:limit]
        ]


class HybridRetriever:
    """Combines vector and keyword retrieval with reciprocal-rank fusion."""

    def __init__(self, vector: VectorRetriever, keyword: KeywordRetriever) -> None:
        self.vector = vector
        self.keyword = keyword

    def retrieve(self, query: str, query_embedding: list[float], limit: int = 5) -> list[RetrievalResult]:
        vector_results = self.vector.retrieve(query_embedding, limit=limit * 2)
        keyword_results = self.keyword.retrieve(query, limit=limit * 2)
        fused: dict[str, tuple[Chunk, float]] = {}
        for rank, result in enumerate(vector_results):
            score = 1.0 / (60 + rank)
            fused[result.chunk.id] = (result.chunk, fused.get(result.chunk.id, (result.chunk, 0.0))[1] + score)
        for rank, result in enumerate(keyword_results):
            score = 1.0 / (60 + rank)
            existing = fused.get(result.chunk.id)
            if existing:
                fused[result.chunk.id] = (result.chunk, existing[1] + score)
            else:
                fused[result.chunk.id] = (result.chunk, score)
        ranked = sorted(fused.values(), key=lambda item: item[1], reverse=True)
        return [
            RetrievalResult(chunk=chunk, score=score, method="hybrid")
            for chunk, score in ranked[:limit]
        ]

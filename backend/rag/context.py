"""Context assembly and citation building for the RAG knowledge engine."""
from __future__ import annotations

from .models import RetrievalResult


class CitationBuilder:
    """Builds human-readable source citations from retrieval results."""

    def build(self, results: list[RetrievalResult]) -> list[str]:
        citations: list[str] = []
        for result in results:
            chunk = result.chunk
            source = chunk.metadata.get("source") or chunk.source
            title = chunk.metadata.get("title") or chunk.title
            citations.append(f"{title} ({source})")
        return citations


class ContextAssembler:
    """Assembles retrieved chunks into a bounded prompt context."""

    def __init__(self, max_context_chars: int = 12000) -> None:
        self.max_context_chars = max_context_chars

    def assemble(self, results: list[RetrievalResult]) -> str:
        sections: list[str] = []
        used = 0
        for index, result in enumerate(results, 1):
            chunk = result.chunk
            section = f"[{index}] {chunk.title}\n{chunk.content}"
            if used + len(section) > self.max_context_chars:
                break
            sections.append(section)
            used += len(section)
        return "\n\n".join(sections)

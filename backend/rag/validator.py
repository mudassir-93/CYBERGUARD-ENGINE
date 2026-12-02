"""Grounded answer validation for the RAG knowledge engine."""
from __future__ import annotations

import re

from .models import RetrievalResult


class GroundedAnswerValidator:
    """Checks that an answer is grounded in the retrieved evidence."""

    def __init__(self, min_evidence_chars: int = 200) -> None:
        self.min_evidence_chars = min_evidence_chars

    def evidence_sufficient(self, results: list[RetrievalResult]) -> bool:
        """Return whether enough evidence was retrieved to answer confidently."""
        total = sum(len(result.chunk.content) for result in results)
        return total >= self.min_evidence_chars and bool(results)

    def validate(self, answer: str, results: list[RetrievalResult]) -> bool:
        """Return whether the answer references the retrieved evidence.

        A simple heuristic: the answer should mention at least one source title
        or a distinctive term from the retrieved chunks. This is a conservative
        guard, not a semantic proof of grounding.
        """
        if not answer or not results:
            return False
        answer_lower = answer.lower()
        for result in results:
            title = (result.chunk.metadata.get("title") or result.chunk.title).lower()
            if title and title in answer_lower:
                return True
        # Fall back to checking for a distinctive token overlap.
        answer_tokens = set(re.findall(r"[a-z0-9]{5,}", answer_lower))
        for result in results:
            chunk_tokens = set(re.findall(r"[a-z0-9]{5,}", result.chunk.content.lower()))
            if answer_tokens & chunk_tokens:
                return True
        return False

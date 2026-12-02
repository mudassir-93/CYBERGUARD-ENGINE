"""SQLite-backed vector store for RAG chunks and embeddings."""
from __future__ import annotations

import json
import math
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from .models import Chunk


def cosine_similarity(a: list[float], b: list[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    norm_a = math.sqrt(sum(x * x for x in a))
    norm_b = math.sqrt(sum(y * y for y in b))
    if norm_a == 0 or norm_b == 0:
        return 0.0
    return dot / (norm_a * norm_b)


class VectorStore:
    """Persists chunks and embeddings in a local SQLite database."""

    def __init__(self, database_path: str | Path) -> None:
        self.database_path = Path(database_path)
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.database_path, timeout=10)
        connection.row_factory = sqlite3.Row
        return connection

    @contextmanager
    def _session(self):
        db = self._connect()
        try:
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def _initialize(self) -> None:
        with self._session() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS rag_chunks (
                    id TEXT PRIMARY KEY,
                    source TEXT NOT NULL,
                    title TEXT NOT NULL,
                    content TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    embedding_json TEXT NOT NULL,
                    indexed_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_rag_chunks_source ON rag_chunks(source);
            """)

    def upsert(self, chunk: Chunk) -> None:
        if chunk.embedding is None:
            raise ValueError("Chunk must have an embedding before storage")
        with self._session() as db:
            db.execute("""
                INSERT INTO rag_chunks(id, source, title, content, metadata_json, embedding_json, indexed_at)
                VALUES(?,?,?,?,?,?,datetime('now'))
                ON CONFLICT(id) DO UPDATE SET
                    source=excluded.source, title=excluded.title, content=excluded.content,
                    metadata_json=excluded.metadata_json, embedding_json=excluded.embedding_json,
                    indexed_at=excluded.indexed_at
            """, (
                chunk.id, chunk.source, chunk.title, chunk.content,
                json.dumps(chunk.metadata, ensure_ascii=False),
                json.dumps(chunk.embedding),
            ))

    def delete_source(self, source: str) -> int:
        with self._session() as db:
            cursor = db.execute("DELETE FROM rag_chunks WHERE source=?", (source,))
            return cursor.rowcount

    def count(self) -> int:
        with self._session() as db:
            row = db.execute("SELECT COUNT(*) AS total FROM rag_chunks").fetchone()
            return int(row["total"])

    def all_chunks(self) -> list[Chunk]:
        with self._session() as db:
            rows = db.execute("SELECT * FROM rag_chunks").fetchall()
        return [self._row_to_chunk(row) for row in rows]

    def search_vector(self, query_embedding: list[float], limit: int = 5) -> list[tuple[Chunk, float]]:
        results: list[tuple[Chunk, float]] = []
        for chunk in self.all_chunks():
            if chunk.embedding is None:
                continue
            score = cosine_similarity(query_embedding, chunk.embedding)
            results.append((chunk, score))
        results.sort(key=lambda item: item[1], reverse=True)
        return results[:limit]

    @staticmethod
    def _row_to_chunk(row: sqlite3.Row) -> Chunk:
        return Chunk(
            id=row["id"],
            source=row["source"],
            title=row["title"],
            content=row["content"],
            metadata=json.loads(row["metadata_json"]),
            embedding=json.loads(row["embedding_json"]),
        )

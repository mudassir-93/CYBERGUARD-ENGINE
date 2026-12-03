"""SQLite-backed editable knowledge entries for the CyberGuard workspace."""
from __future__ import annotations

import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

KNOWLEDGE_CATEGORIES = {
    "detection_rule",
    "configuration_guide",
    "security_procedure",
    "threat_note",
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _normalize(payload: Any, *, partial: bool = False) -> dict[str, Any]:
    if not isinstance(payload, dict) or not payload:
        raise ValueError("entry must be a non-empty JSON object")
    allowed = {"category", "title", "content", "tags", "archived"}
    unknown = set(payload) - allowed
    if unknown:
        raise ValueError("Unknown entry fields: " + ", ".join(sorted(unknown)))

    normalized: dict[str, Any] = {}
    if "category" in payload:
        category = payload["category"]
        if not isinstance(category, str) or category not in KNOWLEDGE_CATEGORIES:
            raise ValueError("category must be a supported knowledge category")
        normalized["category"] = category
    elif not partial:
        raise ValueError("category is required")

    if "title" in payload:
        title = payload["title"]
        if not isinstance(title, str) or not title.strip() or len(title.strip()) > 200:
            raise ValueError("title must contain 1-200 characters")
        normalized["title"] = title.strip()
    elif not partial:
        raise ValueError("title must contain 1-200 characters")

    if "content" in payload:
        content = payload["content"]
        if not isinstance(content, str) or not content.strip() or len(content) > 16000:
            raise ValueError("content must contain 1-16000 characters")
        normalized["content"] = content.strip()
    elif not partial:
        raise ValueError("content must contain 1-16000 characters")

    if "tags" in payload:
        tags = payload["tags"]
        if (
            not isinstance(tags, list)
            or len(tags) > 30
            or any(not isinstance(tag, str) or len(tag.strip()) > 50 for tag in tags)
        ):
            raise ValueError("tags must be a list of at most 30 strings of no more than 50 characters")
        normalized["tags"] = sorted({tag.strip() for tag in tags if tag.strip()})
    elif not partial:
        normalized["tags"] = []

    if "archived" in payload:
        archived = payload["archived"]
        if not isinstance(archived, bool):
            raise ValueError("archived must be a boolean")
        normalized["archived"] = archived
    elif not partial:
        normalized["archived"] = False
    return normalized


class KnowledgeBaseStore:
    """Owns editable documentation records persisted in the incident database."""

    def __init__(self, database_path: str | Path):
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
            db.execute("""
                CREATE TABLE IF NOT EXISTS knowledge_entries (
                    id TEXT PRIMARY KEY,
                    category TEXT NOT NULL,
                    title TEXT NOT NULL,
                    content TEXT NOT NULL,
                    tags_json TEXT NOT NULL,
                    archived INTEGER NOT NULL DEFAULT 0 CHECK(archived IN (0, 1)),
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
            """)
            db.execute(
                "CREATE INDEX IF NOT EXISTS idx_knowledge_category_updated "
                "ON knowledge_entries(category, archived, updated_at DESC)"
            )

    @staticmethod
    def _row(row: sqlite3.Row) -> dict[str, Any]:
        result = dict(row)
        result["tags"] = json.loads(result.pop("tags_json"))
        result["archived"] = bool(result["archived"])
        return result

    def create(self, payload: Any) -> dict[str, Any]:
        entry = _normalize(payload)
        now = _now()
        identifier = "KB-" + uuid.uuid4().hex[:12].upper()
        with self._session() as db:
            db.execute(
                "INSERT INTO knowledge_entries"
                "(id,category,title,content,tags_json,archived,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (
                    identifier,
                    entry["category"],
                    entry["title"],
                    entry["content"],
                    json.dumps(entry["tags"], ensure_ascii=False),
                    int(entry["archived"]),
                    now,
                    now,
                ),
            )
            row = db.execute("SELECT * FROM knowledge_entries WHERE id=?", (identifier,)).fetchone()
        return self._row(row)

    def list_entries(
        self,
        category: str | None = None,
        query: str | None = None,
        include_archived: bool = False,
        limit: int = 100,
        offset: int = 0,
    ) -> dict[str, Any]:
        if category and category not in KNOWLEDGE_CATEGORIES:
            raise ValueError("Invalid knowledge category")
        if query is not None and (not isinstance(query, str) or len(query) > 200):
            raise ValueError("q must contain no more than 200 characters")
        if not isinstance(include_archived, bool):
            raise ValueError("include_archived must be a boolean")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 200:
            raise ValueError("limit must be an integer from 1 to 200")
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise ValueError("offset must be a non-negative integer")

        clauses, values = [], []
        if not include_archived:
            clauses.append("archived=0")
        if category:
            clauses.append("category=?")
            values.append(category)
        if query and query.strip():
            clauses.append("(title LIKE ? ESCAPE '\\' OR content LIKE ? ESCAPE '\\' OR tags_json LIKE ? ESCAPE '\\')")
            escaped = query.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            values.extend((f"%{escaped}%",) * 3)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        with self._session() as db:
            total = db.execute(
                "SELECT COUNT(*) AS total FROM knowledge_entries" + where, values
            ).fetchone()["total"]
            rows = db.execute(
                "SELECT * FROM knowledge_entries" + where
                + " ORDER BY updated_at DESC, id LIMIT ? OFFSET ?",
                (*values, limit, offset),
            ).fetchall()
        return {"entries": [self._row(row) for row in rows], "total": total}

    def update(self, identifier: str, payload: Any) -> dict[str, Any] | None:
        changes = _normalize(payload, partial=True)
        if not changes:
            raise ValueError("entry must contain at least one field to update")
        fields = {
            "category": "category",
            "title": "title",
            "content": "content",
            "tags": "tags_json",
            "archived": "archived",
        }
        assignments, values = [], []
        for key, value in changes.items():
            assignments.append(f"{fields[key]}=?")
            if key == "tags":
                value = json.dumps(value, ensure_ascii=False)
            elif key == "archived":
                value = int(value)
            values.append(value)
        assignments.append("updated_at=?")
        values.extend((_now(), identifier))
        with self._session() as db:
            db.execute(
                f"UPDATE knowledge_entries SET {', '.join(assignments)} WHERE id=?",
                values,
            )
            row = db.execute("SELECT * FROM knowledge_entries WHERE id=?", (identifier,)).fetchone()
        return self._row(row) if row else None

    def delete(self, identifier: str) -> bool:
        with self._session() as db:
            cursor = db.execute("DELETE FROM knowledge_entries WHERE id=?", (identifier,))
            return cursor.rowcount > 0

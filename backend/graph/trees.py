"""Tree structures for knowledge hierarchy and evidence relationships."""
from __future__ import annotations

from typing import Any


class TreeNode:
    """A generic tree node with a value and children."""

    def __init__(self, value: Any, children: list["TreeNode"] | None = None) -> None:
        self.value = value
        self.children = children or []

    def add_child(self, child: "TreeNode") -> None:
        self.children.append(child)

    def depth(self) -> int:
        if not self.children:
            return 1
        return 1 + max(child.depth() for child in self.children)

    def count(self) -> int:
        return 1 + sum(child.count() for child in self.children)

    def find(self, value: Any) -> "TreeNode | None":
        if self.value == value:
            return self
        for child in self.children:
            found = child.find(value)
            if found is not None:
                return found
        return None

    def to_dict(self) -> dict[str, Any]:
        return {"value": self.value, "children": [child.to_dict() for child in self.children]}


def build_evidence_tree(incident: dict[str, Any]) -> TreeNode:
    """Build a tree of incident evidence: incident -> observations -> fields."""
    root = TreeNode({"kind": "incident", "id": incident.get("id"), "type": incident.get("type")})
    evidence = incident.get("evidence", {})
    observations = evidence.get("observations", []) if isinstance(evidence, dict) else []
    for index, observation in enumerate(observations):
        node = TreeNode({"kind": "observation", "index": index})
        if isinstance(observation, dict):
            for key, value in observation.items():
                node.add_child(TreeNode({"kind": "field", "key": key, "value": value}))
        root.add_child(node)
    return root


def build_knowledge_hierarchy(topics: list[tuple[str, str]]) -> TreeNode:
    """Build a two-level knowledge hierarchy from (category, topic) pairs."""
    root = TreeNode({"kind": "knowledge", "title": "Knowledge Base"})
    categories: dict[str, TreeNode] = {}
    for category, topic in topics:
        if category not in categories:
            categories[category] = TreeNode({"kind": "category", "title": category})
            root.add_child(categories[category])
        categories[category].add_child(TreeNode({"kind": "topic", "title": topic}))
    return root

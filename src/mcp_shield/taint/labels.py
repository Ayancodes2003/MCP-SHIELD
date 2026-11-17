"""Tool labels (config/tool_labels.yaml) and the session taint labels they imply."""

from __future__ import annotations

from pathlib import Path

import yaml

TOOL_LABELS = frozenset({"reads_private", "reads_untrusted", "egress", "destructive", "read_only"})
UNLABELED = "unlabeled"

# Session taint produced by calling a tool with this label.
TAINT_FROM_LABEL = {"reads_private": "private_data", "reads_untrusted": "untrusted_content"}


class ToolLabels:
    """server -> tool -> labels. Tools without an entry are `unlabeled` and treated conservatively."""

    def __init__(self, mapping: dict[str, dict[str, list[str]]] | None = None) -> None:
        self._map: dict[str, dict[str, frozenset[str]]] = {}
        for server, tools in (mapping or {}).items():
            self._map[server] = {}
            for tool, labels in tools.items():
                unknown = set(labels) - TOOL_LABELS
                if unknown:
                    raise ValueError(f"unknown labels for {server}.{tool}: {sorted(unknown)}")
                self._map[server][tool] = frozenset(labels)

    @classmethod
    def load(cls, path: Path) -> ToolLabels:
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        return cls(raw)

    def labels(self, server: str, tool: str) -> list[str]:
        found = self._map.get(server, {}).get(tool)
        return sorted(found) if found else [UNLABELED]

    def is_read_only(self, server: str, tool: str) -> bool:
        return "read_only" in self._map.get(server, {}).get(tool, frozenset())

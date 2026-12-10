"""Canonical JSON (RFC 8785 / JCS) and hashing helpers."""

# Vendored from pipeline/plumbline_trust/record/canonical.py - do not edit here.
# Re-sync with `python cli/sync_public_package.py` from the monorepo root.
# Source of truth is the internal monorepo; local edits are overwritten.

from __future__ import annotations

import hashlib
from typing import Any

import rfc8785


def canonical_bytes(obj: Any) -> bytes:
    return rfc8785.dumps(obj)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def tool_descriptions_hash(tools: list[dict]) -> str:
    """Hash of all tool definitions as exposed via tools/list.

    Covers name, description, inputSchema and annotations, sorted by name, so any
    silent change to what the model sees changes the hash.
    """
    norm = sorted(
        (
            {
                "name": t.get("name"),
                "description": t.get("description"),
                "inputSchema": t.get("inputSchema"),
                "annotations": t.get("annotations"),
            }
            for t in tools
        ),
        key=lambda t: t["name"] or "",
    )
    return sha256_hex(canonical_bytes(norm))

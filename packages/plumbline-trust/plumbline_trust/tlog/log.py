"""Append-only verdict log, modeled on Certificate Transparency.

Storage layout (a directory, later synced to Tigris for static serving):
  entries.jsonl   one JSON object per line: {"index", "type", "payload"}
  sth.json        latest signed tree head
  sth/<size>.json every signed tree head ever issued (for consistency audits)

Entry types:
  "record"      payload = signed record envelope
  "revocation"  payload = {"revokes_index", "reason", "revoked_at"}
A verdict is never erased: fixes and revocations are new entries.
"""

# Vendored from pipeline/plumbline_trust/tlog/log.py - do not edit here.
# Re-sync with `python cli/sync_public_package.py` from the monorepo root.
# Source of truth is the internal monorepo; local edits are overwritten.

from __future__ import annotations

import base64
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from ..record.canonical import canonical_bytes
from . import merkle


class VerdictLog:
    def __init__(self, root: str | Path, key: Ed25519PrivateKey | None = None):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        (self.root / "sth").mkdir(exist_ok=True)
        self.entries_path = self.root / "entries.jsonl"
        self.entries_path.touch(exist_ok=True)
        self.key = key

    # ---- reading -------------------------------------------------------
    def entries(self) -> list[dict]:
        with self.entries_path.open() as f:
            return [json.loads(line) for line in f if line.strip()]

    def _leaf_hashes(self) -> list[bytes]:
        return [merkle.leaf_hash(canonical_bytes(e)) for e in self.entries()]

    def size(self) -> int:
        return len(self.entries())

    def root_hash(self, size: int | None = None) -> bytes:
        leaves = self._leaf_hashes()
        return merkle.root_from_leaf_hashes(leaves[: size if size is not None else len(leaves)])

    def inclusion(self, index: int, size: int | None = None) -> dict:
        leaves = self._leaf_hashes()
        size = size or len(leaves)
        return {
            "index": index,
            "tree_size": size,
            "leaf_hash": leaves[index].hex(),
            "path": [h.hex() for h in merkle.inclusion_proof(index, leaves[:size])],
        }

    def consistency(self, first: int, second: int | None = None) -> list[str]:
        leaves = self._leaf_hashes()
        second = second or len(leaves)
        return [h.hex() for h in merkle.consistency_proof(first, leaves[:second])]

    def is_revoked(self, index: int) -> bool:
        return any(e["type"] == "revocation" and e["payload"]["revokes_index"] == index for e in self.entries())

    # ---- writing -------------------------------------------------------
    def _append(self, etype: str, payload: dict) -> int:
        if self.key is None:
            raise PermissionError("log opened read-only (no signing key)")
        index = self.size()
        entry = {"index": index, "type": etype, "payload": payload}
        with self.entries_path.open("a") as f:
            f.write(json.dumps(entry, sort_keys=True) + "\n")
            f.flush()
            os.fsync(f.fileno())
        self.sign_tree_head()
        return index

    def append_record(self, envelope: dict) -> int:
        return self._append("record", envelope)

    def revoke(self, index: int, reason: str) -> int:
        if not 0 <= index < self.size():
            raise IndexError(index)
        return self._append("revocation", {
            "revokes_index": index,
            "reason": reason,
            "revoked_at": datetime.now(timezone.utc).isoformat(),
        })

    def sign_tree_head(self) -> dict:
        size = self.size()
        body = {
            "tree_size": size,
            "root_hash": self.root_hash().hex(),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        sig = self.key.sign(canonical_bytes(body))
        sth = {**body, "signature": base64.b64encode(sig).decode()}
        (self.root / "sth.json").write_text(json.dumps(sth, indent=2))
        (self.root / "sth" / f"{size}.json").write_text(json.dumps(sth, indent=2))
        return sth


def verify_sth(sth: dict, pub: Ed25519PublicKey) -> bool:
    body = {k: sth[k] for k in ("tree_size", "root_hash", "timestamp")}
    try:
        pub.verify(base64.b64decode(sth["signature"]), canonical_bytes(body))
        return True
    except InvalidSignature:
        return False

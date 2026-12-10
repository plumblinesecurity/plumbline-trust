"""Loading the public dataset (verdict index + transparency log) for the free CLI.

The published site is the primary source; a local checkout of ``web/public/data``
is the fallback, so the CLI also works offline and in this repo's tests.

Resolution order (per request):
  - normally: published URL first, then local directory
  - ``offline=True`` or ``prefer_local=True``: local directory only / first

Overridable with env vars:
  PLUMBLINE_TRUST_DATA_URL   base URL of the published dataset (default the production site)
  PLUMBLINE_TRUST_DATA_DIR   local dataset directory (default the repo's web/public/data)
"""

# Vendored from pipeline/plumbline_trust/public/_data.py - do not edit here.
# Re-sync with `python cli/sync_public_package.py` from the monorepo root.
# Source of truth is the internal monorepo; local edits are overwritten.

from __future__ import annotations

import json
import os
import urllib.request
from pathlib import Path

DEFAULT_BASE_URL = "https://plumblinesecurity.com/data"
_REPO_LOCAL = Path(__file__).resolve().parents[3] / "web" / "public" / "data"


def base_url() -> str:
    return os.environ.get("PLUMBLINE_TRUST_DATA_URL", DEFAULT_BASE_URL).rstrip("/")


def local_dir(override: Path | None = None) -> Path:
    return Path(override or os.environ.get("PLUMBLINE_TRUST_DATA_DIR") or _REPO_LOCAL)


def fetch(rel: str, *, offline: bool = False, prefer_local: bool = False,
          data_dir: Path | None = None, timeout: int = 15) -> tuple[bytes, str]:
    """Return ``(raw_bytes, source)`` for a dataset-relative path like ``index.json``
    or ``log/sth.json``. Tries each source in order and raises only if all fail."""
    local = local_dir(data_dir) / rel
    url = f"{base_url()}/{rel}"
    if offline:
        order = [("local", local)]
    elif prefer_local:
        order = [("local", local), ("url", url)]
    else:
        order = [("url", url), ("local", local)]
    errors = []
    for kind, loc in order:
        try:
            if kind == "local":
                p = Path(loc)
                if not p.exists():
                    errors.append(f"local {p}: not found")
                    continue
                return p.read_bytes(), str(p)
            req = urllib.request.Request(str(loc), headers={"User-Agent": "plumbline-trust-cli"})
            with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 (fixed https/file base)
                return r.read(), str(loc)
        except Exception as e:  # network error, 404, permission, bad JSON upstream
            errors.append(f"{kind} {loc}: {type(e).__name__}: {e}")
    raise RuntimeError(f"could not load {rel} (tried: " + "; ".join(errors) + ")")


def fetch_json(rel: str, **kw) -> tuple[dict, str]:
    raw, src = fetch(rel, **kw)
    return json.loads(raw), src

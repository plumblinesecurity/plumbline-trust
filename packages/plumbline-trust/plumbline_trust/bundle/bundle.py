"""Stage 1a: turn `npm:pkg@ver` / `pypi:pkg==ver` into a self-contained, offline-runnable bundle.

Rule: the pipeline never executes target code. So here we only *download*:
  npm   `npm install --ignore-scripts --omit=dev --os=linux --cpu=x64` into a scratch prefix
        (lifecycle scripts are skipped; they run later inside the sandbox, under strace, via .install.sh)
  pypi  `pip download --only-binary=:all:` for linux x86_64 / cp313 (wheels only: building an sdist
        runs its setup.py, which is target code). sdist-only dependencies are reported, not built.

Layout of the bundle (extracted at /opt/target in the sandbox):
  npm:   node_modules/...           .install.sh = `npm rebuild` (runs install scripts, offline)
  pypi:  wheels/*.whl               .install.sh = venv + `pip install --no-index` (no code runs at wheel install)
  .plumbline-trust-bundle.json   {ecosystem, package, version, argv, src_dir, install, notes}

`src_dir` (relative) is the package's own code, which the static scanners read.
"""

# Vendored from pipeline/plumbline_trust/bundle/bundle.py - do not edit here.
# Re-sync with `python cli/sync_public_package.py` from the monorepo root.
# Source of truth is the internal monorepo; local edits are overwritten.

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tarfile
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path

TARGET_ROOT = "/opt/target"


class BundleError(RuntimeError):
    pass


@dataclass
class Bundle:
    ecosystem: str
    package: str
    version: str
    dir: Path
    argv: list[str]                     # how to start the server inside the sandbox
    src_dir: str                        # relative to dir: code to scan
    install: str | None = None          # .install.sh contents, if any
    notes: list[str] = field(default_factory=list)

    def manifest(self) -> dict:
        d = asdict(self)
        d["dir"] = str(self.dir)
        return d

    def tar(self, out: Path) -> Path:
        out.parent.mkdir(parents=True, exist_ok=True)
        with tarfile.open(out, "w:gz") as t:
            t.add(self.dir, arcname=".")
        return out


def _run(argv, cwd: Path, timeout=900, env=None):
    r = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=timeout,
                       env={**os.environ, **(env or {})})
    if r.returncode != 0:
        raise BundleError(f"{' '.join(argv[:4])}… exit {r.returncode}: {r.stderr[-1500:]}")
    return r


# ---- npm ----------------------------------------------------------------------------

def _npm_bin(pkg_json: dict, name: str) -> str | None:
    b = pkg_json.get("bin")
    if isinstance(b, str):
        return b
    if isinstance(b, dict) and b:
        short = name.split("/")[-1]
        for k in (short, name, *[k for k in b if "mcp" in k]):
            if k in b:
                return b[k]
        return next(iter(b.values()))
    return pkg_json.get("main")


def bundle_npm(package: str, version: str, work: Path) -> Bundle:
    d = work.resolve() / "bundle"
    shutil.rmtree(d, ignore_errors=True)
    d.mkdir(parents=True)
    (d / "package.json").write_text(json.dumps({"name": "plumbline-trust-target", "private": True}))
    _run(["npm", "install", f"{package}@{version}", "--ignore-scripts", "--omit=dev", "--no-audit", "--no-fund",
          "--os=linux", "--cpu=x64", "--libc=glibc", "--save-exact"], d,
         env={"npm_config_update_notifier": "false"})
    pdir = d / "node_modules" / package
    pj = json.loads((pdir / "package.json").read_text())
    entry = _npm_bin(pj, package)
    if not entry:
        raise BundleError(f"{package}: no bin/main entry in package.json")
    notes = []
    has_scripts = any((p.parent / "package.json").exists() and
                      any(k in json.loads((p.parent / "package.json").read_text()).get("scripts", {})
                          for k in ("preinstall", "install", "postinstall"))
                      for p in (d / "node_modules").rglob("package.json") if p.parent.name != "node_modules")
    install = None
    if has_scripts or list((d / "node_modules").rglob("binding.gyp")):
        install = f"cd {TARGET_ROOT} && npm rebuild --offline --no-audit --no-fund\n"
        notes.append("dependencies declare install scripts / native addons: run in sandbox via npm rebuild")
    return Bundle("npm", package, version, d,
                  argv=["node", f"{TARGET_ROOT}/node_modules/{package}/{entry.lstrip('./')}"],
                  src_dir=f"node_modules/{package}", install=install, notes=notes)


# ---- pypi ---------------------------------------------------------------------------

PY_PLATFORMS = ["manylinux_2_28_x86_64", "manylinux_2_17_x86_64", "manylinux2014_x86_64", "linux_x86_64", "any"]


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _entry_points(whl: Path) -> dict[str, str]:
    with zipfile.ZipFile(whl) as z:
        ep = next((n for n in z.namelist() if n.endswith(".dist-info/entry_points.txt")), None)
        if not ep:
            return {}
        out, section = {}, None
        for line in z.read(ep).decode().splitlines():
            line = line.strip()
            if line.startswith("["):
                section = line.strip("[]")
            elif "=" in line and section == "console_scripts":
                k, v = line.split("=", 1)
                out[k.strip()] = v.strip()
        return out


SANDBOX_PYTHONS = ("3.13", "3.12", "3.11")   # interpreters baked into the sandbox image (uv python install)
PIPELINE_IMAGE = os.environ.get("PLUMBLINE_TRUST_PIPELINE_IMAGE", "plumbline-trust-pipeline:dev")


def _pick_python(package: str, version: str) -> str:
    """Newest sandbox interpreter that satisfies the release's Requires-Python."""
    import httpx
    from packaging.specifiers import SpecifierSet
    try:
        req = httpx.get(f"https://pypi.org/pypi/{package}/{version}/json", timeout=30).json()["info"].get("requires_python")
    except Exception:
        req = None
    if not req:
        return SANDBOX_PYTHONS[0]
    spec = SpecifierSet(req)
    for v in SANDBOX_PYTHONS:
        if spec.contains(f"{v}.0") or spec.contains(f"{v}.5"):
            return v
    raise BundleError(f"{package}=={version}: requires Python {req}, not one of {SANDBOX_PYTHONS}")


def _pip_download(args: list[str], d: Path):
    """Resolve on Linux so environment markers (sys_platform, platform_machine...) match the sandbox.
    On a non-Linux dev box this runs pip inside the (linux/amd64) pipeline image. Downloads only."""
    import sys
    if sys.platform.startswith("linux"):
        return _run(["python3", "-m", "pip", "download", *args, "-d", str(d / "wheels")], d)
    return _run(["docker", "run", "--rm", "--platform", "linux/amd64", "-v", f"{d}:/b", "--entrypoint", "python3",
                 PIPELINE_IMAGE, "-m", "pip", "download", *args, "-d", "/b/wheels"], d)


def bundle_pypi(package: str, version: str, work: Path, python_version: str | None = None) -> Bundle:
    d = work.resolve() / "bundle"
    shutil.rmtree(d, ignore_errors=True)
    (d / "wheels").mkdir(parents=True)
    python_version = python_version or _pick_python(package, version)
    plat = sum((["--platform", p] for p in PY_PLATFORMS), [])
    try:
        _pip_download([f"{package}=={version}", "--only-binary=:all:", "--python-version", python_version,
                       "--implementation", "cp", *plat, "--disable-pip-version-check", "--no-cache-dir"], d)
    except BundleError as e:
        m = re.search(r"No matching distribution found for ([^\s]+)", str(e))
        raise BundleError(f"{package}=={version}: wheels-only resolve failed"
                          + (f" (sdist-only dependency: {m.group(1)})" if m else "") + f"\n{e}") from e
    # Pinned dependency list for osv-scanner / grype (they can't read wheels directly).
    pins = sorted({f"{w.name.split('-')[0]}=={w.name.split('-')[1]}" for w in (d / "wheels").glob("*.whl")})
    (d / "requirements.txt").write_text("\n".join(pins) + "\n")
    main = [w for w in (d / "wheels").glob("*.whl") if _norm(w.name.split("-")[0]) == _norm(package)]
    if not main:
        raise BundleError(f"{package}: main wheel missing after download")
    eps = _entry_points(main[0])
    short = _norm(package)
    script = next((k for k in eps if _norm(k) == short), None) or next((k for k in eps if "mcp" in k), None) \
        or (next(iter(eps)) if eps else None)
    src = d / "src"
    with zipfile.ZipFile(main[0]) as z:
        z.extractall(src)
    argv = [f"{TARGET_ROOT}/venv/bin/{script}"] if script else \
        [f"{TARGET_ROOT}/venv/bin/python", "-m", short.replace("-", "_")]
    install = (f"PY=$(uv python find {python_version}) && \"$PY\" -m venv {TARGET_ROOT}/venv && "
               f"{TARGET_ROOT}/venv/bin/pip install --no-index "
               f"--find-links {TARGET_ROOT}/wheels --disable-pip-version-check '{package}=={version}'\n")
    return Bundle("pypi", package, version, d, argv=argv, src_dir="src", install=install,
                  notes=([] if script else ["no console_scripts entry point; guessed `python -m`"])
                  + ([f"python {python_version}"] if python_version != SANDBOX_PYTHONS[0] else []))


def build(ecosystem: str, package: str, version: str, work: Path) -> Bundle:
    b = (bundle_npm if ecosystem == "npm" else bundle_pypi)(package, version, work)
    if b.install:
        # runs as the target user (strace -u) but inherits root's env: give it its own HOME, no tool caches
        (b.dir / ".install.sh").write_text("set -e\nexport HOME=/home/target UV_NO_CACHE=1 "
                                           "npm_config_cache=/tmp/npm-cache\n" + b.install)
    (b.dir / ".plumbline-trust-bundle.json").write_text(json.dumps(b.manifest(), indent=1))
    return b

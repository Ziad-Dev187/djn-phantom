"""Tool file integrity check with SHA-256 hashes (manifest.json beside the package)."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent
MANIFEST_NAME = "manifest.json"


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def package_files(base: Path | None = None) -> list[Path]:
    base = Path(base) if base else PACKAGE_DIR
    files = [p for p in base.rglob("*.py")
             if "__pycache__" not in p.parts]
    # The web front end ships as static assets; cover it too, so a
    # modified script or stylesheet shows up in the manifest check.
    static = base / "static"
    if static.is_dir():
        files += [p for p in static.iterdir()
                  if p.suffix in (".js", ".css")]
    return sorted(files)


def build_manifest(base: Path | None = None) -> dict:
    base = Path(base) if base else PACKAGE_DIR
    return {
        "tool": "djn-phantom",
        "algorithm": "sha256",
        "files": {str(p.relative_to(base)): _sha256(p) for p in package_files(base)},
    }


def write_manifest(base: Path | None = None) -> Path:
    base = Path(base) if base else PACKAGE_DIR
    out = base / MANIFEST_NAME
    out.write_text(json.dumps(build_manifest(base), ensure_ascii=False, indent=2),
                   encoding="utf-8")
    return out


def verify_manifest(base: Path | None = None) -> dict:
    """Return status ok / tampered / no_manifest with modified/missing/extra lists."""
    base = Path(base) if base else PACKAGE_DIR
    manifest_path = base / MANIFEST_NAME
    if not manifest_path.exists():
        return {"status": "no_manifest", "modified": [], "missing": [], "extra": [],
                "message": "No integrity manifest (dev mode) - generate it with: integrity --write"}
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        recorded = manifest.get("files", {})
    except Exception as exc:
        return {"status": "tampered", "modified": [], "missing": [], "extra": [],
                "message": f"Manifest is unreadable: {exc}"}
    modified, missing = [], []
    for rel, digest in recorded.items():
        path = base / rel
        if not path.exists():
            missing.append(rel)
        elif _sha256(path) != digest:
            modified.append(rel)
    current = {str(p.relative_to(base)) for p in package_files(base)}
    extra = sorted(current - set(recorded))
    status = "ok" if not (modified or missing or extra) else "tampered"
    return {
        "status": status, "modified": modified, "missing": missing, "extra": extra,
        "message": "File integrity OK" if status == "ok"
                      else "Warning: tool files differ from the manifest - verify before trusting them",
    }

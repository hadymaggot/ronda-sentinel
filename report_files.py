"""File names of the documents the kit writes to reports/.

Convention: <prefix>-<document>-v<version>.<ext>, e.g. shop-api-pentest-report-v3.html

  prefix    `report.file_prefix` in targets.yml, else the target `name`, else the project folder
            (lowercase, words joined with "-")
  document  pentest-report, pentest-slides, capacity-report, remediation-form
  version   the document version kept in reports/document-versions.json

Asset files of a document carry its stem, e.g. shop-api-capacity-report-v2-throughput.svg.

reports/ holds only the current version of each document. An older version, or an output with the
fixed names of earlier kit releases (laporan.md, laporan-kapasitas.html, formulir-perbaikan.md, ...),
is moved to reports/archive/ and never deleted. The current file names are recorded under "files" in
document-versions.json, so other tools can find them without guessing.
"""
from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

VERSION_FILE = "document-versions.json"
LEGACY_VERSION_FILE = "versi-dokumen.json"
ARCHIVE_DIR = "archive"
DEFAULT_PREFIX = "security-audit"

PENTEST_REPORT = "pentest-report"
PENTEST_SLIDES = "pentest-slides"
CAPACITY_REPORT = "capacity-report"
REMEDIATION_FORM = "remediation-form"
DOCUMENTS = (PENTEST_REPORT, PENTEST_SLIDES, CAPACITY_REPORT, REMEDIATION_FORM)

# Outputs of earlier releases that a document replaces. PDF exports made by people are left alone.
LEGACY = {
    PENTEST_REPORT: re.compile(r"laporan\.(md|html)"),
    PENTEST_SLIDES: re.compile(r"laporan-slides\.html"),
    CAPACITY_REPORT: re.compile(r"laporan-kapasitas\.(md|html)|kapasitas-[a-z-]+\.svg"),
    REMEDIATION_FORM: re.compile(r"formulir-perbaikan\.(md|html)"),
}


def slug(text, keep=""):
    """Lowercase words joined with '-' (characters in `keep` are kept as they are)."""
    return re.sub(rf"[^a-z0-9{re.escape(keep)}]+", "-", str(text or "").lower()).strip("-")[:60]


def prefix(targets=None, project_dir=None):
    """File name prefix: report.file_prefix, else the target name, else the project folder name."""
    targets = targets if isinstance(targets, dict) else {}
    report = targets.get("report") if isinstance(targets.get("report"), dict) else {}
    for value in (report.get("file_prefix"), targets.get("name"),
                  Path(project_dir).name if project_dir else ""):
        if slug(value):
            return slug(value)
    return DEFAULT_PREFIX


def file_name(pfx, document, version, ext):
    return f"{pfx}-{document}-v{slug(version, keep='.') or '1'}.{ext}"


def _is_version_of(name, document):
    """A version of the document itself, or one of its asset files (<stem>-<asset>.svg, e.g. charts)."""
    doc = re.escape(document)
    return (re.fullmatch(rf".+-{doc}-v[0-9a-z.-]+\.(md|html)", name) is not None
            or re.fullmatch(rf".+-{doc}-v[0-9a-z.]+-[a-z-]+\.svg", name) is not None)


def archive(d, document, keep=()):
    """Move every other version of `document` (and its legacy outputs) to reports/archive/; returns the moved names."""
    d = Path(d)
    moved = []
    if not d.is_dir():
        return moved
    stems = tuple(Path(k).stem + "-" for k in keep)
    for f in sorted(d.iterdir()):
        if not f.is_file() or f.name in keep or (stems and f.name.startswith(stems)):
            continue
        if _is_version_of(f.name, document) or LEGACY[document].fullmatch(f.name):
            target = d / ARCHIVE_DIR / f.name
            target.parent.mkdir(exist_ok=True)
            if target.exists():
                target.unlink()
            shutil.move(str(f), str(target))
            moved.append(f.name)
    return moved


def migrate_version_file(d):
    """Rename the version file of earlier releases so the numbering continues."""
    d = Path(d)
    old, new = d / LEGACY_VERSION_FILE, d / VERSION_FILE
    if old.is_file() and not new.exists():
        old.rename(new)


def _state(d):
    try:
        data = json.loads((Path(d) / VERSION_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def record(d, document, names):
    """Write the current file names of `document` (an empty list removes the entry)."""
    d = Path(d)
    state = _state(d)
    files = state.get("files") if isinstance(state.get("files"), dict) else {}
    if names:
        files[document] = list(names)
    else:
        files.pop(document, None)
    state["files"] = files
    (d / VERSION_FILE).write_text(json.dumps(state, indent=2), encoding="utf-8")


def current(d, document, ext=None):
    """Path of the current file of `document` (with extension `ext`, else the first), or None."""
    names = (_state(d).get("files") or {}).get(document) or []
    for name in names:
        if ext is None or name.endswith("." + ext):
            p = Path(d) / name
            return p if p.is_file() else None
    return None


def place(d, pfx, document, version, exts=("md", "html")):
    """Paths for the current version of `document`; other versions move to reports/archive/ and the
    names are recorded in document-versions.json."""
    names = [file_name(pfx, document, version, ext) for ext in exts]
    archive(d, document, keep=names)
    record(d, document, names)
    return [Path(d) / n for n in names]


def retire(d, document):
    """The document no longer applies (e.g. no capacity test): archive it and drop its record."""
    archive(d, document)
    record(d, document, [])

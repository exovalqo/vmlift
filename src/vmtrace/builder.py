"""Write VMTrace v1 capture packages (used by tests, demos and capture tools)."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from .errors import TraceFormatError
from .manifest import resolve_package_file, validate_manifest
from .records import End, Gap, Insn, TraceHeader, encode_stream


def build_trace_bytes(records: Iterable[Any], *, dropped_insns: int = 0) -> tuple:
    """Encode *records* with a trailing ``END`` record.

    Returns ``(data, record_count, insn_count, gap_count, dropped_insns)``.
    ``records`` must start with a :class:`TraceHeader` and must not contain an
    ``END`` record; the helper appends it.
    """

    recs: List[Any] = list(records)
    if not recs:
        raise TraceFormatError("trace must start with TRACE_HEADER")
    if not isinstance(recs[0], TraceHeader):
        raise TraceFormatError("trace must start with TRACE_HEADER")
    if any(isinstance(r, End) for r in recs):
        raise TraceFormatError("build_trace_bytes adds END itself; do not pass one")
    insn_count = sum(1 for r in recs if isinstance(r, Insn))
    gap_count = sum(1 for r in recs if isinstance(r, Gap))
    end = End(
        record_count=len(recs),
        insn_count=insn_count,
        gap_count=gap_count,
        dropped_insns=dropped_insns,
    )
    data = encode_stream(recs + [end])
    return data, len(recs), insn_count, gap_count, dropped_insns


def write_package(
    package_dir: Any,
    manifest: Dict[str, Any],
    records: Iterable[Any],
    *,
    trace_name: Optional[str] = None,
    dropped_insns: int = 0,
    sync_dropped: bool = True,
) -> Path:
    """Write a manifest and binary trace into a new package directory.

    ``manifest`` is copied and updated with the trace file name, SHA-256 and
    record/instruction counts.  The manifest is validated before anything is
    written.  The caller is responsible for putting any module image files
    referenced by ``images[].file`` into the package directory.
    """

    pkg = Path(package_dir)
    man = copy.deepcopy(manifest)
    if not isinstance(man, dict):
        raise ValueError("manifest must be a JSON object")

    data, record_count, insn_count, gap_count, dropped = build_trace_bytes(
        records, dropped_insns=dropped_insns
    )

    trace_rel = trace_name or man.get("trace", {}).get("file") or "trace.bin"
    man.setdefault("trace", {})
    man["trace"].update(
        {
            "file": trace_rel,
            "sha256": hashlib.sha256(data).hexdigest(),
            "encoding": "vmtrace-bin/1",
            "record_count": record_count,
            "insn_count": insn_count,
        }
    )
    if sync_dropped:
        man.setdefault("capture", {})
        man["capture"]["dropped_insns"] = dropped
    validate_manifest(man)
    trace_path = resolve_package_file(pkg, trace_rel)

    pkg.mkdir(parents=True, exist_ok=True)
    trace_path.parent.mkdir(parents=True, exist_ok=True)
    trace_path.write_bytes(data)
    manifest_path = pkg / "manifest.json"
    manifest_path.write_text(
        json.dumps(man, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return pkg

"""Shared helpers for building synthetic VMTrace v1 test packages."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from vmtrace import (
    Gap,
    Insn,
    MemAccess,
    ThreadExit,
    ThreadStart,
    TraceHeader,
    build_trace_bytes,
    encode_record,
)
from vmtrace.records import INSN_FLAG_OPAQUE
from vmtrace.registers import REGISTER_COUNT, REG_INDEX

TID = 100
PID = 1000
TID2 = 200
PID2 = 2000
BASE_PC = 0x140001000
BASE_RSP = 0x000000000014FA00


def regs(**values: int) -> Tuple[int, ...]:
    out = [0] * REGISTER_COUNT
    for name, value in values.items():
        out[REG_INDEX[name]] = value
    return tuple(out)


def default_regs(rip: int = BASE_PC, rsp: int = BASE_RSP, rflags: int = 0x202) -> Tuple[int, ...]:
    return regs(rip=rip, rsp=rsp, rflags=rflags, fs_base=0x7FF000000000)


def mem(addr: int, data: Any) -> MemAccess:
    if isinstance(data, str):
        data = bytes.fromhex(data)
    return MemAccess(addr, data)


def insn(
    pc: int,
    data: Any,
    *,
    tid: int = TID,
    regs: Optional[Sequence[int]] = None,
    reads: Iterable[MemAccess] = (),
    writes: Iterable[MemAccess] = (),
    opaque: bool = False,
) -> Insn:
    if isinstance(data, str):
        data = bytes.fromhex(data)
    flags = INSN_FLAG_OPAQUE if opaque else 0
    return Insn(
        tid=tid,
        pc=pc,
        data=bytes(data),
        flags=flags,
        regs=None if regs is None else tuple(regs),
        reads=tuple(reads),
        writes=tuple(writes),
    )


def base_manifest(
    *,
    tier: str = "B",
    threads: Optional[List[Dict[str, Any]]] = None,
    images: Optional[List[Dict[str, Any]]] = None,
    dropped_insns: int = 0,
) -> Dict[str, Any]:
    if threads is None:
        threads = [
            {
                "tid": TID,
                "pid": PID,
                "image_id": 1,
                "exit_code": 0,
                "start_insn": 0,
            }
        ]
    if images is None:
        images = [
            {
                "id": 1,
                "name": "sample.exe",
                "base": "0x140000000",
                "size": 0x10000,
            }
        ]
    return {
        "schema": "vmtrace-manifest/1",
        "trace": {
            "file": "trace.bin",
            "sha256": "0" * 64,
            "encoding": "vmtrace-bin/1",
            "record_count": 0,
            "insn_count": 0,
        },
        "arch": "x86_64",
        "os": "windows",
        "tier": tier,
        "capture": {
            "tracer": "custom",
            "tracer_version": "test/1",
            "started_at": "2026-01-01T00:00:00Z",
            "clock": {"kind": "none"},
            "regions": [],
            "options": {},
            "dropped_insns": dropped_insns,
        },
        "threads": threads,
        "images": images,
    }


def build_records_bytes(records: List[Any], dropped_insns: int = 0) -> Tuple[bytes, int, int, int]:
    data, record_count, insn_count, gap_count, _ = build_trace_bytes(
        records, dropped_insns=dropped_insns
    )
    return data, record_count, insn_count, gap_count


def write_raw_package(
    path: Path,
    manifest: Dict[str, Any],
    trace_bytes: bytes,
    *,
    trace_name: str = "trace.bin",
    update_trace: bool = False,
) -> Path:
    """Write a package without validating; optionally fill in trace metadata."""

    pkg = Path(path)
    pkg.mkdir(parents=True, exist_ok=True)
    man = copy.deepcopy(manifest)
    if update_trace:
        man.setdefault("trace", {})
        man["trace"]["file"] = trace_name
        man["trace"]["encoding"] = "vmtrace-bin/1"
        man["trace"]["sha256"] = hashlib.sha256(trace_bytes).hexdigest()
        man["trace"]["record_count"] = man["trace"].get("record_count", 0)
        man["trace"]["insn_count"] = man["trace"].get("insn_count", 0)
    tpath = pkg / trace_name
    tpath.parent.mkdir(parents=True, exist_ok=True)
    tpath.write_bytes(trace_bytes)
    (pkg / "manifest.json").write_text(json.dumps(man, indent=2) + "\n", encoding="utf-8")
    return pkg


def make_package(
    path: Path,
    records: List[Any],
    manifest: Optional[Dict[str, Any]] = None,
    *,
    dropped_insns: int = 0,
) -> Path:
    """Write a complete package, updating trace metadata to match the records."""

    man = copy.deepcopy(manifest) if manifest is not None else base_manifest()
    data, record_count, insn_count, _gap_count, _dropped = build_trace_bytes(
        records, dropped_insns=dropped_insns
    )
    man["trace"]["file"] = "trace.bin"
    man["trace"]["encoding"] = "vmtrace-bin/1"
    man["trace"]["sha256"] = hashlib.sha256(data).hexdigest()
    man["trace"]["record_count"] = record_count
    man["trace"]["insn_count"] = insn_count
    # Keep the manifest's capture.dropped_insns in sync unless explicitly set.
    if man.get("capture", {}).get("dropped_insns", 0) == 0:
        man["capture"]["dropped_insns"] = dropped_insns
    return write_raw_package(path, man, data)


def add_end_record(records: List[Any], dropped_insns: int = 0) -> List[Any]:
    """Append an END record with counts computed from *records*."""

    from vmtrace import End

    insn_count = sum(1 for r in records if isinstance(r, Insn))
    gap_count = sum(1 for r in records if isinstance(r, Gap))
    return list(records) + [
        End(
            record_count=len(records),
            insn_count=insn_count,
            gap_count=gap_count,
            dropped_insns=dropped_insns,
        )
    ]


def simple_records(
    *,
    tid: int = TID,
    pid: int = PID,
    snapshot: Optional[Sequence[int]] = None,
    opaque_test: bool = False,
) -> List[Any]:
    """A minimal valid thread: two NOPs and an exit."""

    snapshot = snapshot if snapshot is not None else default_regs()
    recs: List[Any] = [
        TraceHeader(),
        ThreadStart(tid=tid, pid=pid, image_id=1, regs=tuple(snapshot)),
        insn(BASE_PC, "90", tid=tid),
        insn(BASE_PC + 1, "90", tid=tid),
        ThreadExit(tid=tid, exit_code=0, insn_count=2),
    ]
    return recs

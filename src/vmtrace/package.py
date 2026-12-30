"""Loading and semantic validation of a VMTrace v1 capture package."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .errors import ConsistencyError, ManifestError, PackageError, TraceFormatError
from .manifest import load_manifest, resolve_package_file
from .records import (
    ARCH_X86_64,
    End,
    Gap,
    GAP_REASON_NAMES,
    Insn,
    Marker,
    ThreadExit,
    ThreadStart,
    Timestamp,
    TraceHeader,
    describe_record,
    parse_records,
)
from .registers import REGISTER_COUNT, REGISTER_WIDTH, RIP_INDEX


@dataclass
class ThreadStats:
    tid: int
    pid: int
    image_id: int = 0
    insn_count: int = 0
    gap_count: int = 0
    snapshot_count: int = 0
    opaque_count: int = 0
    memory_reads: int = 0
    memory_writes: int = 0
    bytes_read: int = 0
    bytes_written: int = 0
    first_pc: Optional[int] = None
    last_pc: Optional[int] = None
    exited: bool = False
    exit_code: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tid": self.tid,
            "pid": self.pid,
            "image_id": self.image_id,
            "insn_count": self.insn_count,
            "gap_count": self.gap_count,
            "snapshot_count": self.snapshot_count,
            "opaque_count": self.opaque_count,
            "memory_reads": self.memory_reads,
            "memory_writes": self.memory_writes,
            "bytes_read": self.bytes_read,
            "bytes_written": self.bytes_written,
            "first_pc": None if self.first_pc is None else hex(self.first_pc),
            "last_pc": None if self.last_pc is None else hex(self.last_pc),
            "exited": self.exited,
            "exit_code": self.exit_code,
        }


@dataclass
class CaptureStats:
    record_count: int = 0
    insn_count: int = 0
    gap_count: int = 0
    snapshot_count: int = 0
    opaque_count: int = 0
    memory_reads: int = 0
    memory_writes: int = 0
    bytes_read: int = 0
    bytes_written: int = 0
    dropped_insns: int = 0
    threads: List[ThreadStats] = field(default_factory=list)
    markers: List[Dict[str, Any]] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "record_count": self.record_count,
            "insn_count": self.insn_count,
            "gap_count": self.gap_count,
            "snapshot_count": self.snapshot_count,
            "opaque_count": self.opaque_count,
            "memory_reads": self.memory_reads,
            "memory_writes": self.memory_writes,
            "bytes_read": self.bytes_read,
            "bytes_written": self.bytes_written,
            "dropped_insns": self.dropped_insns,
            "warnings": list(self.warnings),
            "threads": [t.to_dict() for t in self.threads],
            "markers": list(self.markers),
        }


class CapturePackage:
    """A validated VMTrace v1 package."""

    def __init__(
        self,
        path: Path,
        manifest: Dict[str, Any],
        header: TraceHeader,
        records: List[Any],
        events: Dict[int, List[Any]],
        starts: Dict[int, ThreadStart],
        exits: Dict[int, ThreadExit],
        stats: CaptureStats,
        trace_size: int,
    ) -> None:
        self.path = path
        self.manifest = manifest
        self.header = header
        self.records = records
        self.events = events
        self.starts = starts
        self.exits = exits
        self.stats = stats
        self.trace_size = trace_size

    # -- loading ---------------------------------------------------------

    @classmethod
    def load(cls, path: Any) -> "CapturePackage":
        pkg = Path(path)
        if not pkg.exists():
            raise PackageError("capture package not found: %s" % pkg)
        if not pkg.is_dir():
            raise PackageError("capture package is not a directory: %s" % pkg)

        manifest = load_manifest(pkg)
        trace_rel = manifest["trace"]["file"]
        trace_path = resolve_package_file(pkg, trace_rel)
        try:
            data = trace_path.read_bytes()
        except FileNotFoundError:
            raise PackageError("trace file not found: %s" % trace_rel)
        except OSError as exc:
            raise PackageError("cannot read trace file %s: %s" % (trace_rel, exc))

        digest = hashlib.sha256(data).hexdigest()
        if digest != manifest["trace"]["sha256"]:
            raise PackageError(
                "trace.bin sha256 mismatch: manifest=%s actual=%s"
                % (manifest["trace"]["sha256"], digest)
            )

        records = parse_records(data)
        header, events, starts, exits, stats = cls._validate(records, manifest)
        return cls(
            path=pkg.resolve(),
            manifest=manifest,
            header=header,
            records=records,
            events=events,
            starts=starts,
            exits=exits,
            stats=stats,
            trace_size=len(data),
        )

    # -- semantic validation ---------------------------------------------

    @staticmethod
    def _validate(
        records: List[Any], manifest: Dict[str, Any]
    ) -> Tuple[
        TraceHeader,
        Dict[int, List[Any]],
        Dict[int, ThreadStart],
        Dict[int, ThreadExit],
        CaptureStats,
    ]:
        first = records[0]
        if not isinstance(first, TraceHeader):
            raise TraceFormatError(
                "first record must be TRACE_HEADER, got %s" % describe_record(first)
            )
        if first.version_major != 1:
            raise TraceFormatError("unsupported trace major version %d" % first.version_major)
        if first.arch != ARCH_X86_64:
            raise TraceFormatError("unsupported trace arch id %d (expected x86_64)" % first.arch)
        if first.pointer_size != 8 or first.register_width != REGISTER_WIDTH or first.register_count != REGISTER_COUNT:
            raise TraceFormatError(
                "unsupported register/pointer layout: pointer_size=%d register_width=%d register_count=%d"
                % (first.pointer_size, first.register_width, first.register_count)
            )
        if first.flags != 0:
            raise TraceFormatError("TRACE_HEADER flags must be 0 in v1")

        early_end = next(
            (i for i, rec in enumerate(records[:-1]) if isinstance(rec, End)),
            None,
        )
        if early_end is not None:
            raise TraceFormatError("END record at index %d is not the last record" % early_end)

        last = records[-1]
        if not isinstance(last, End):
            raise TraceFormatError(
                "last record must be END, got %s (file may be truncated)" % describe_record(last)
            )

        record_count = len(records) - 1
        insn_count = 0
        gap_count = 0
        for i, rec in enumerate(records):
            if isinstance(rec, Insn):
                insn_count += 1
            elif isinstance(rec, Gap):
                gap_count += 1
            elif isinstance(rec, End) and i != len(records) - 1:
                raise TraceFormatError("END record at index %d is not the last record" % i)
            elif isinstance(rec, TraceHeader) and i != 0:
                raise TraceFormatError("duplicate TRACE_HEADER at index %d" % i)

        if last.record_count != record_count:
            raise ConsistencyError(
                "END record_count=%d but stream has %d records before END" % (last.record_count, record_count)
            )
        if last.insn_count != insn_count:
            raise ConsistencyError("END insn_count=%d but stream has %d INSN records" % (last.insn_count, insn_count))
        if last.gap_count != gap_count:
            raise ConsistencyError("END gap_count=%d but stream has %d GAP records" % (last.gap_count, gap_count))
        if manifest["trace"]["record_count"] != record_count:
            raise ConsistencyError(
                "manifest trace.record_count=%d does not match END record_count=%d"
                % (manifest["trace"]["record_count"], record_count)
            )
        if manifest["trace"]["insn_count"] != insn_count:
            raise ConsistencyError(
                "manifest trace.insn_count=%d does not match END insn_count=%d"
                % (manifest["trace"]["insn_count"], insn_count)
            )

        stats = CaptureStats(
            record_count=record_count,
            insn_count=insn_count,
            gap_count=gap_count,
            dropped_insns=last.dropped_insns,
        )
        if last.dropped_insns:
            stats.warnings.append("capture is incomplete: dropped_insns=%d" % last.dropped_insns)
        manifest_dropped = manifest["capture"].get("dropped_insns", 0)
        if manifest_dropped and manifest_dropped != last.dropped_insns:
            stats.warnings.append(
                "manifest capture.dropped_insns=%d differs from END dropped_insns=%d"
                % (manifest_dropped, last.dropped_insns)
            )

        tier = manifest["tier"]
        manifest_threads = {t["tid"]: t for t in manifest["threads"]}
        image_ids = {img["id"] for img in manifest["images"]}

        events: Dict[int, List[Any]] = {}
        starts: Dict[int, ThreadStart] = {}
        exits: Dict[int, ThreadExit] = {}
        thread_stats: Dict[int, ThreadStats] = {}
        pending_gap_pc: Dict[int, Optional[int]] = {}
        need_snapshot: Dict[int, bool] = {}

        def require_active(tid: int, rec: Any, index: int) -> ThreadStats:
            if tid not in starts:
                raise ConsistencyError(
                    "record #%d (%s) refers to tid %d before THREAD_START"
                    % (index, describe_record(rec), tid)
                )
            if tid in exits:
                raise ConsistencyError(
                    "record #%d (%s) appears after THREAD_EXIT for tid %d"
                    % (index, describe_record(rec), tid)
                )
            return thread_stats[tid]

        for index in range(1, len(records) - 1):
            rec = records[index]

            if isinstance(rec, ThreadStart):
                tid = rec.tid
                if tid == 0:
                    raise ConsistencyError("THREAD_START tid must be nonzero")
                if tid in starts:
                    raise ConsistencyError("duplicate THREAD_START for tid %d" % tid)
                if tid not in manifest_threads:
                    raise ConsistencyError(
                        "THREAD_START tid %d is not listed in manifest threads" % tid
                    )
                if rec.flags != 0:
                    raise ConsistencyError("THREAD_START flags must be 0 for tid %d" % tid)
                if rec.image_id != 0 and rec.image_id not in image_ids:
                    raise ConsistencyError(
                        "THREAD_START tid %d references unknown image_id %d" % (tid, rec.image_id)
                    )
                manifest_entry = manifest_threads[tid]
                if manifest_entry["pid"] != rec.pid:
                    raise ConsistencyError(
                        "THREAD_START tid %d pid %d differs from manifest pid %d"
                        % (tid, rec.pid, manifest_entry["pid"])
                    )
                if rec.regs[RIP_INDEX] == 0:
                    raise ConsistencyError("THREAD_START tid %d has rip 0" % tid)
                starts[tid] = rec
                events[tid] = []
                thread_stats[tid] = ThreadStats(tid=tid, pid=rec.pid, image_id=rec.image_id)
                pending_gap_pc[tid] = None
                need_snapshot[tid] = False
                continue

            if isinstance(rec, Timestamp):
                if rec.tid != 0:
                    require_active(rec.tid, rec, index)
                continue

            if isinstance(rec, Marker):
                if rec.tid != 0:
                    require_active(rec.tid, rec, index)
                stats.markers.append(
                    {
                        "tid": rec.tid,
                        "name": rec.name.decode("utf-8", "replace"),
                        "blob_len": len(rec.blob),
                    }
                )
                continue

            if isinstance(rec, ThreadExit):
                tid = rec.tid
                ts = require_active(tid, rec, index)
                if pending_gap_pc.get(tid) is not None:
                    raise ConsistencyError(
                        "tid %d has GAP at 0x%x without a following INSN before THREAD_EXIT"
                        % (tid, pending_gap_pc[tid])
                    )
                if rec.insn_count != ts.insn_count:
                    raise ConsistencyError(
                        "THREAD_EXIT tid %d insn_count=%d but thread has %d INSN records"
                        % (tid, rec.insn_count, ts.insn_count)
                    )
                entry_exit = manifest_threads[tid].get("exit_code")
                if entry_exit is not None and entry_exit != rec.exit_code:
                    raise ConsistencyError(
                        "THREAD_EXIT tid %d exit_code=%d differs from manifest exit_code=%d"
                        % (tid, rec.exit_code, entry_exit)
                    )
                exits[tid] = rec
                ts.exited = True
                ts.exit_code = rec.exit_code
                continue

            if isinstance(rec, Gap):
                tid = rec.tid
                ts = require_active(tid, rec, index)
                if rec.pc == 0:
                    raise ConsistencyError("GAP at record #%d has pc 0" % index)
                if rec.regs[RIP_INDEX] != rec.pc:
                    raise ConsistencyError(
                        "GAP tid %d snapshot rip 0x%x does not equal pc 0x%x"
                        % (tid, rec.regs[RIP_INDEX], rec.pc)
                    )
                if pending_gap_pc.get(tid) is not None:
                    raise ConsistencyError(
                        "tid %d has two GAP records without an INSN between them" % tid
                    )
                pending_gap_pc[tid] = rec.pc
                need_snapshot[tid] = False  # the GAP carries the post-state
                events[tid].append(rec)
                ts.gap_count += 1
                continue

            if isinstance(rec, Insn):
                tid = rec.tid
                if tid == 0:
                    raise ConsistencyError("INSN tid must be nonzero")
                ts = require_active(tid, rec, index)
                if rec.pc == 0:
                    raise ConsistencyError("INSN at record #%d has pc 0" % index)
                if rec.regs is not None and rec.regs[RIP_INDEX] != rec.pc:
                    raise ConsistencyError(
                        "INSN tid %d snapshot rip 0x%x does not equal pc 0x%x"
                        % (tid, rec.regs[RIP_INDEX], rec.pc)
                    )
                if not events[tid]:
                    expected_pc = starts[tid].regs[RIP_INDEX]
                    if rec.pc != expected_pc:
                        raise ConsistencyError(
                            "first INSN tid %d pc 0x%x does not equal THREAD_START rip 0x%x"
                            % (tid, rec.pc, expected_pc)
                        )
                if pending_gap_pc.get(tid) is not None:
                    if rec.pc != pending_gap_pc[tid]:
                        raise ConsistencyError(
                            "INSN tid %d pc 0x%x does not match preceding GAP pc 0x%x"
                            % (tid, rec.pc, pending_gap_pc[tid])
                        )
                    pending_gap_pc[tid] = None
                if need_snapshot.get(tid):
                    if not rec.snapshot:
                        raise ConsistencyError(
                            "Tier %s: INSN tid %d at 0x%x follows an OPAQUE instruction without SNAPSHOT"
                            % (tier, tid, rec.pc)
                        )
                    need_snapshot[tid] = False
                if tier == "A" and not rec.snapshot:
                    raise ConsistencyError(
                        "Tier A: INSN tid %d at 0x%x is missing SNAPSHOT" % (tid, rec.pc)
                    )
                events[tid].append(rec)
                ts.insn_count += 1
                if ts.first_pc is None:
                    ts.first_pc = rec.pc
                ts.last_pc = rec.pc
                if rec.snapshot:
                    ts.snapshot_count += 1
                    stats.snapshot_count += 1
                if rec.opaque:
                    ts.opaque_count += 1
                    stats.opaque_count += 1
                    need_snapshot[tid] = True
                ts.memory_reads += len(rec.reads)
                ts.memory_writes += len(rec.writes)
                read_bytes = sum(len(r.data) for r in rec.reads)
                write_bytes = sum(len(w.data) for w in rec.writes)
                ts.bytes_read += read_bytes
                ts.bytes_written += write_bytes
                stats.memory_reads += len(rec.reads)
                stats.memory_writes += len(rec.writes)
                stats.bytes_read += read_bytes
                stats.bytes_written += write_bytes
                continue

            # UnknownRecord is preserved and ignored by semantic checks.

        for tid, gap_pc in pending_gap_pc.items():
            if gap_pc is not None:
                raise ConsistencyError(
                    "tid %d has GAP at 0x%x without a following INSN" % (tid, gap_pc)
                )

        # Keep manifest order for deterministic output.
        for entry in manifest["threads"]:
            tid = entry["tid"]
            if tid in thread_stats:
                stats.threads.append(thread_stats[tid])

        return first, events, starts, exits, stats

    # -- reporting -------------------------------------------------------

    def _threads_without_start(self) -> List[int]:
        return [t["tid"] for t in self.manifest["threads"] if t["tid"] not in self.starts]

    def inspect_dict(self) -> Dict[str, Any]:
        """Summary suitable for ``vmtrace inspect --json``."""

        d = self.stats.to_dict()
        d.update(
            {
                "package": str(self.path),
                "schema": self.manifest["schema"],
                "tier": self.manifest["tier"],
                "arch": self.manifest["arch"],
                "os": self.manifest["os"],
                "trace": {
                    "file": self.manifest["trace"]["file"],
                    "encoding": self.manifest["trace"]["encoding"],
                    "sha256": self.manifest["trace"]["sha256"],
                    "bytes": self.trace_size,
                },
                "capture": {
                    "tracer": self.manifest["capture"]["tracer"],
                    "tracer_version": self.manifest["capture"]["tracer_version"],
                    "os_build": self.manifest["capture"].get("os_build"),
                    "started_at": self.manifest["capture"]["started_at"],
                },
                "images": [img["name"] for img in self.manifest["images"]],
                "threads_without_start": self._threads_without_start(),
            }
        )
        return d


def format_inspect_text(info: Dict[str, Any]) -> str:
    """Human-readable rendering of :meth:`CapturePackage.inspect_dict`."""

    lines: List[str] = []
    lines.append("package: %s" % info["package"])
    lines.append("format:  vmtrace-manifest/1, trace %s, tier %s" % (info["trace"]["encoding"], info["tier"]))
    lines.append("capture: %s %s (%s), started %s" % (
        info["capture"]["tracer"], info["capture"]["tracer_version"],
        info["capture"].get("os_build") or "os build unknown", info["capture"]["started_at"],
    ))
    lines.append("trace:   %d records, %.1f KiB, sha256 %s" % (
        info["record_count"], info["trace"]["bytes"] / 1024.0, info["trace"]["sha256"],
    ))
    lines.append(
        "events:  %d insns, %d gaps, %d snapshots, %d opaque, %d mem reads, %d mem writes"
        % (
            info["insn_count"], info["gap_count"], info["snapshot_count"], info["opaque_count"],
            info["memory_reads"], info["memory_writes"],
        )
    )
    lines.append(
        "data:    %d bytes read, %d bytes written, %d dropped insns"
        % (info["bytes_read"], info["bytes_written"], info["dropped_insns"])
    )
    lines.append("threads: %d" % len(info["threads"]))
    for t in info["threads"]:
        lines.append(
            "  tid %d (pid %d): %d insns, %d gaps, %d snapshots, %d opaque, %d reads, %d writes, first %s, last %s"
            % (
                t["tid"], t["pid"], t["insn_count"], t["gap_count"], t["snapshot_count"], t["opaque_count"],
                t["memory_reads"], t["memory_writes"], t["first_pc"] or "-", t["last_pc"] or "-",
            )
        )
    if info["images"]:
        lines.append("images:  %s" % ", ".join(info["images"]))
    for marker in info["markers"]:
        lines.append("marker:  tid=%d name=%s blob=%d bytes" % (marker["tid"], marker["name"], marker["blob_len"]))
    for warning in info["warnings"]:
        lines.append("warning: %s" % warning)
    for tid in info.get("threads_without_start", []):
        lines.append("note:    manifest thread tid %d has no THREAD_START record" % tid)
    return "\n".join(lines)

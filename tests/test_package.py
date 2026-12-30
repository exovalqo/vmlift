"""Package loading, semantic validation and reporting tests."""

from __future__ import annotations

import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from tests.common import (
    BASE_PC,
    PID,
    PID2,
    TID,
    TID2,
    base_manifest,
    build_records_bytes,
    default_regs,
    insn,
    make_package,
    mem,
    regs,
    simple_records,
    write_raw_package,
)
from vmtrace import (
    CapturePackage,
    ConsistencyError,
    End,
    Gap,
    Marker,
    ManifestError,
    PackageError,
    ThreadExit,
    ThreadStart,
    Timestamp,
    TraceFormatError,
    TraceHeader,
    UnknownRecord,
    encode_record,
    encode_stream,
    parse_records,
)
from vmtrace.package import format_inspect_text


class PackageTestBase(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.dir = Path(self._td.name) / "cap.vmt"

    def write_bytes(self, data, manifest=None, *, record_count=None, insn_count=None, dropped_manifest=None):
        man = copy.deepcopy(manifest) if manifest is not None else base_manifest()
        man["trace"].update(
            {
                "file": "trace.bin",
                "sha256": hashlib.sha256(data).hexdigest(),
                "encoding": "vmtrace-bin/1",
                "record_count": 0 if record_count is None else record_count,
                "insn_count": 0 if insn_count is None else insn_count,
            }
        )
        if dropped_manifest is not None:
            man["capture"]["dropped_insns"] = dropped_manifest
        write_raw_package(self.dir, man, data)
        return self.dir

    def write_records(self, records, manifest=None, *, dropped=0, append_end=True):
        if append_end:
            data, rc, ic, _gc = build_records_bytes(records, dropped_insns=dropped)
        else:
            data = encode_stream(records)
            rc = ic = 0
        if manifest is None:
            manifest = base_manifest()
        if manifest["capture"].get("dropped_insns", 0) == 0:
            manifest["capture"]["dropped_insns"] = dropped
        return self.write_bytes(data, manifest, record_count=rc, insn_count=ic)

    def load(self):
        return CapturePackage.load(self.dir)


class TestValidPackages(PackageTestBase):
    def test_minimal_package(self):
        recs = simple_records()
        pkg = make_package(self.dir, recs)
        p = CapturePackage.load(pkg)
        self.assertEqual(p.stats.record_count, 5)
        self.assertEqual(p.stats.insn_count, 2)
        self.assertEqual(p.stats.gap_count, 0)
        self.assertEqual(p.stats.snapshot_count, 0)
        self.assertEqual(p.stats.dropped_insns, 0)
        self.assertEqual(p.stats.warnings, [])
        self.assertEqual(len(p.stats.threads), 1)
        t = p.stats.threads[0]
        self.assertEqual((t.tid, t.pid, t.image_id), (TID, PID, 1))
        self.assertEqual(t.insn_count, 2)
        self.assertEqual(t.gap_count, 0)
        self.assertEqual(t.snapshot_count, 0)
        self.assertEqual(t.opaque_count, 0)
        self.assertEqual(t.first_pc, BASE_PC)
        self.assertEqual(t.last_pc, BASE_PC + 1)
        self.assertTrue(t.exited)
        self.assertEqual(t.exit_code, 0)
        self.assertIn(TID, p.starts)
        self.assertIn(TID, p.exits)
        self.assertEqual(len(p.events[TID]), 2)
        self.assertIsInstance(p.records[0], TraceHeader)
        self.assertIsInstance(p.records[-1], End)
        self.assertEqual(p.header.version_major, 1)
        self.assertEqual(p.trace_size, (self.dir / "trace.bin").stat().st_size)
        self.assertEqual(len(bytes.fromhex(p.manifest["trace"]["sha256"])), 32)

    def test_path_accepts_str_and_pathlib(self):
        make_package(self.dir, simple_records())
        self.assertEqual(CapturePackage.load(str(self.dir)).stats.record_count, 5)
        self.assertEqual(CapturePackage.load(self.dir).stats.record_count, 5)

    def test_memory_counts_and_sizes(self):
        state = regs(rip=BASE_PC, rax=0, rsp=0x14FA00, rflags=0x202)
        recs = [
            TraceHeader(),
            ThreadStart(tid=TID, pid=PID, image_id=1, regs=state),
            insn(
                BASE_PC,
                "488b03",
                regs=state,
                reads=[mem(0x14F900, "0010004001000000")],
            ),
            insn(
                BASE_PC + 3,
                "488903",
                reads=[mem(0x14F900, "0010004001000000")],
                writes=[mem(0x14F900, "0010004001000000")],
                regs=regs(rip=BASE_PC + 3, rsp=0x14FA00, rflags=0x202),
            ),
            ThreadExit(tid=TID, exit_code=0, insn_count=2),
        ]
        pkg = make_package(self.dir, recs)
        p = CapturePackage.load(pkg)
        self.assertEqual(p.stats.insn_count, 2)
        self.assertEqual(p.stats.snapshot_count, 2)
        self.assertEqual(p.stats.memory_reads, 2)
        self.assertEqual(p.stats.memory_writes, 1)
        self.assertEqual(p.stats.bytes_read, 16)
        self.assertEqual(p.stats.bytes_written, 8)
        t = p.stats.threads[0]
        self.assertEqual((t.memory_reads, t.memory_writes), (2, 1))

    def test_multi_thread_interleaved(self):
        s1 = default_regs()
        s2 = regs(rip=0x140002000, rsp=0x14FB00, rflags=0x202)
        recs = [
            TraceHeader(),
            ThreadStart(tid=TID, pid=PID, image_id=1, regs=s1),
            ThreadStart(tid=TID2, pid=PID2, image_id=1, regs=s2),
            insn(BASE_PC, "90", tid=TID),
            insn(0x140002000, "90", tid=TID2),
            insn(BASE_PC + 1, "90", tid=TID, regs=default_regs(rip=BASE_PC + 1)),
            insn(0x140002001, "90", tid=TID2, regs=regs(rip=0x140002001, rsp=0x14FB00, rflags=0x202)),
            ThreadExit(tid=TID, exit_code=0, insn_count=2),
            ThreadExit(tid=TID2, exit_code=0, insn_count=2),
        ]
        man = base_manifest(
            threads=[
                {"tid": TID, "pid": PID, "image_id": 1, "exit_code": 0},
                {"tid": TID2, "pid": PID2, "image_id": 1, "exit_code": 0},
            ]
        )
        pkg = make_package(self.dir, recs, man)
        p = CapturePackage.load(pkg)
        self.assertEqual([t.tid for t in p.stats.threads], [TID, TID2])
        self.assertEqual([e.pc for e in p.events[TID]], [BASE_PC, BASE_PC + 1])
        self.assertEqual([e.pc for e in p.events[TID2]], [0x140002000, 0x140002001])
        self.assertEqual(p.stats.insn_count, 4)
        self.assertEqual(p.stats.snapshot_count, 2)

    def test_markers_timestamps_and_unknown_records_are_tolerated(self):
        recs = [
            TraceHeader(),
            Marker(tid=0, name="global-start", blob=b"\x01\x02"),
            Timestamp(tid=0, ticks=1),
            ThreadStart(tid=TID, pid=PID, image_id=1, regs=default_regs()),
            Timestamp(tid=TID, ticks=2),
            Marker(tid=TID, name="vm_entry", blob=b"abc"),
            insn(BASE_PC, "90"),
            UnknownRecord(type=0x42, flags=0x7F, payload=b"\xde\xad"),
            insn(BASE_PC + 1, "90"),
            ThreadExit(tid=TID, exit_code=0, insn_count=2),
            Marker(tid=0, name="global-end"),
            Timestamp(tid=0, ticks=3),
            UnknownRecord(type=0xFE, flags=0, payload=b""),
        ]
        pkg = make_package(self.dir, recs)
        p = CapturePackage.load(pkg)
        self.assertEqual(p.stats.record_count, 13)
        self.assertEqual(p.stats.insn_count, 2)
        self.assertEqual(len(p.events[TID]), 2)
        self.assertEqual([m["name"] for m in p.stats.markers], ["global-start", "vm_entry", "global-end"])
        self.assertEqual(p.stats.markers[0]["tid"], 0)
        self.assertEqual(p.stats.markers[1]["blob_len"], 3)

    def test_gap_and_resync_flow(self):
        s0 = default_regs()
        s1 = regs(rip=BASE_PC + 1, rsp=0x14FA00, rflags=0x202)
        s2 = regs(rip=BASE_PC + 3, rsp=0x14FA00, rflags=0x202)
        recs = [
            TraceHeader(),
            ThreadStart(tid=TID, pid=PID, image_id=1, regs=s0),
            insn(BASE_PC, "90"),
            Gap(tid=TID, reason=2, pc=BASE_PC + 1, regs=s1),
            insn(BASE_PC + 1, "90"),
            Gap(tid=TID, reason=1, pc=BASE_PC + 3, regs=s2),
            insn(BASE_PC + 3, "90"),
            ThreadExit(tid=TID, exit_code=0, insn_count=3),
        ]
        pkg = make_package(self.dir, recs)
        p = CapturePackage.load(pkg)
        self.assertEqual(p.stats.gap_count, 2)
        self.assertEqual(p.stats.insn_count, 3)
        self.assertEqual(p.stats.threads[0].gap_count, 2)
        self.assertIsInstance(p.events[TID][1], Gap)
        self.assertEqual(p.events[TID][1].reason, 2)

    def test_dropped_insns_produces_warning(self):
        pkg = make_package(self.dir, simple_records(), dropped_insns=5)
        p = CapturePackage.load(pkg)
        self.assertEqual(p.stats.dropped_insns, 5)
        self.assertEqual(len(p.stats.warnings), 1)
        self.assertIn("dropped_insns=5", p.stats.warnings[0])
        self.assertEqual(p.manifest["capture"]["dropped_insns"], 5)

    def test_dropped_manifest_mismatch_produces_second_warning(self):
        records = simple_records()
        data, rc, ic, _gc = build_records_bytes(records, dropped_insns=5)
        man = base_manifest(dropped_insns=2)
        self.write_bytes(data, man, record_count=rc, insn_count=ic)
        p = self.load()
        self.assertEqual(len(p.stats.warnings), 2)
        self.assertIn("differs from END dropped_insns=5", p.stats.warnings[1])

    def test_manifest_thread_without_start_is_listed(self):
        s1 = default_regs()
        recs = [
            TraceHeader(),
            ThreadStart(tid=TID, pid=PID, image_id=1, regs=s1),
            insn(BASE_PC, "90"),
            ThreadExit(tid=TID, exit_code=0, insn_count=1),
        ]
        man = base_manifest(
            threads=[
                {"tid": TID, "pid": PID, "image_id": 1, "exit_code": 0},
                {"tid": TID2, "pid": PID2, "image_id": 1},
            ]
        )
        p = CapturePackage.load(make_package(self.dir, recs, man))
        self.assertEqual([t.tid for t in p.stats.threads], [TID])
        info = p.inspect_dict()
        self.assertEqual(info["threads_without_start"], [TID2])
        self.assertIn("has no THREAD_START", format_inspect_text(info))

    def test_inspect_dict_and_text(self):
        p = CapturePackage.load(make_package(self.dir, simple_records()))
        info = p.inspect_dict()
        json.dumps(info)  # must be JSON-serialisable
        self.assertEqual(info["package"], str(self.dir.resolve()))
        self.assertEqual(info["schema"], "vmtrace-manifest/1")
        self.assertEqual(info["tier"], "B")
        self.assertEqual(info["arch"], "x86_64")
        self.assertEqual(info["os"], "windows")
        self.assertEqual(info["trace"]["encoding"], "vmtrace-bin/1")
        self.assertEqual(info["trace"]["file"], "trace.bin")
        self.assertEqual(info["capture"]["tracer"], "custom")
        self.assertEqual(info["capture"]["tracer_version"], "test/1")
        self.assertEqual(info["images"], ["sample.exe"])
        self.assertEqual(info["threads_without_start"], [])
        text = format_inspect_text(info)
        for expected in ("format:", "capture:", "trace:", "events:", "threads: 1", "tid 100", "images:  sample.exe"):
            self.assertIn(expected, text)


class TestLoadErrors(PackageTestBase):
    def test_missing_package_or_not_directory(self):
        with self.assertRaisesRegex(PackageError, "not found"):
            CapturePackage.load(self.dir)
        self.dir.mkdir(parents=True)
        f = self.dir / "file"
        f.write_text("x")
        with self.assertRaisesRegex(PackageError, "not a directory"):
            CapturePackage.load(f)

    def test_missing_manifest_or_trace(self):
        self.dir.mkdir(parents=True)
        with self.assertRaisesRegex(ManifestError, "manifest.json not found"):
            CapturePackage.load(self.dir)
        make_package(self.dir, simple_records())
        (self.dir / "trace.bin").unlink()
        with self.assertRaisesRegex(PackageError, "trace file not found"):
            CapturePackage.load(self.dir)

    def test_trace_path_escape_rejected(self):
        make_package(self.dir, simple_records())
        man = base_manifest()
        man["trace"]["file"] = "../outside.bin"
        (self.dir / "manifest.json").write_text(json.dumps(man), encoding="utf-8")
        with self.assertRaises(ManifestError):
            CapturePackage.load(self.dir)

    def test_sha256_mismatch(self):
        make_package(self.dir, simple_records())
        data = bytearray((self.dir / "trace.bin").read_bytes())
        data[-1] ^= 0x01
        (self.dir / "trace.bin").write_bytes(bytes(data))
        with self.assertRaisesRegex(PackageError, "sha256 mismatch"):
            CapturePackage.load(self.dir)

    def test_empty_trace_stream(self):
        self.write_bytes(b"", record_count=0, insn_count=0)
        with self.assertRaisesRegex(TraceFormatError, "empty"):
            self.load()

    def test_first_record_must_be_header(self):
        recs = [
            ThreadStart(tid=TID, pid=PID, image_id=1, regs=default_regs()),
            insn(BASE_PC, "90"),
            ThreadExit(tid=TID, exit_code=0, insn_count=1),
        ]
        data = encode_stream(recs + [End(record_count=3, insn_count=1, gap_count=0)])
        self.write_bytes(data, record_count=3, insn_count=1)
        with self.assertRaisesRegex(TraceFormatError, "first record must be TRACE_HEADER"):
            self.load()

    def test_last_record_must_be_end(self):
        recs = [
            TraceHeader(),
            ThreadStart(tid=TID, pid=PID, image_id=1, regs=default_regs()),
            insn(BASE_PC, "90"),
            ThreadExit(tid=TID, exit_code=0, insn_count=1),
        ]
        self.write_records(recs, append_end=False)
        with self.assertRaisesRegex(TraceFormatError, "last record must be END"):
            self.load()

    def test_end_must_be_last(self):
        recs = [
            TraceHeader(),
            ThreadStart(tid=TID, pid=PID, image_id=1, regs=default_regs()),
            insn(BASE_PC, "90"),
            ThreadExit(tid=TID, exit_code=0, insn_count=1),
            End(record_count=5, insn_count=1, gap_count=0, dropped_insns=0),
            UnknownRecord(type=0x42, flags=0, payload=b""),
        ]
        data = encode_stream(recs)
        self.write_bytes(data, record_count=5, insn_count=1)
        with self.assertRaisesRegex(TraceFormatError, "END record at index 4 is not the last record"):
            self.load()

    def test_header_field_validation(self):
        def package_with_header(**changes):
            header = TraceHeader(**changes)
            recs = simple_records()
            recs[0] = header
            return self.write_records(recs)

        cases = [
            ({"version_major": 2}, "major version"),
            ({"arch": 2}, "arch id"),
            ({"pointer_size": 4}, "register/pointer layout"),
            ({"register_width": 4}, "register/pointer layout"),
            ({"register_count": 19}, "register/pointer layout"),
            ({"flags": 1}, "flags must be 0"),
        ]
        for change, fragment in cases:
            with self.subTest(change=change):
                package_with_header(**change)
                with self.assertRaisesRegex(TraceFormatError, fragment):
                    self.load()

    def test_minor_version_is_accepted(self):
        recs = simple_records()
        recs[0] = TraceHeader(version_minor=7)
        p = CapturePackage.load(make_package(self.dir, recs))
        self.assertEqual(p.header.version_minor, 7)

    def test_duplicate_header_is_rejected(self):
        recs = simple_records()
        recs.insert(1, TraceHeader())
        self.write_records(recs)
        with self.assertRaisesRegex(TraceFormatError, "duplicate TRACE_HEADER"):
            self.load()


class TestCountErrors(PackageTestBase):
    def _records_with_end(self, end):
        records = [
            TraceHeader(),
            ThreadStart(tid=TID, pid=PID, image_id=1, regs=default_regs()),
            insn(BASE_PC, "90"),
            ThreadExit(tid=TID, exit_code=0, insn_count=1),
        ]
        data = encode_stream(records + [end])
        # Manifest and END counts are set explicitly per test.
        return data

    def test_end_record_count_mismatch(self):
        data = self._records_with_end(End(record_count=99, insn_count=1, gap_count=0))
        self.write_bytes(data, record_count=99, insn_count=1)
        with self.assertRaisesRegex(ConsistencyError, "END record_count=99 but stream has 4"):
            self.load()

    def test_end_insn_count_mismatch(self):
        data = self._records_with_end(End(record_count=4, insn_count=9, gap_count=0))
        self.write_bytes(data, record_count=4, insn_count=9)
        with self.assertRaisesRegex(ConsistencyError, "END insn_count=9 but stream has 1"):
            self.load()

    def test_end_gap_count_mismatch(self):
        data = self._records_with_end(End(record_count=4, insn_count=1, gap_count=2))
        self.write_bytes(data, record_count=4, insn_count=1)
        with self.assertRaisesRegex(ConsistencyError, "END gap_count=2 but stream has 0"):
            self.load()

    def test_manifest_record_count_mismatch(self):
        data = self._records_with_end(End(record_count=4, insn_count=1, gap_count=0))
        self.write_bytes(data, record_count=5, insn_count=1)
        with self.assertRaisesRegex(ConsistencyError, "manifest trace.record_count=5"):
            self.load()

    def test_manifest_insn_count_mismatch(self):
        data = self._records_with_end(End(record_count=4, insn_count=1, gap_count=0))
        self.write_bytes(data, record_count=4, insn_count=2)
        with self.assertRaisesRegex(ConsistencyError, "manifest trace.insn_count=2"):
            self.load()


class TestThreadOrderingErrors(PackageTestBase):
    def test_duplicate_thread_start(self):
        recs = simple_records()
        recs.insert(2, ThreadStart(tid=TID, pid=PID, image_id=1, regs=default_regs()))
        self.write_records(recs)
        with self.assertRaisesRegex(ConsistencyError, "duplicate THREAD_START"):
            self.load()

    def test_thread_start_tid_zero(self):
        recs = simple_records()
        recs[1] = ThreadStart(tid=0, pid=PID, image_id=1, regs=default_regs())
        self.write_records(recs)
        with self.assertRaisesRegex(ConsistencyError, "THREAD_START tid must be nonzero"):
            self.load()

    def test_thread_start_not_in_manifest(self):
        recs = simple_records(tid=999, pid=999)
        self.write_records(recs)
        with self.assertRaisesRegex(ConsistencyError, "not listed in manifest"):
            self.load()

    def test_thread_start_pid_mismatch(self):
        recs = simple_records(pid=PID + 1)
        self.write_records(recs)
        with self.assertRaisesRegex(ConsistencyError, "differs from manifest pid"):
            self.load()

    def test_thread_start_flags_and_image_id(self):
        recs = simple_records()
        recs[1] = ThreadStart(tid=TID, pid=PID, image_id=1, flags=1, regs=default_regs())
        self.write_records(recs)
        with self.assertRaisesRegex(ConsistencyError, "THREAD_START flags must be 0"):
            self.load()
        recs[1] = ThreadStart(tid=TID, pid=PID, image_id=9, regs=default_regs())
        self.write_records(recs)
        with self.assertRaisesRegex(ConsistencyError, "unknown image_id 9"):
            self.load()

    def test_thread_start_zero_rip(self):
        state = list(default_regs())
        state[16] = 0
        recs = [
            TraceHeader(),
            ThreadStart(tid=TID, pid=PID, image_id=1, regs=tuple(state)),
            insn(BASE_PC, "90"),
            ThreadExit(tid=TID, exit_code=0, insn_count=1),
        ]
        self.write_records(recs)
        with self.assertRaisesRegex(ConsistencyError, "has rip 0"):
            self.load()

    def test_insn_before_thread_start(self):
        recs = simple_records()
        recs.insert(1, insn(BASE_PC, "90"))
        self.write_records(recs)
        with self.assertRaisesRegex(ConsistencyError, "before THREAD_START"):
            self.load()

    def test_insn_tid_zero(self):
        recs = simple_records()
        recs[2] = insn(BASE_PC, "90", tid=0)
        self.write_records(recs)
        with self.assertRaisesRegex(ConsistencyError, "INSN tid must be nonzero"):
            self.load()

    def test_insn_after_thread_exit(self):
        recs = simple_records()
        recs[-1] = ThreadExit(tid=TID, exit_code=0, insn_count=2)
        recs.insert(5, insn(BASE_PC + 2, "90"))
        self.write_records(recs)
        with self.assertRaisesRegex(ConsistencyError, "after THREAD_EXIT"):
            self.load()

    def test_duplicate_thread_exit(self):
        recs = simple_records()
        recs.append(ThreadExit(tid=TID, exit_code=0, insn_count=2))
        self.write_records(recs)
        with self.assertRaisesRegex(ConsistencyError, "after THREAD_EXIT"):
            self.load()

    def test_insn_zero_pc(self):
        recs = [
            TraceHeader(),
            ThreadStart(tid=TID, pid=PID, image_id=1, regs=default_regs()),
            insn(0, "90"),
            ThreadExit(tid=TID, exit_code=0, insn_count=1),
        ]
        self.write_records(recs)
        with self.assertRaisesRegex(ConsistencyError, "INSN at record #2 has pc 0"):
            self.load()

    def test_first_insn_pc_mismatch(self):
        recs = simple_records()
        recs[2] = insn(BASE_PC + 5, "90")
        self.write_records(recs)
        with self.assertRaisesRegex(ConsistencyError, "first INSN tid"):
            self.load()

    def test_snapshot_rip_must_match_pc(self):
        recs = simple_records()
        recs[2] = insn(BASE_PC, "90", regs=default_regs(rip=BASE_PC + 5))
        self.write_records(recs)
        with self.assertRaisesRegex(ConsistencyError, "snapshot rip"):
            self.load()

    def test_thread_exit_insn_count_mismatch(self):
        recs = simple_records()
        recs[-1] = ThreadExit(tid=TID, exit_code=0, insn_count=99)
        self.write_records(recs)
        with self.assertRaisesRegex(ConsistencyError, "THREAD_EXIT tid 100 insn_count=99"):
            self.load()

    def test_thread_exit_code_manifest_mismatch(self):
        man = base_manifest()
        man["threads"][0]["exit_code"] = 7
        self.write_records(simple_records(), man)
        with self.assertRaisesRegex(ConsistencyError, "differs from manifest exit_code=7"):
            self.load()

    def test_thread_exit_on_unstarted_thread(self):
        recs = [TraceHeader(), ThreadExit(tid=TID, exit_code=0, insn_count=0)]
        self.write_records(recs)
        with self.assertRaisesRegex(ConsistencyError, "before THREAD_START"):
            self.load()


class TestSnapshotAndGapRules(PackageTestBase):
    def test_tier_a_requires_snapshot_on_every_insn(self):
        man = base_manifest(tier="A")
        recs = simple_records()
        recs[2] = insn(BASE_PC, "90", regs=default_regs())
        self.write_records(recs, man)
        with self.assertRaisesRegex(ConsistencyError, "Tier A: INSN tid 100 at 0x140001001"):
            self.load()

    def test_tier_a_accepts_full_snapshots(self):
        man = base_manifest(tier="A")
        recs = [
            TraceHeader(),
            ThreadStart(tid=TID, pid=PID, image_id=1, regs=default_regs()),
            insn(BASE_PC, "90", regs=default_regs()),
            insn(BASE_PC + 1, "90", regs=default_regs(rip=BASE_PC + 1)),
            ThreadExit(tid=TID, exit_code=0, insn_count=2),
        ]
        p = CapturePackage.load(make_package(self.dir, recs, man))
        self.assertEqual(p.manifest["tier"], "A")
        self.assertEqual(p.stats.snapshot_count, 2)

    def test_tier_b_opaque_requires_snapshot_on_next_insn(self):
        recs = [
            TraceHeader(),
            ThreadStart(tid=TID, pid=PID, image_id=1, regs=default_regs()),
            insn(BASE_PC, "0f31", opaque=True),
            insn(BASE_PC + 2, "90"),
            ThreadExit(tid=TID, exit_code=0, insn_count=2),
        ]
        self.write_records(recs)
        with self.assertRaisesRegex(ConsistencyError, "follows an OPAQUE instruction without SNAPSHOT"):
            self.load()

    def test_tier_b_opaque_with_snapshot_passes(self):
        recs = [
            TraceHeader(),
            ThreadStart(tid=TID, pid=PID, image_id=1, regs=default_regs()),
            insn(BASE_PC, "0f31", opaque=True),
            insn(BASE_PC + 2, "90", regs=default_regs(rip=BASE_PC + 2)),
            ThreadExit(tid=TID, exit_code=0, insn_count=2),
        ]
        p = CapturePackage.load(make_package(self.dir, recs))
        self.assertEqual(p.stats.opaque_count, 1)

    def test_opaque_as_last_instruction_needs_no_following_snapshot(self):
        recs = [
            TraceHeader(),
            ThreadStart(tid=TID, pid=PID, image_id=1, regs=default_regs()),
            insn(BASE_PC, "0f31", opaque=True),
            ThreadExit(tid=TID, exit_code=0, insn_count=1),
        ]
        p = CapturePackage.load(make_package(self.dir, recs))
        self.assertEqual(p.stats.opaque_count, 1)

    def test_opaque_followed_by_gap_resyncs_without_snapshot(self):
        recs = [
            TraceHeader(),
            ThreadStart(tid=TID, pid=PID, image_id=1, regs=default_regs()),
            insn(BASE_PC, "0f31", opaque=True),
            Gap(tid=TID, reason=2, pc=BASE_PC + 2, regs=default_regs(rip=BASE_PC + 2)),
            insn(BASE_PC + 2, "90"),
            ThreadExit(tid=TID, exit_code=0, insn_count=2),
        ]
        p = CapturePackage.load(make_package(self.dir, recs))
        self.assertEqual(p.stats.gap_count, 1)

    def test_gap_pc_zero_rejected(self):
        recs = [
            TraceHeader(),
            ThreadStart(tid=TID, pid=PID, image_id=1, regs=default_regs()),
            Gap(tid=TID, reason=0, pc=0, regs=regs(rsp=0x14FA00)),
            insn(BASE_PC, "90"),
            ThreadExit(tid=TID, exit_code=0, insn_count=1),
        ]
        self.write_records(recs)
        with self.assertRaisesRegex(ConsistencyError, "GAP at record #2 has pc 0"):
            self.load()

    def test_gap_rip_must_equal_pc(self):
        recs = [
            TraceHeader(),
            ThreadStart(tid=TID, pid=PID, image_id=1, regs=default_regs()),
            Gap(tid=TID, reason=0, pc=BASE_PC, regs=default_regs(rip=BASE_PC + 4)),
            insn(BASE_PC, "90"),
            ThreadExit(tid=TID, exit_code=0, insn_count=1),
        ]
        self.write_records(recs)
        with self.assertRaisesRegex(ConsistencyError, "GAP tid 100 snapshot rip"):
            self.load()

    def test_two_gaps_without_insn_rejected(self):
        recs = [
            TraceHeader(),
            ThreadStart(tid=TID, pid=PID, image_id=1, regs=default_regs()),
            Gap(tid=TID, reason=0, pc=BASE_PC, regs=default_regs()),
            Gap(tid=TID, reason=0, pc=BASE_PC, regs=default_regs()),
            insn(BASE_PC, "90"),
            ThreadExit(tid=TID, exit_code=0, insn_count=1),
        ]
        self.write_records(recs)
        with self.assertRaisesRegex(ConsistencyError, "two GAP records without an INSN"):
            self.load()

    def test_gap_without_following_insn_before_exit(self):
        recs = [
            TraceHeader(),
            ThreadStart(tid=TID, pid=PID, image_id=1, regs=default_regs()),
            Gap(tid=TID, reason=0, pc=BASE_PC, regs=default_regs()),
            ThreadExit(tid=TID, exit_code=0, insn_count=0),
        ]
        self.write_records(recs)
        with self.assertRaisesRegex(ConsistencyError, "without a following INSN before THREAD_EXIT"):
            self.load()

    def test_gap_without_following_insn_at_end(self):
        recs = [
            TraceHeader(),
            ThreadStart(tid=TID, pid=PID, image_id=1, regs=default_regs()),
            Gap(tid=TID, reason=0, pc=BASE_PC, regs=default_regs()),
        ]
        self.write_records(recs)
        with self.assertRaisesRegex(ConsistencyError, "without a following INSN"):
            self.load()

    def test_insn_after_gap_must_match_gap_pc(self):
        recs = [
            TraceHeader(),
            ThreadStart(tid=TID, pid=PID, image_id=1, regs=default_regs()),
            Gap(tid=TID, reason=0, pc=BASE_PC, regs=default_regs()),
            insn(BASE_PC + 1, "90"),
            ThreadExit(tid=TID, exit_code=0, insn_count=1),
        ]
        self.write_records(recs)
        with self.assertRaisesRegex(ConsistencyError, "does not match preceding GAP pc"):
            self.load()

    def test_gap_for_unknown_thread(self):
        recs = [
            TraceHeader(),
            Gap(tid=TID, reason=0, pc=BASE_PC, regs=default_regs()),
        ]
        self.write_records(recs)
        with self.assertRaisesRegex(ConsistencyError, "before THREAD_START"):
            self.load()

    def test_gap_after_thread_exit(self):
        recs = simple_records()
        recs.append(Gap(tid=TID, reason=0, pc=BASE_PC + 2, regs=default_regs(rip=BASE_PC + 2)))
        self.write_records(recs)
        with self.assertRaisesRegex(ConsistencyError, "after THREAD_EXIT"):
            self.load()


class TestMetadataOrderingRules(PackageTestBase):
    def test_per_thread_marker_before_start_rejected(self):
        recs = [
            TraceHeader(),
            Marker(tid=TID, name="too-early"),
            ThreadStart(tid=TID, pid=PID, image_id=1, regs=default_regs()),
            ThreadExit(tid=TID, exit_code=0, insn_count=0),
        ]
        self.write_records(recs)
        with self.assertRaisesRegex(ConsistencyError, "before THREAD_START"):
            self.load()

    def test_per_thread_marker_after_exit_rejected(self):
        recs = simple_records()
        recs.append(Marker(tid=TID, name="too-late"))
        self.write_records(recs)
        with self.assertRaisesRegex(ConsistencyError, "after THREAD_EXIT"):
            self.load()

    def test_per_thread_timestamp_after_exit_rejected(self):
        recs = simple_records()
        recs.append(Timestamp(tid=TID, ticks=1))
        self.write_records(recs)
        with self.assertRaisesRegex(ConsistencyError, "after THREAD_EXIT"):
            self.load()

    def test_global_timestamp_before_start_is_allowed(self):
        recs = simple_records()
        recs.insert(1, Timestamp(tid=0, ticks=1))
        p = CapturePackage.load(make_package(self.dir, recs))
        self.assertEqual(p.stats.insn_count, 2)


if __name__ == "__main__":
    unittest.main()

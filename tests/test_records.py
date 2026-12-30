"""Codec tests for VMTrace v1 records."""

from __future__ import annotations

import struct
import unittest

from tests.common import default_regs, mem, regs
from vmtrace import (
    End,
    Gap,
    Insn,
    Marker,
    MemAccess,
    ThreadExit,
    ThreadStart,
    Timestamp,
    TraceFormatError,
    TraceHeader,
    UnknownRecord,
    decode_record,
    encode_record,
    encode_stream,
    iter_record_payloads,
    parse_records,
)
from vmtrace.records import (
    ARCH_X86_64,
    FORMAT_MAJOR,
    FORMAT_MINOR,
    INSN_FLAG_OPAQUE,
    INSN_FLAG_SNAPSHOT,
    REC_END,
    REC_GAP,
    REC_INSN,
    REC_MARKER,
    REC_THREAD_EXIT,
    REC_THREAD_START,
    REC_TIMESTAMP,
    REC_TRACE_HEADER,
    TRACE_MAGIC,
)


def roundtrip(rec):
    raw = encode_record(rec)
    rtype, flags, payload_len = struct.unpack_from("<BBH", raw, 0)
    payload = raw[4 : 4 + payload_len]
    return raw, rtype, flags, payload, decode_record(rtype, flags, payload, 0)


class TestRecordSizes(unittest.TestCase):
    def test_trace_header_layout(self):
        raw, rtype, flags, payload, decoded = roundtrip(TraceHeader(host_start_qpc=0x123456789ABCDEF0))
        self.assertEqual(rtype, REC_TRACE_HEADER)
        self.assertEqual(flags, 0)
        self.assertEqual(len(payload), 28)
        self.assertEqual(len(raw), 32)
        self.assertEqual(payload[:8], b"VMTRACE1")
        self.assertEqual(struct.unpack_from("<HH", payload, 8), (1, 0))
        self.assertEqual(struct.unpack_from("<BBBB", payload, 12), (ARCH_X86_64, 8, 8, 20))
        self.assertEqual(struct.unpack_from("<Q", payload, 16)[0], 0x123456789ABCDEF0)
        self.assertEqual(decoded, TraceHeader(host_start_qpc=0x123456789ABCDEF0))

    def test_thread_start_layout(self):
        state = regs(rip=0x140001000, rsp=0x14FA00)
        rec = ThreadStart(tid=7, pid=8, image_id=1, regs=state)
        raw, rtype, flags, payload, decoded = roundtrip(rec)
        self.assertEqual(rtype, REC_THREAD_START)
        self.assertEqual(len(payload), 4 + 4 + 4 + 4 + 160)
        self.assertEqual(len(raw), 180)
        self.assertEqual(decoded, rec)

    def test_insn_minimal_layout(self):
        rec = Insn(tid=1, pc=0x140001000, data=b"\x90")
        raw, rtype, flags, payload, decoded = roundtrip(rec)
        self.assertEqual(rtype, REC_INSN)
        self.assertEqual(flags, 0)
        # tid(4)+pc(8)+len(1)+bytes(1)+insn_flags(1)+nreads(2)+nwrites(2)
        self.assertEqual(len(payload), 19)
        self.assertEqual(len(raw), 23)
        self.assertEqual(decoded, rec)

    def test_insn_full_layout(self):
        state = default_regs()
        rec = Insn(
            tid=1,
            pc=0x140001000,
            data=bytes.fromhex("488b4608"),
            flags=INSN_FLAG_OPAQUE,
            regs=state,
            reads=(mem(0x14F808, "8877665544332211"),),
            writes=(mem(0x14F800, "00112233"), mem(0x14F804, "00")),
        )
        raw, rtype, flags, payload, decoded = roundtrip(rec)
        self.assertEqual(rtype, REC_INSN)
        self.assertTrue(decoded.snapshot)
        self.assertTrue(decoded.opaque)
        self.assertEqual(decoded.regs, state)
        self.assertEqual(decoded.reads, rec.reads)
        self.assertEqual(decoded.writes, rec.writes)
        # minimal (19) + extra 3 instruction bytes + snapshot (160) + reads + writes
        expected = 19 + 3 + 160 + (8 + 1 + 8) + (8 + 1 + 4) + (8 + 1 + 1)
        self.assertEqual(len(payload), expected)
        # Header flags are always zero on encoded records.
        self.assertEqual(flags, 0)

    def test_insn_snapshot_flag_is_implied_by_regs(self):
        rec = Insn(tid=1, pc=0x140001000, data=b"\x90", regs=default_regs())
        self.assertEqual(rec.flags & INSN_FLAG_SNAPSHOT, INSN_FLAG_SNAPSHOT)
        _, _, _, _, decoded = roundtrip(rec)
        self.assertIsNotNone(decoded.regs)
        self.assertTrue(decoded.snapshot)

    def test_gap_layout(self):
        state = default_regs(rip=0x140002000)
        rec = Gap(tid=2, reason=2, pc=0x140002000, regs=state)
        raw, rtype, flags, payload, decoded = roundtrip(rec)
        self.assertEqual(rtype, REC_GAP)
        self.assertEqual(len(payload), 4 + 1 + 3 + 8 + 160)
        self.assertEqual(len(raw), 180)
        self.assertEqual(decoded, rec)

    def test_thread_exit_layout(self):
        rec = ThreadExit(tid=2, exit_code=0xC0000005, insn_count=1234)
        raw, rtype, flags, payload, decoded = roundtrip(rec)
        self.assertEqual(rtype, REC_THREAD_EXIT)
        self.assertEqual(len(payload), 16)
        self.assertEqual(decoded, rec)

    def test_timestamp_layout(self):
        for tid in (0, 5):
            rec = Timestamp(tid=tid, ticks=0xDEADBEEFCAFEBABE)
            raw, rtype, flags, payload, decoded = roundtrip(rec)
            self.assertEqual(rtype, REC_TIMESTAMP)
            self.assertEqual(len(payload), 16)
            self.assertEqual(decoded, rec)

    def test_marker_layout_and_utf8(self):
        rec = Marker(tid=0, name="vm_\u00e9ntry", blob=b"\x00\x01\xff")
        raw, rtype, flags, payload, decoded = roundtrip(rec)
        self.assertEqual(rtype, REC_MARKER)
        name = rec.name
        self.assertEqual(len(payload), 4 + 2 + 4 + len(name) + 3)
        self.assertEqual(decoded, rec)
        self.assertEqual(decoded.name.decode("utf-8"), "vm_\u00e9ntry")

    def test_end_layout(self):
        rec = End(record_count=10, insn_count=7, gap_count=2, dropped_insns=3)
        raw, rtype, flags, payload, decoded = roundtrip(rec)
        self.assertEqual(rtype, REC_END)
        self.assertEqual(len(payload), 32)
        self.assertEqual(len(raw), 36)
        self.assertEqual(decoded, rec)

    def test_unknown_record_roundtrip(self):
        rec = UnknownRecord(type=0x42, flags=0xAA, payload=b"\x01\x02\x03")
        raw, rtype, flags, payload, decoded = roundtrip(rec)
        self.assertEqual(rtype, 0x42)
        self.assertEqual(flags, 0xAA)
        self.assertEqual(payload, b"\x01\x02\x03")
        self.assertEqual(decoded, rec)
        # UnknownRecord preserves framing flags on re-encode; known records do not.
        self.assertEqual(encode_record(decoded), raw)

    def test_private_record_range(self):
        rec = UnknownRecord(type=0xFF, flags=0, payload=b"")
        _, rtype, _, _, decoded = roundtrip(rec)
        self.assertEqual(rtype, 0xFF)
        self.assertEqual(decoded, UnknownRecord(type=0xFF, flags=0, payload=b""))


class TestStreams(unittest.TestCase):
    def test_encode_stream_and_parse_records(self):
        records = [
            TraceHeader(),
            ThreadStart(tid=1, pid=2, image_id=0, regs=default_regs()),
            Insn(tid=1, pc=0x140001000, data=b"\x90"),
            UnknownRecord(type=0x20, flags=0, payload=b"abc"),
            Marker(tid=0, name="x"),
            ThreadExit(tid=1, exit_code=0, insn_count=1),
            End(record_count=6, insn_count=1, gap_count=0, dropped_insns=0),
        ]
        data = encode_stream(records)
        parsed = parse_records(data)
        self.assertEqual(parsed, records)
        self.assertEqual(len(data), sum(len(encode_record(r)) for r in records))

    def test_iter_record_payloads_offsets(self):
        a = encode_record(Timestamp(tid=0, ticks=1))
        b = encode_record(Marker(tid=0, name="m", blob=b"z"))
        items = list(iter_record_payloads(a + b))
        self.assertEqual([i[3] for i in items], [0, len(a)])
        self.assertEqual([i[0] for i in items], [REC_TIMESTAMP, REC_MARKER])
        self.assertEqual([i[2] for i in items], [a[4:], b[4:]])

    def test_empty_stream_has_no_records(self):
        self.assertEqual(list(iter_record_payloads(b"")), [])
        with self.assertRaises(TraceFormatError):
            parse_records(b"")


class TestDecodeErrors(unittest.TestCase):
    def test_truncated_header(self):
        with self.assertRaises(TraceFormatError):
            list(iter_record_payloads(b"\x00\x00\x00"))

    def test_payload_overruns_stream(self):
        with self.assertRaises(TraceFormatError):
            list(iter_record_payloads(struct.pack("<BBH", REC_END, 0, 32) + b"\x00" * 31))

    def decode(self, rtype, payload, flags=0):
        return decode_record(rtype, flags, payload, 0)

    def test_bad_magic(self):
        payload = b"VMTRACE2" + encode_record(TraceHeader())[4:][8:]
        with self.assertRaisesRegex(TraceFormatError, "magic"):
            self.decode(REC_TRACE_HEADER, payload)

    def test_trailing_header_bytes(self):
        payload = encode_record(TraceHeader())[4:] + b"\x00"
        with self.assertRaisesRegex(TraceFormatError, "trailing"):
            self.decode(REC_TRACE_HEADER, payload)

    def test_truncated_known_records(self):
        cases = [
            (REC_END, b"\x00" * 31),
            (REC_THREAD_START, b"\x00" * 20),
            (REC_INSN, b"\x00" * 18),
            (REC_GAP, b"\x00" * 20),
            (REC_THREAD_EXIT, b"\x00" * 15),
            (REC_TIMESTAMP, b"\x00" * 15),
            (REC_MARKER, b"\x00" * 9),
        ]
        for rtype, payload in cases:
            with self.subTest(rtype=rtype):
                with self.assertRaises(TraceFormatError):
                    self.decode(rtype, payload)

    def test_insn_length_zero_or_too_large(self):
        base = struct.pack("<IQB", 1, 0x1000, 0) + b"\x00"
        with self.assertRaisesRegex(TraceFormatError, "length"):
            self.decode(REC_INSN, base)
        base = struct.pack("<IQB", 1, 0x1000, 16) + b"\x90" * 16
        with self.assertRaisesRegex(TraceFormatError, "length"):
            self.decode(REC_INSN, base)

    def test_insn_unknown_flag(self):
        payload = struct.pack("<IQB", 1, 0x1000, 1) + b"\x90" + bytes([0x04]) + b"\x00\x00\x00\x00"
        with self.assertRaisesRegex(TraceFormatError, "flags"):
            self.decode(REC_INSN, payload)

    def test_insn_memory_size_zero_rejected(self):
        payload = (
            struct.pack("<IQB", 1, 0x1000, 1)
            + b"\x90"
            + b"\x00"
            + struct.pack("<H", 1)
            + struct.pack("<QB", 0x2000, 0)
        )
        with self.assertRaisesRegex(TraceFormatError, "size"):
            self.decode(REC_INSN, payload)

    def test_insn_missing_memory_bytes(self):
        payload = (
            struct.pack("<IQB", 1, 0x1000, 1)
            + b"\x90"
            + b"\x00"
            + struct.pack("<H", 1)
            + struct.pack("<QB", 0x2000, 8)
            + b"\x00\x00"
        )
        with self.assertRaises(TraceFormatError):
            self.decode(REC_INSN, payload)

    def test_insn_trailing_payload(self):
        payload = struct.pack("<IQB", 1, 0x1000, 1) + b"\x90" + b"\x00" + b"\x00\x00\x00\x00" + b"\x00"
        with self.assertRaisesRegex(TraceFormatError, "trailing"):
            self.decode(REC_INSN, payload)

    def test_gap_reserved_bytes_must_be_zero(self):
        payload = struct.pack("<IB", 1, 2) + b"\x00\x00\x01" + struct.pack("<Q", 0x1000) + b"\x00" * 160
        with self.assertRaisesRegex(TraceFormatError, "reserved"):
            self.decode(REC_GAP, payload)

    def test_gap_unknown_reason(self):
        payload = struct.pack("<IB", 1, 6) + b"\x00\x00\x00" + struct.pack("<Q", 0x1000) + b"\x00" * 160
        with self.assertRaisesRegex(TraceFormatError, "reason"):
            self.decode(REC_GAP, payload)

    def test_timestamp_reserved_must_be_zero(self):
        payload = struct.pack("<IIQ", 0, 1, 123)
        with self.assertRaisesRegex(TraceFormatError, "reserved"):
            self.decode(REC_TIMESTAMP, payload)

    def test_marker_trailing_bytes(self):
        payload = struct.pack("<IHI", 0, 1, 1) + b"x" + b"y" + b"z"
        with self.assertRaisesRegex(TraceFormatError, "trailing"):
            self.decode(REC_MARKER, payload)

    def test_decoded_marker_empty_name_is_invalid(self):
        payload = struct.pack("<IHI", 0, 0, 0)
        with self.assertRaises(TraceFormatError):
            self.decode(REC_MARKER, payload)


class TestPythonValidation(unittest.TestCase):
    def test_memaccess_bounds(self):
        with self.assertRaises(ValueError):
            MemAccess(-1, b"\x00")
        with self.assertRaises(ValueError):
            MemAccess(0x10000000000000000, b"\x00")
        with self.assertRaises(ValueError):
            MemAccess(0, b"")
        with self.assertRaises(ValueError):
            MemAccess(0, b"\x00" * 256)
        with self.assertRaises(ValueError):
            MemAccess(0, "not-bytes")

    def test_memaccess_accepts_bytearray(self):
        access = MemAccess(0x1000, bytearray(b"\x01\x02"))
        self.assertEqual(access.data, b"\x01\x02")
        self.assertEqual(access.size, 2)

    def test_insn_validation(self):
        with self.assertRaises(ValueError):
            Insn(tid=1, pc=0x1000, data=b"")
        with self.assertRaises(ValueError):
            Insn(tid=1, pc=0x1000, data=b"\x90" * 16)
        with self.assertRaises(ValueError):
            Insn(tid=1, pc=0x1000, data=b"\x90", flags=0x80)
        with self.assertRaises(ValueError):
            Insn(tid=1, pc=0x1000, data=b"\x90", regs=(0,) * 19)
        with self.assertRaises(ValueError):
            Insn(tid=1, pc=0x1000, data=b"\x90", regs=(0,) * 19 + (-1,))
        with self.assertRaises(ValueError):
            Insn(tid=1, pc=0x1000, data=b"\x90", reads=("nope",))

    def test_insn_snapshot_flag_without_regs_cannot_encode(self):
        rec = Insn(tid=1, pc=0x1000, data=b"\x90", flags=INSN_FLAG_SNAPSHOT)
        with self.assertRaises(ValueError):
            encode_record(rec)

    def test_gap_reason_validation(self):
        for bad in (-1, 6, True, "x"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    Gap(tid=1, reason=bad, pc=0x1000, regs=default_regs())
        with self.assertRaises(ValueError):
            Gap(tid=1, reason=0, pc=0x1000, regs=(0,) * 19)

    def test_marker_validation(self):
        with self.assertRaises(ValueError):
            Marker(tid=0, name=b"")
        with self.assertRaises(ValueError):
            Marker(tid=0, name="x" * 0x10000)
        with self.assertRaises(ValueError):
            Marker(tid=0, name="x", blob=b"\x00" * 0x10000)

    def test_writer_integer_bounds(self):
        bad = [
            Timestamp(tid=-1, ticks=0),
            Timestamp(tid=0x100000000, ticks=0),
            Timestamp(tid=0, ticks=-1),
            ThreadExit(tid=1, exit_code=0x100000000, insn_count=0),
            ThreadExit(tid=1, exit_code=0, insn_count=0x10000000000000000),
            End(record_count=-1),
            TraceHeader(host_start_qpc=-1),
        ]
        for rec in bad:
            with self.subTest(rec=rec):
                with self.assertRaises(ValueError):
                    encode_record(rec)
        with self.assertRaises(ValueError):
            ThreadStart(tid=1, pid=1, image_id=0, regs=(-1,) * 20)

    def test_unknown_payload_too_large(self):
        rec = UnknownRecord(type=0x42, flags=0, payload=b"\x00" * 0x10000)
        with self.assertRaises(ValueError):
            encode_record(rec)

    def test_decode_record_accepts_offset_argument(self):
        payload = encode_record(End())[4:]
        with self.assertRaisesRegex(TraceFormatError, "offset 123"):
            decode_record(REC_END, 0, payload[:-1], offset=123)


if __name__ == "__main__":
    unittest.main()

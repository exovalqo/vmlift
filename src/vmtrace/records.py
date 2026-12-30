"""VMTrace v1 binary record codec (see docs/vmtrace-v1.md)."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Any, Iterator, List, Optional, Tuple

from .errors import TraceFormatError
from .registers import REGISTER_COUNT, REGISTER_WIDTH, RIP_INDEX

REC_END = 0x00
REC_TRACE_HEADER = 0x01
REC_THREAD_START = 0x02
REC_INSN = 0x03
REC_GAP = 0x04
REC_THREAD_EXIT = 0x05
REC_TIMESTAMP = 0x06
REC_MARKER = 0x07

RECORD_TYPE_NAMES = {
    REC_END: "end",
    REC_TRACE_HEADER: "trace_header",
    REC_THREAD_START: "thread_start",
    REC_INSN: "insn",
    REC_GAP: "gap",
    REC_THREAD_EXIT: "thread_exit",
    REC_TIMESTAMP: "timestamp",
    REC_MARKER: "marker",
}

INSN_FLAG_SNAPSHOT = 0x01
INSN_FLAG_OPAQUE = 0x02
INSN_FLAG_MASK = INSN_FLAG_SNAPSHOT | INSN_FLAG_OPAQUE

GAP_REASON_NAMES = {
    0: "other",
    1: "uninstrumented",
    2: "syscall_or_kernel",
    3: "exception",
    4: "decode_failure",
    5: "buffer_loss",
}

TRACE_MAGIC = b"VMTRACE1"
FORMAT_MAJOR = 1
FORMAT_MINOR = 0
ARCH_X86_64 = 1

MAX_PAYLOAD = 0xFFFF
MAX_INSN_LEN = 15
MAX_MEM_SIZE = 255
MAX_U32 = 0xFFFFFFFF
MAX_U64 = 0xFFFFFFFFFFFFFFFF


# ---------------------------------------------------------------------------
# Low-level helpers
# ---------------------------------------------------------------------------


def _check_int(value: Any, name: str, lo: int, hi: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("%s must be an integer" % name)
    if value < lo or value > hi:
        raise ValueError("%s out of range (%d..%d): %r" % (name, lo, hi, value))
    return value


class _Writer:
    def __init__(self) -> None:
        self.buf = bytearray()

    def raw(self, data: bytes) -> None:
        self.buf.extend(data)

    def u8(self, value: int) -> None:
        _check_int(value, "u8", 0, 0xFF)
        self.buf.append(value)

    def u16(self, value: int) -> None:
        _check_int(value, "u16", 0, 0xFFFF)
        self.buf.extend(struct.pack("<H", value))

    def u32(self, value: int) -> None:
        _check_int(value, "u32", 0, MAX_U32)
        self.buf.extend(struct.pack("<I", value))

    def u64(self, value: int) -> None:
        _check_int(value, "u64", 0, MAX_U64)
        self.buf.extend(struct.pack("<Q", value))

    def regs(self, regs: Tuple[int, ...]) -> None:
        if len(regs) != REGISTER_COUNT:
            raise ValueError("snapshot must contain %d registers" % REGISTER_COUNT)
        for i, value in enumerate(regs):
            self.u64(value)


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def remaining(self) -> int:
        return len(self.data) - self.pos

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise TraceFormatError(
                "truncated payload: need %d bytes at offset %d, have %d"
                % (n, self.pos, self.remaining())
            )
        out = self.data[self.pos : self.pos + n]
        self.pos += n
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return struct.unpack("<H", self.take(2))[0]

    def u32(self) -> int:
        return struct.unpack("<I", self.take(4))[0]

    def u64(self) -> int:
        return struct.unpack("<Q", self.take(8))[0]

    def regs(self) -> Tuple[int, ...]:
        return tuple(self.u64() for _ in range(REGISTER_COUNT))

    def expect_end(self) -> None:
        if self.pos != len(self.data):
            raise TraceFormatError(
                "trailing payload bytes: %d unconsumed" % (len(self.data) - self.pos)
            )


def _regs_or_value_error(regs: Any) -> Tuple[int, ...]:
    if not isinstance(regs, (tuple, list)) or len(regs) != REGISTER_COUNT:
        raise ValueError("snapshot must contain %d registers" % REGISTER_COUNT)
    return tuple(_check_int(v, "register", 0, MAX_U64) for v in regs)


def _mem_entries(entries: Any, name: str) -> Tuple["MemAccess", ...]:
    out = []
    if not isinstance(entries, (tuple, list)):
        raise ValueError("%s must be a sequence of MemAccess" % name)
    for entry in entries:
        if not isinstance(entry, MemAccess):
            raise ValueError("%s entries must be MemAccess" % name)
        out.append(entry)
    return tuple(out)


# ---------------------------------------------------------------------------
# Record types
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class MemAccess:
    """One data read or write: address and raw bytes in memory order."""

    addr: int
    data: bytes

    def __post_init__(self) -> None:
        _check_int(self.addr, "address", 0, MAX_U64)
        if not isinstance(self.data, (bytes, bytearray)):
            raise ValueError("memory data must be bytes")
        if not (1 <= len(self.data) <= MAX_MEM_SIZE):
            raise ValueError("memory access size must be 1..%d" % MAX_MEM_SIZE)
        object.__setattr__(self, "data", bytes(self.data))

    @property
    def size(self) -> int:
        return len(self.data)


@dataclass(frozen=True)
class TraceHeader:
    version_major: int = FORMAT_MAJOR
    version_minor: int = FORMAT_MINOR
    arch: int = ARCH_X86_64
    pointer_size: int = 8
    register_width: int = REGISTER_WIDTH
    register_count: int = REGISTER_COUNT
    host_start_qpc: int = 0
    flags: int = 0


@dataclass(frozen=True)
class ThreadStart:
    tid: int
    pid: int
    image_id: int = 0
    flags: int = 0
    regs: Tuple[int, ...] = (0,) * REGISTER_COUNT

    def __post_init__(self) -> None:
        object.__setattr__(self, "regs", _regs_or_value_error(self.regs))


@dataclass(frozen=True)
class Insn:
    tid: int
    pc: int
    data: bytes
    flags: int = 0
    regs: Optional[Tuple[int, ...]] = None
    reads: Tuple[MemAccess, ...] = ()
    writes: Tuple[MemAccess, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.data, (bytes, bytearray)):
            raise ValueError("instruction bytes must be bytes")
        data = bytes(self.data)
        if not (1 <= len(data) <= MAX_INSN_LEN):
            raise ValueError("instruction length must be 1..%d" % MAX_INSN_LEN)
        object.__setattr__(self, "data", data)
        flags = _check_int(self.flags, "insn flags", 0, 0xFF)
        if flags & ~INSN_FLAG_MASK:
            raise ValueError("unknown insn flags 0x%02x" % (flags & ~INSN_FLAG_MASK))
        if self.regs is not None:
            object.__setattr__(self, "regs", _regs_or_value_error(self.regs))
            flags |= INSN_FLAG_SNAPSHOT
        object.__setattr__(self, "flags", flags)
        object.__setattr__(self, "reads", _mem_entries(self.reads, "reads"))
        object.__setattr__(self, "writes", _mem_entries(self.writes, "writes"))

    @property
    def snapshot(self) -> bool:
        return bool(self.flags & INSN_FLAG_SNAPSHOT)

    @property
    def opaque(self) -> bool:
        return bool(self.flags & INSN_FLAG_OPAQUE)


@dataclass(frozen=True)
class Gap:
    tid: int
    reason: int
    pc: int
    regs: Tuple[int, ...]

    def __post_init__(self) -> None:
        _check_int(self.tid, "tid", 0, MAX_U32)
        _check_int(self.pc, "gap pc", 0, MAX_U64)
        if isinstance(self.reason, bool) or not isinstance(self.reason, int) or self.reason not in GAP_REASON_NAMES:
            raise ValueError("gap reason must be 0..5")
        object.__setattr__(self, "regs", _regs_or_value_error(self.regs))


@dataclass(frozen=True)
class ThreadExit:
    tid: int
    exit_code: int = 0
    insn_count: int = 0


@dataclass(frozen=True)
class Timestamp:
    tid: int = 0
    ticks: int = 0


@dataclass(frozen=True)
class Marker:
    tid: int
    name: bytes
    blob: bytes = b""

    def __post_init__(self) -> None:
        name = self.name.encode("utf-8") if isinstance(self.name, str) else bytes(self.name)
        blob = bytes(self.blob)
        if not name:
            raise ValueError("marker name must not be empty")
        if len(name) > 0xFFFF:
            raise ValueError("marker name too long")
        if len(blob) > MAX_PAYLOAD:
            raise ValueError("marker blob too long")
        object.__setattr__(self, "name", name)
        object.__setattr__(self, "blob", blob)


@dataclass(frozen=True)
class End:
    record_count: int = 0
    insn_count: int = 0
    gap_count: int = 0
    dropped_insns: int = 0


@dataclass(frozen=True)
class UnknownRecord:
    """A record with a type outside the v1 public range, preserved verbatim."""

    type: int
    flags: int
    payload: bytes


Record = Any  # union of the dataclasses above


# ---------------------------------------------------------------------------
# Encoding
# ---------------------------------------------------------------------------


def _encode_payload(rec: Record) -> Tuple[int, int, bytes]:
    w = _Writer()
    if isinstance(rec, End):
        w.u64(rec.record_count)
        w.u64(rec.insn_count)
        w.u64(rec.gap_count)
        w.u64(rec.dropped_insns)
        return REC_END, 0, bytes(w.buf)
    if isinstance(rec, TraceHeader):
        w.raw(TRACE_MAGIC)
        w.u16(rec.version_major)
        w.u16(rec.version_minor)
        w.u8(rec.arch)
        w.u8(rec.pointer_size)
        w.u8(rec.register_width)
        w.u8(rec.register_count)
        w.u64(rec.host_start_qpc)
        w.u32(rec.flags)
        return REC_TRACE_HEADER, 0, bytes(w.buf)
    if isinstance(rec, ThreadStart):
        w.u32(rec.tid)
        w.u32(rec.pid)
        w.u32(rec.image_id)
        w.u32(rec.flags)
        w.regs(rec.regs)
        return REC_THREAD_START, 0, bytes(w.buf)
    if isinstance(rec, Insn):
        if rec.snapshot and rec.regs is None:
            raise ValueError("INSN has the SNAPSHOT flag set but no register snapshot")
        w.u32(rec.tid)
        w.u64(rec.pc)
        w.u8(len(rec.data))
        w.raw(rec.data)
        w.u8(rec.flags)
        if rec.regs is not None:
            w.regs(rec.regs)
        w.u16(len(rec.reads))
        for access in rec.reads:
            w.u64(access.addr)
            w.u8(access.size)
            w.raw(access.data)
        w.u16(len(rec.writes))
        for access in rec.writes:
            w.u64(access.addr)
            w.u8(access.size)
            w.raw(access.data)
        return REC_INSN, 0, bytes(w.buf)
    if isinstance(rec, Gap):
        w.u32(rec.tid)
        w.u8(rec.reason)
        w.raw(b"\x00\x00\x00")
        w.u64(rec.pc)
        w.regs(rec.regs)
        return REC_GAP, 0, bytes(w.buf)
    if isinstance(rec, ThreadExit):
        w.u32(rec.tid)
        w.u32(rec.exit_code)
        w.u64(rec.insn_count)
        return REC_THREAD_EXIT, 0, bytes(w.buf)
    if isinstance(rec, Timestamp):
        w.u32(rec.tid)
        w.u32(0)
        w.u64(rec.ticks)
        return REC_TIMESTAMP, 0, bytes(w.buf)
    if isinstance(rec, Marker):
        w.u32(rec.tid)
        w.u16(len(rec.name))
        w.u32(len(rec.blob))
        w.raw(rec.name)
        w.raw(rec.blob)
        return REC_MARKER, 0, bytes(w.buf)
    if isinstance(rec, UnknownRecord):
        _check_int(rec.type, "unknown record type", 0, 0xFF)
        _check_int(rec.flags, "record flags", 0, 0xFF)
        return rec.type, rec.flags, bytes(rec.payload)
    raise TypeError("unsupported record object: %r" % (type(rec).__name__,))


def encode_record(rec: Record) -> bytes:
    """Encode one record, including its 4-byte framing header."""

    rtype, flags, payload = _encode_payload(rec)
    if len(payload) > MAX_PAYLOAD:
        raise ValueError("record payload exceeds %d bytes" % MAX_PAYLOAD)
    return struct.pack("<BBH", rtype, flags, len(payload)) + payload


def encode_stream(records: List[Record]) -> bytes:
    """Encode a full record list (caller is responsible for stream ordering)."""

    return b"".join(encode_record(rec) for rec in records)


# ---------------------------------------------------------------------------
# Decoding
# ---------------------------------------------------------------------------


def iter_record_payloads(data: bytes) -> Iterator[Tuple[int, int, bytes, int]]:
    """Yield ``(type, flags, payload, offset)`` for each framed record."""

    pos = 0
    total = len(data)
    while pos < total:
        if total - pos < 4:
            raise TraceFormatError("truncated record header at offset %d" % pos)
        rtype, flags, payload_len = struct.unpack_from("<BBH", data, pos)
        payload_start = pos + 4
        payload_end = payload_start + payload_len
        if payload_end > total:
            raise TraceFormatError(
                "record type 0x%02x at offset %d claims %d payload bytes, only %d remain"
                % (rtype, pos, payload_len, total - payload_start)
            )
        yield rtype, flags, data[payload_start:payload_end], pos
        pos = payload_end


def _decode_known(rtype: int, payload: bytes) -> Record:
    r = _Reader(payload)
    if rtype == REC_END:
        rec: Record = End(r.u64(), r.u64(), r.u64(), r.u64())
    elif rtype == REC_TRACE_HEADER:
        magic = r.take(len(TRACE_MAGIC))
        if magic != TRACE_MAGIC:
            raise TraceFormatError("bad trace magic %r" % (magic,))
        version_major = r.u16()
        version_minor = r.u16()
        arch = r.u8()
        pointer_size = r.u8()
        register_width = r.u8()
        register_count = r.u8()
        host_start_qpc = r.u64()
        flags = r.u32()
        rec = TraceHeader(
            version_major=version_major,
            version_minor=version_minor,
            arch=arch,
            pointer_size=pointer_size,
            register_width=register_width,
            register_count=register_count,
            host_start_qpc=host_start_qpc,
            flags=flags,
        )
    elif rtype == REC_THREAD_START:
        rec = ThreadStart(
            tid=r.u32(),
            pid=r.u32(),
            image_id=r.u32(),
            flags=r.u32(),
            regs=r.regs(),
        )
    elif rtype == REC_INSN:
        tid = r.u32()
        pc = r.u64()
        length = r.u8()
        if not (1 <= length <= MAX_INSN_LEN):
            raise TraceFormatError("invalid instruction length %d" % length)
        data = r.take(length)
        flags = r.u8()
        if flags & ~INSN_FLAG_MASK:
            raise TraceFormatError("unknown insn flags 0x%02x" % flags)
        regs = r.regs() if flags & INSN_FLAG_SNAPSHOT else None
        reads = []
        for _ in range(r.u16()):
            addr = r.u64()
            size = r.u8()
            if not (1 <= size <= MAX_MEM_SIZE):
                raise TraceFormatError("invalid read size %d" % size)
            reads.append(MemAccess(addr, r.take(size)))
        writes = []
        for _ in range(r.u16()):
            addr = r.u64()
            size = r.u8()
            if not (1 <= size <= MAX_MEM_SIZE):
                raise TraceFormatError("invalid write size %d" % size)
            writes.append(MemAccess(addr, r.take(size)))
        rec = Insn(tid=tid, pc=pc, data=data, flags=flags, regs=regs, reads=tuple(reads), writes=tuple(writes))
    elif rtype == REC_GAP:
        tid = r.u32()
        reason = r.u8()
        reserved = r.take(3)
        if reserved != b"\x00\x00\x00":
            raise TraceFormatError("GAP reserved bytes must be zero")
        if reason not in GAP_REASON_NAMES:
            raise TraceFormatError("unknown GAP reason %d" % reason)
        pc = r.u64()
        rec = Gap(tid=tid, reason=reason, pc=pc, regs=r.regs())
    elif rtype == REC_THREAD_EXIT:
        rec = ThreadExit(tid=r.u32(), exit_code=r.u32(), insn_count=r.u64())
    elif rtype == REC_TIMESTAMP:
        tid = r.u32()
        reserved = r.u32()
        if reserved != 0:
            raise TraceFormatError("TIMESTAMP reserved field must be zero")
        rec = Timestamp(tid=tid, ticks=r.u64())
    elif rtype == REC_MARKER:
        tid = r.u32()
        name_len = r.u16()
        blob_len = r.u32()
        name = r.take(name_len)
        blob = r.take(blob_len)
        rec = Marker(tid=tid, name=name, blob=blob)
    else:  # pragma: no cover - callers filter unknown types first
        raise TraceFormatError("unhandled record type 0x%02x" % rtype)
    r.expect_end()
    return rec


def decode_record(rtype: int, flags: int, payload: bytes, offset: Optional[int] = None) -> Record:
    """Decode one record payload.  Unknown types become :class:`UnknownRecord`."""

    where = "offset %d" % offset if offset is not None else "record"
    if rtype in RECORD_TYPE_NAMES:
        try:
            return _decode_known(rtype, payload)
        except TraceFormatError as exc:
            raise TraceFormatError(
                "record type 0x%02x (%s) at %s: %s" % (rtype, RECORD_TYPE_NAMES[rtype], where, exc)
            )
        except ValueError as exc:
            raise TraceFormatError(
                "record type 0x%02x (%s) at %s is invalid: %s" % (rtype, RECORD_TYPE_NAMES[rtype], where, exc)
            )
    return UnknownRecord(type=rtype, flags=flags, payload=bytes(payload))


def parse_records(data: bytes) -> List[Record]:
    """Parse an entire binary trace into a list of records."""

    records: List[Record] = []
    for rtype, flags, payload, offset in iter_record_payloads(data):
        records.append(decode_record(rtype, flags, payload, offset))
    if not records:
        raise TraceFormatError("empty trace stream")
    return records


def describe_record(rec: Record) -> str:
    """Short human description used in errors and debugging."""

    if isinstance(rec, Insn):
        return "INSN tid=%d pc=0x%x" % (rec.tid, rec.pc)
    if isinstance(rec, Gap):
        return "GAP tid=%d reason=%s pc=0x%x" % (rec.tid, GAP_REASON_NAMES.get(rec.reason, rec.reason), rec.pc)
    if isinstance(rec, ThreadStart):
        return "THREAD_START tid=%d rip=0x%x" % (rec.tid, rec.regs[RIP_INDEX])
    if isinstance(rec, UnknownRecord):
        return "UnknownRecord(type=0x%02x)" % rec.type
    return type(rec).__name__

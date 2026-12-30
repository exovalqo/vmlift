"""Concrete Tier B replay verifier for VMTrace v1.

The verifier walks each thread's recorded instruction stream from the last
known register state, executes a deliberately small subset of x86-64
instructions, and checks every memory read, memory write, and snapshot
against the trace.  Instructions outside the subset raise
:class:`ReplayUnsupported`; the caller may resynchronise from the next
snapshot and reports them as warnings.

The subset covers the instructions typically used by toy VMs and simple VM
handlers: integer MOV/MOVZX/MOVSX/LEA, ALU operations, INC/DEC/NEG/NOT,
shifts/rotates, TEST/CMP, XCHG, PUSH/POP, PUSHFQ/POPFQ, CALL/RET, JMP/JCC,
CMOVcc/SETcc, IMUL (two/three operand), BSWAP, CDQE/CQO and the usual NOPs.
SIMD, x87, string, syscall and privileged instructions are intentionally not
modelled and must be marked OPAQUE by the tracer.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .errors import ConsistencyError, ReplayUnsupported
from .package import CapturePackage
from .records import Gap, Insn, MemAccess
from .registers import (
    ENC_TO_REGS20,
    FS_BASE_INDEX,
    GS_BASE_INDEX,
    REG_INDEX,
    REGISTER_COUNT,
    RFLAGS_INDEX,
    RIP_INDEX,
)

MASK64 = 0xFFFFFFFFFFFFFFFF
SIZE_MASKS = {1: 0xFF, 2: 0xFFFF, 4: 0xFFFFFFFF, 8: MASK64}

CF = 0x0001
PF = 0x0004
AF = 0x0010
ZF = 0x0040
SF = 0x0080
DF = 0x0400
OF = 0x0800

# Bits writable by POPFQ in user mode, plus bit 1 (always set).
_POPF_MASK = 0x257FD5
_RFLAGS_FIXED = 0x2


class _Mismatch(Exception):
    """Internal replay mismatch (turned into ConsistencyError)."""


@dataclass
class ReplayThreadReport:
    tid: int
    verified_insns: int = 0
    resyncs: int = 0
    gaps: int = 0
    unsupported: List[Dict[str, Any]] = field(default_factory=list)
    stopped_early: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tid": self.tid,
            "verified_insns": self.verified_insns,
            "resyncs": self.resyncs,
            "gaps": self.gaps,
            "unsupported": list(self.unsupported),
            "stopped_early": self.stopped_early,
        }


@dataclass
class ReplayReport:
    verified_insns: int = 0
    resyncs: int = 0
    gaps: int = 0
    unsupported: int = 0
    threads: List[ReplayThreadReport] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "verified_insns": self.verified_insns,
            "resyncs": self.resyncs,
            "gaps": self.gaps,
            "unsupported": self.unsupported,
            "warnings": list(self.warnings),
            "threads": [t.to_dict() for t in self.threads],
        }


# ---------------------------------------------------------------------------
# Register helpers
# ---------------------------------------------------------------------------


def _reg_mask(size: int) -> int:
    return SIZE_MASKS[size]


def _sign_extend(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def _read_reg(state: List[int], enc: int, size: int, rex_present: bool) -> int:
    idx = ENC_TO_REGS20[enc]
    val = state[idx]
    if size == 1 and not rex_present and 4 <= enc <= 7:
        return (val >> 8) & 0xFF
    return val & SIZE_MASKS[size]


def _write_reg(state: List[int], enc: int, size: int, value: int, rex_present: bool) -> None:
    idx = ENC_TO_REGS20[enc]
    value &= SIZE_MASKS[size]
    if size == 8:
        state[idx] = value
    elif size == 4:
        state[idx] = value  # 32-bit write zero-extends to 64 bits
    elif size == 2:
        state[idx] = (state[idx] & ~0xFFFF) | value
    else:
        if not rex_present and 4 <= enc <= 7:
            state[idx] = (state[idx] & ~0xFF00) | (value << 8)
        else:
            state[idx] = (state[idx] & ~0xFF) | value
    state[idx] &= MASK64


def _read_gpr64(state: List[int], enc: int) -> int:
    return state[ENC_TO_REGS20[enc]]


def _write_gpr64(state: List[int], enc: int, value: int) -> None:
    state[ENC_TO_REGS20[enc]] = value & MASK64


# ---------------------------------------------------------------------------
# Flag helpers
# ---------------------------------------------------------------------------


def _parity(value: int) -> int:
    return 1 if (bin(value & 0xFF).count("1") & 1) == 0 else 0


def _set_flag(rflags: int, bit: int, value: int) -> int:
    if value:
        return rflags | bit
    return rflags & ~bit


def _flags_arith(size: int, a: int, b: int, res: int, cf: int, of: int) -> int:
    mask = SIZE_MASKS[size]
    sign = 1 << (size * 8 - 1)
    res &= mask
    rf = 0
    rf |= CF if cf else 0
    rf |= PF if _parity(res) else 0
    rf |= AF if ((a ^ b ^ res) & 0x10) else 0
    rf |= ZF if res == 0 else 0
    rf |= SF if (res & sign) else 0
    rf |= OF if of else 0
    return rf


def _flags_logic(size: int, res: int) -> int:
    mask = SIZE_MASKS[size]
    sign = 1 << (size * 8 - 1)
    res &= mask
    rf = 0
    rf |= PF if _parity(res) else 0
    rf |= ZF if res == 0 else 0
    rf |= SF if (res & sign) else 0
    return rf


_ARITH_FLAG_MASK = CF | PF | AF | ZF | SF | OF


# ---------------------------------------------------------------------------
# Instruction executor
# ---------------------------------------------------------------------------


class _Executor:
    def __init__(
        self,
        state: List[int],
        pc: int,
        data: bytes,
        reads: Sequence[MemAccess],
        writes: Sequence[MemAccess],
    ) -> None:
        self.state = state
        self.pc = pc
        self.data = data
        self.next_pc = (pc + len(data)) & MASK64
        self.pos = 0
        self.rex = 0
        self.has_rex = False
        self.prefix_66 = False
        self.seg_override: Optional[int] = None
        self.rep_prefix: Optional[int] = None
        self.opsize = 4

        self.remaining_reads: List[MemAccess] = list(reads)
        self.recorded_writes: List[MemAccess] = list(writes)
        self.emitted_writes: List[MemAccess] = []

        # ModRM results
        self.reg_field = 0
        self.rm_is_reg = False
        self.rm_reg = 0
        self.rm_ea_raw = 0
        self.rm_ea = 0

    # -- errors / fetches -------------------------------------------------

    def _unsupported(self, message: str) -> ReplayUnsupported:
        return ReplayUnsupported(message, pc=self.pc, insn_len=len(self.data), data=self.data)

    def _mismatch(self, message: str) -> _Mismatch:
        return _Mismatch(message)

    def _fetch_bytes(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise self._unsupported("instruction truncated while decoding")
        out = self.data[self.pos : self.pos + n]
        self.pos += n
        return out

    def _fetch_u8(self) -> int:
        return self._fetch_bytes(1)[0]

    def _fetch_i8(self) -> int:
        b = self._fetch_bytes(1)
        return _sign_extend(b[0], 8)

    def _fetch_u16(self) -> int:
        return int.from_bytes(self._fetch_bytes(2), "little")

    def _fetch_u32(self) -> int:
        return int.from_bytes(self._fetch_bytes(4), "little")

    def _fetch_i32(self) -> int:
        return _sign_extend(self._fetch_u32(), 32)

    def _fetch_u64(self) -> int:
        return int.from_bytes(self._fetch_bytes(8), "little")

    # -- memory -----------------------------------------------------------

    def _consume_read(self, addr: int, size: int) -> bytes:
        for i, access in enumerate(self.remaining_reads):
            if access.addr == addr and access.size == size:
                self.remaining_reads.pop(i)
                return access.data
        remaining = ", ".join("0x%x:%d" % (a.addr, a.size) for a in self.remaining_reads[:6])
        raise self._mismatch(
            "memory read at 0x%x size %d has no matching trace read (remaining: %s)"
            % (addr, size, remaining or "none")
        )

    def _load_mem(self, addr: int, size: int) -> int:
        addr &= MASK64
        data = self._consume_read(addr, size)
        return int.from_bytes(data, "little")

    def _store_mem(self, addr: int, size: int, value: int) -> None:
        addr &= MASK64
        value &= SIZE_MASKS[size]
        self.emitted_writes.append(MemAccess(addr, value.to_bytes(size, "little")))

    def _load_rm(self, size: int) -> int:
        if self.rm_is_reg:
            return _read_reg(self.state, self.rm_reg, size, self.has_rex)
        return self._load_mem(self.rm_ea, size)

    def _store_rm(self, size: int, value: int) -> None:
        if self.rm_is_reg:
            _write_reg(self.state, self.rm_reg, size, value, self.has_rex)
        else:
            self._store_mem(self.rm_ea, size, value)

    # -- rflags -----------------------------------------------------------

    def _rflags(self) -> int:
        return (self.state[RFLAGS_INDEX] | _RFLAGS_FIXED) & MASK64

    def _flags(self) -> Tuple[int, int, int, int, int]:
        rf = self.state[RFLAGS_INDEX]
        return (
            1 if rf & CF else 0,
            1 if rf & PF else 0,
            1 if rf & ZF else 0,
            1 if rf & SF else 0,
            1 if rf & OF else 0,
        )

    def _apply_arith_flags(self, new_bits: int, *, preserve: int = 0) -> None:
        rf = self.state[RFLAGS_INDEX]
        rf &= ~(_ARITH_FLAG_MASK & ~preserve)
        rf |= new_bits & ~preserve
        self.state[RFLAGS_INDEX] = (rf | _RFLAGS_FIXED) & MASK64

    # -- prefix / modrm ---------------------------------------------------

    def _parse_prefixes(self) -> None:
        while self.pos < len(self.data):
            b = self.data[self.pos]
            if b == 0x66:
                self.prefix_66 = True
                self.pos += 1
            elif b == 0x67:
                raise self._unsupported("address-size override 0x67 is not modelled")
            elif b == 0xF0:
                self.pos += 1  # LOCK does not change single-vCPU semantics
            elif b in (0xF2, 0xF3):
                self.rep_prefix = b
                self.pos += 1
            elif b in (0x2E, 0x36, 0x3E, 0x26):
                self.pos += 1  # CS/DS/ES/SS bases are 0 in 64-bit mode
            elif b in (0x64, 0x65):
                self.seg_override = b
                self.pos += 1
            elif 0x40 <= b <= 0x4F:
                self.rex = b
                self.has_rex = True
                self.pos += 1
            else:
                break
        if self.has_rex and (self.rex & 0x08):
            self.opsize = 8
        elif self.prefix_66:
            self.opsize = 2
        else:
            self.opsize = 4

    def _parse_modrm(self) -> None:
        modrm = self._fetch_u8()
        mod = modrm >> 6
        reg = ((modrm >> 3) & 7) | (((self.rex >> 2) & 1) << 3)
        rm_low = modrm & 7
        rm = rm_low | ((self.rex & 1) << 3)
        self.reg_field = reg
        if mod == 3:
            self.rm_is_reg = True
            self.rm_reg = rm
            return
        self.rm_is_reg = False
        if rm_low == 4:  # SIB
            sib = self._fetch_u8()
            scale = 1 << (sib >> 6)
            index = ((sib >> 3) & 7) | (((self.rex >> 1) & 1) << 3)
            base = (sib & 7) | ((self.rex & 1) << 3)
            if index == 4:
                index_val = 0
            else:
                index_val = _read_gpr64(self.state, index)
            if (base & 7) == 5 and mod == 0:
                disp = self._fetch_i32()
                ea = index_val * scale + disp
            else:
                base_val = _read_gpr64(self.state, base)
                disp = self._disp_for_mod(mod)
                ea = base_val + index_val * scale + disp
        elif rm_low == 5 and mod == 0:
            disp = self._fetch_i32()
            ea = self.next_pc + disp
        else:
            base_val = _read_gpr64(self.state, rm)
            disp = self._disp_for_mod(mod)
            ea = base_val + disp
        ea &= MASK64
        self.rm_ea_raw = ea
        if self.seg_override == 0x64:
            ea = (ea + self.state[FS_BASE_INDEX]) & MASK64
        elif self.seg_override == 0x65:
            ea = (ea + self.state[GS_BASE_INDEX]) & MASK64
        self.rm_ea = ea

    def _disp_for_mod(self, mod: int) -> int:
        if mod == 1:
            return self._fetch_i8()
        if mod == 2:
            return self._fetch_i32()
        return 0

    # -- stack ------------------------------------------------------------

    def _push(self, size: int, value: int) -> None:
        rsp = self.state[REG_INDEX["rsp"]]
        new_rsp = (rsp - size) & MASK64
        self._store_mem(new_rsp, size, value)
        self.state[REG_INDEX["rsp"]] = new_rsp

    def _pop(self, size: int) -> int:
        rsp = self.state[REG_INDEX["rsp"]]
        value = self._load_mem(rsp, size)
        self.state[REG_INDEX["rsp"]] = (rsp + size) & MASK64
        return value

    def _stack_size(self) -> int:
        return 2 if self.prefix_66 else 8

    # -- ALU --------------------------------------------------------------

    def _alu(self, op_index: int, size: int, a: int, b: int) -> int:
        mask = SIZE_MASKS[size]
        bits = size * 8
        sign = 1 << (bits - 1)
        a &= mask
        b &= mask
        cf_in = 1 if self.state[RFLAGS_INDEX] & CF else 0
        name = ("add", "or", "adc", "sbb", "and", "sub", "xor", "cmp")[op_index]
        if name == "add":
            full = a + b
            res = full & mask
            flags = _flags_arith(size, a, b, res, 1 if full > mask else 0, 1 if ((a ^ res) & (b ^ res) & sign) else 0)
        elif name == "adc":
            full = a + b + cf_in
            res = full & mask
            flags = _flags_arith(size, a, b, res, 1 if full > mask else 0, 1 if ((a ^ res) & (b ^ res) & sign) else 0)
        elif name == "sub" or name == "cmp":
            full = a - b
            res = full & mask
            cf_out = 1 if full < 0 else 0
            of = 1 if ((a ^ b) & (a ^ res) & sign) else 0
            flags = _flags_arith(size, a, b, res, cf_out, of)
        elif name == "sbb":
            full = a - b - cf_in
            res = full & mask
            cf_out = 1 if full < 0 else 0
            of = 1 if ((a ^ b) & (a ^ res) & sign) else 0
            flags = _flags_arith(size, a, b, res, cf_out, of)
        elif name == "and":
            res = a & b
            flags = _flags_logic(size, res)
        elif name == "or":
            res = a | b
            flags = _flags_logic(size, res)
        else:  # xor
            res = a ^ b
            flags = _flags_logic(size, res)
        self._apply_arith_flags(flags)
        return res & mask

    def _inc_dec(self, size: int, value: int, delta: int) -> int:
        mask = SIZE_MASKS[size]
        old_cf = self.state[RFLAGS_INDEX] & CF
        res = self._alu(0 if delta > 0 else 5, size, value, 1)
        rf = self.state[RFLAGS_INDEX]
        rf = (rf & ~CF) | old_cf
        self.state[RFLAGS_INDEX] = (rf | _RFLAGS_FIXED) & MASK64
        return res & mask

    def _cond(self, cc: int) -> bool:
        cf, pf, zf, sf, of = self._flags()
        cc &= 0xF
        if cc == 0x0:
            return of == 1
        if cc == 0x1:
            return of == 0
        if cc == 0x2:
            return cf == 1
        if cc == 0x3:
            return cf == 0
        if cc == 0x4:
            return zf == 1
        if cc == 0x5:
            return zf == 0
        if cc == 0x6:
            return cf == 1 or zf == 1
        if cc == 0x7:
            return cf == 0 and zf == 0
        if cc == 0x8:
            return sf == 1
        if cc == 0x9:
            return sf == 0
        if cc == 0xA:
            return pf == 1
        if cc == 0xB:
            return pf == 0
        if cc == 0xC:
            return sf != of
        if cc == 0xD:
            return sf == of
        if cc == 0xE:
            return zf == 1 or sf != of
        return zf == 0 and sf == of

    # -- entry point ------------------------------------------------------

    def run(self) -> None:
        # Sequential execution is the default; control-flow instructions
        # overwrite RIP through _set_rip (or a branch-specific helper).
        self.state[RIP_INDEX] = self.next_pc
        self._parse_prefixes()
        if self.rep_prefix is not None:
            if self.rep_prefix == 0xF3:
                save = self.pos
                if self.pos < len(self.data):
                    b = self.data[self.pos]
                    if b == 0x90:
                        self.pos += 1
                        self._finish()
                        return
                    if b == 0x0F and self.pos + 3 <= len(self.data) and self.data[self.pos + 1] == 0x1E and self.data[self.pos + 2] in (0xFA, 0xFB):
                        # ENDBR64 / ENDBR32 are architectural NOPs.
                        self.pos += 3
                        self._finish()
                        return
                    if b == 0xC3:
                        # Compilers emit "rep ret" (F3 C3); it behaves as RET.
                        self.pos += 1
                        self._exec_1(0xC3)
                        return
                self.pos = save
            raise self._unsupported("REP/REPNE-prefixed instruction is not modelled")

        if self.pos >= len(self.data):
            raise self._unsupported("instruction has no opcode after prefixes")
        op = self._fetch_u8()
        if op == 0x0F:
            self._exec_0f()
        else:
            self._exec_1(op)
        if self.pos != len(self.data):
            raise self._unsupported(
                "decoder stopped at byte %d of %d; encoding not modelled" % (self.pos, len(self.data))
            )
        self._finish()

    def _finish(self) -> None:
        if self.remaining_reads:
            remaining = ", ".join("0x%x:%d" % (a.addr, a.size) for a in self.remaining_reads[:6])
            raise self._mismatch("recorded memory reads were not consumed: %s" % remaining)
        got = sorted((a.addr, a.data) for a in self.emitted_writes)
        want = sorted((a.addr, a.data) for a in self.recorded_writes)
        if got != want:
            raise self._mismatch(
                "memory writes differ: computed %s, trace has %s"
                % (
                    ", ".join("0x%x:%s" % (a, d.hex()) for a, d in got[:6]) or "none",
                    ", ".join("0x%x:%s" % (a, d.hex()) for a, d in want[:6]) or "none",
                )
            )

    def _set_rip(self, value: int) -> None:
        self.state[RIP_INDEX] = value & MASK64

    def _imm_for_size(self, size: int) -> int:
        if size == 1:
            return self._fetch_u8()
        if size == 2:
            return self._fetch_u16()
        if size == 4:
            return self._fetch_u32()
        return self._fetch_i32() & MASK64

    def _imm_sext_for_size(self, size: int, raw: int, raw_bits: int) -> int:
        value = _sign_extend(raw, raw_bits)
        return value & SIZE_MASKS[size]

    # -- one-byte opcodes -------------------------------------------------

    def _exec_1(self, op: int) -> None:
        # ALU r/m, r forms 0x00..0x3D
        if op <= 0x3D and (op & 7) <= 5:
            self._exec_alu_legacy(op)
            return

        if op in (0x88, 0x89, 0x8A, 0x8B):
            size = 1 if op in (0x88, 0x8A) else self.opsize
            self._parse_modrm()
            if op in (0x88, 0x89):
                value = _read_reg(self.state, self.reg_field, size, self.has_rex)
                self._store_rm(size, value)
            else:
                value = self._load_rm(size)
                _write_reg(self.state, self.reg_field, size, value, self.has_rex)
            return

        if op == 0x8D:  # LEA
            self._parse_modrm()
            if self.rm_is_reg:
                raise self._unsupported("LEA with register operand")
            _write_reg(self.state, self.reg_field, self.opsize, self.rm_ea_raw, self.has_rex)
            return

        if op in (0xC6, 0xC7):
            size = 1 if op == 0xC6 else self.opsize
            self._parse_modrm()
            if (self.reg_field & 7) != 0:
                raise self._unsupported("C6/C7 with non-zero /reg field")
            imm = self._imm_for_size(size)
            self._store_rm(size, imm)
            return

        if 0xB0 <= op <= 0xB7:
            reg = (op - 0xB0) | ((self.rex & 1) << 3)
            imm = self._fetch_u8()
            _write_reg(self.state, reg, 1, imm, self.has_rex)
            return

        if 0xB8 <= op <= 0xBF:
            reg = (op - 0xB8) | ((self.rex & 1) << 3)
            size = self.opsize
            if size == 8:
                imm = self._fetch_u64()
            elif size == 2:
                imm = self._fetch_u16()
            else:
                imm = self._fetch_u32()
            _write_reg(self.state, reg, size, imm, self.has_rex)
            return

        if op in (0x80, 0x81, 0x83):
            self._parse_modrm()
            alu_idx = self.reg_field & 7
            size = 1 if op == 0x80 else self.opsize
            if op == 0x80:
                imm = self._fetch_u8()
            elif op == 0x81:
                imm = self._imm_for_size(size)
            else:
                imm = self._imm_sext_for_size(size, self._fetch_u8(), 8)
            a = self._load_rm(size)
            res = self._alu(alu_idx, size, a, imm)
            if alu_idx != 7:
                self._store_rm(size, res)
            return

        if op in (0x84, 0x85):
            size = 1 if op == 0x84 else self.opsize
            self._parse_modrm()
            a = self._load_rm(size)
            b = _read_reg(self.state, self.reg_field, size, self.has_rex)
            res = a & b
            self._apply_arith_flags(_flags_logic(size, res))
            return

        if op in (0xA8, 0xA9):
            size = 1 if op == 0xA8 else self.opsize
            a = _read_reg(self.state, 0, size, self.has_rex)
            imm = self._imm_for_size(size)
            self._apply_arith_flags(_flags_logic(size, a & imm))
            return

        if op in (0xF6, 0xF7):
            size = 1 if op == 0xF6 else self.opsize
            self._parse_modrm()
            ext = self.reg_field & 7
            if ext in (0, 1):  # TEST r/m, imm
                a = self._load_rm(size)
                imm = self._imm_for_size(size)
                self._apply_arith_flags(_flags_logic(size, a & imm))
            elif ext == 2:  # NOT
                a = self._load_rm(size)
                self._store_rm(size, (~a) & SIZE_MASKS[size])
            elif ext == 3:  # NEG
                a = self._load_rm(size)
                res = self._alu(5, size, 0, a)
                self._store_rm(size, res)
            else:
                raise self._unsupported("F6/F7 /%d (MUL/IMUL/DIV/IDIV) is not modelled" % ext)
            return

        if op in (0xFE, 0xFF):
            self._parse_modrm()
            ext = self.reg_field & 7
            if op == 0xFE:
                size = 1
                if ext not in (0, 1):
                    raise self._unsupported("FE with /%d" % ext)
                value = self._load_rm(size)
                res = self._inc_dec(size, value, 1 if ext == 0 else -1)
                self._store_rm(size, res)
                return
            if ext == 0:
                size = self.opsize
                value = self._load_rm(size)
                self._store_rm(size, self._inc_dec(size, value, 1))
            elif ext == 1:
                size = self.opsize
                value = self._load_rm(size)
                self._store_rm(size, self._inc_dec(size, value, -1))
            elif ext == 2:  # near indirect CALL
                if self.prefix_66:
                    raise self._unsupported("16-bit CALL is not modelled")
                target = self._load_rm(8)
                self._push(8, self.next_pc)
                self._set_rip(target)
            elif ext == 4:  # near indirect JMP
                if self.prefix_66:
                    raise self._unsupported("16-bit JMP is not modelled")
                target = self._load_rm(8)
                self._set_rip(target)
            elif ext == 6:  # PUSH r/m
                size = self._stack_size()
                value = self._load_rm(size)
                self._push(size, value)
            else:
                raise self._unsupported("FF /%d is not modelled" % ext)
            return

        if 0x50 <= op <= 0x57:
            size = self._stack_size()
            reg = (op - 0x50) | ((self.rex & 1) << 3)
            value = _read_gpr64(self.state, reg) if size == 8 else (_read_reg(self.state, reg, 2, self.has_rex))
            self._push(size, value)
            return

        if 0x58 <= op <= 0x5F:
            size = self._stack_size()
            reg = (op - 0x58) | ((self.rex & 1) << 3)
            value = self._pop(size)
            _write_reg(self.state, reg, size, value, self.has_rex)
            return

        if op == 0x68:
            raw_bits = 16 if self.prefix_66 else 32
            raw = self._fetch_u16() if raw_bits == 16 else self._fetch_u32()
            size = self._stack_size()
            self._push(size, _sign_extend(raw, raw_bits) & SIZE_MASKS[size])
            return

        if op == 0x6A:
            raw = self._fetch_u8()
            size = self._stack_size()
            self._push(size, _sign_extend(raw, 8) & SIZE_MASKS[size])
            return

        if op == 0x63:  # MOVSXD
            self._parse_modrm()
            value = self._load_rm(4)
            if self.opsize == 8:
                value = _sign_extend(value, 32) & MASK64
            _write_reg(self.state, self.reg_field, self.opsize, value, self.has_rex)
            return

        if op == 0x90:
            if self.rex & 0x01:  # XCHG r8, rax (REX.B) with REX.W possible
                size = self.opsize
                a = _read_reg(self.state, 0, size, self.has_rex)
                b = _read_reg(self.state, 8, size, self.has_rex)
                _write_reg(self.state, 0, size, b, self.has_rex)
                _write_reg(self.state, 8, size, a, self.has_rex)
            return  # NOP / PAUSE (handled earlier) / XCHG AX,AX

        if 0x91 <= op <= 0x97:
            reg = (op - 0x90) | ((self.rex & 1) << 3)
            size = self.opsize
            a = _read_reg(self.state, 0, size, self.has_rex)
            b = _read_reg(self.state, reg, size, self.has_rex)
            _write_reg(self.state, 0, size, b, self.has_rex)
            _write_reg(self.state, reg, size, a, self.has_rex)
            return

        if op in (0x86, 0x87):
            size = 1 if op == 0x86 else self.opsize
            self._parse_modrm()
            a = self._load_rm(size)
            b = _read_reg(self.state, self.reg_field, size, self.has_rex)
            self._store_rm(size, b)
            _write_reg(self.state, self.reg_field, size, a, self.has_rex)
            return

        if op in (0x69, 0x6B):
            self._parse_modrm()
            size = self.opsize
            a = self._load_rm(size)
            if op == 0x69:
                imm_raw = self._imm_for_size(size)
            else:
                imm_raw = _sign_extend(self._fetch_u8(), 8) & SIZE_MASKS[size]
            self._imul_r_rm_imm(size, a, imm_raw)
            return

        if op == 0x98:  # CBW / CWDE / CDQE
            if self.opsize == 2:
                ax = _read_reg(self.state, 0, 1, self.has_rex)
                _write_reg(self.state, 0, 2, _sign_extend(ax, 8), self.has_rex)
            elif self.opsize == 4:
                ax = _read_reg(self.state, 0, 2, self.has_rex)
                _write_reg(self.state, 0, 4, _sign_extend(ax, 16), self.has_rex)
            else:
                eax = _read_reg(self.state, 0, 4, self.has_rex)
                _write_reg(self.state, 0, 8, _sign_extend(eax, 32), self.has_rex)
            return

        if op == 0x99:  # CWD / CDQ / CQO
            if self.opsize == 2:
                ax = _read_reg(self.state, 0, 2, self.has_rex)
                _write_reg(self.state, 2, 2, 0xFFFF if ax & 0x8000 else 0, self.has_rex)
            elif self.opsize == 4:
                eax = _read_reg(self.state, 0, 4, self.has_rex)
                _write_reg(self.state, 2, 4, 0xFFFFFFFF if eax & 0x80000000 else 0, self.has_rex)
            else:
                rax = self.state[REG_INDEX["rax"]]
                _write_gpr64(self.state, 2, MASK64 if rax & (1 << 63) else 0)
            return

        if op == 0x9C:  # PUSHFQ / PUSHF
            size = self._stack_size()
            rf = self._rflags() & ~((1 << 16) | (1 << 17))
            value = rf & (0xFFFF if size == 2 else MASK64)
            self._push(size, value)
            return

        if op == 0x9D:  # POPFQ / POPF
            size = self._stack_size()
            value = self._pop(size)
            rf = self.state[RFLAGS_INDEX]
            if size == 2:
                value |= 0x2
                rf = (rf & ~0xFFFF) | (value & 0xFFFF)
            else:
                rf = (rf & ~_POPF_MASK) | (value & _POPF_MASK)
            self.state[RFLAGS_INDEX] = (rf | _RFLAGS_FIXED) & MASK64
            return

        if op in (0xC0, 0xC1, 0xD0, 0xD1, 0xD2, 0xD3):
            self._exec_shift(op)
            return

        if op == 0xC2 or op == 0xC3:  # RET / RET imm16
            if self.prefix_66:
                raise self._unsupported("16-bit RET is not modelled")
            extra = self._fetch_u16() if op == 0xC2 else 0
            target = self._pop(8)
            self.state[REG_INDEX["rsp"]] = (self.state[REG_INDEX["rsp"]] + extra) & MASK64
            self._set_rip(target)
            return

        if op == 0xE8:  # CALL rel32
            if self.prefix_66:
                raise self._unsupported("16-bit CALL is not modelled")
            disp = self._fetch_i32()
            self._push(8, self.next_pc)
            self._set_rip(self.next_pc + disp)
            return

        if op in (0xE9, 0xEB):
            if self.prefix_66:
                raise self._unsupported("16-bit JMP is not modelled")
            disp = self._fetch_i32() if op == 0xE9 else self._fetch_i8()
            self._set_rip(self.next_pc + disp)
            return

        if 0x70 <= op <= 0x7F:
            disp = self._fetch_i8()
            if self._cond(op - 0x70):
                self._set_rip(self.next_pc + disp)
            return

        if op == 0xE3:  # JRCXZ / JECXZ
            disp = self._fetch_i8()
            if self.state[REG_INDEX["rcx"]] == 0:
                self._set_rip(self.next_pc + disp)
            return

        if op == 0xC9:  # LEAVE
            if self.prefix_66:
                raise self._unsupported("16-bit LEAVE is not modelled")
            self.state[REG_INDEX["rsp"]] = self.state[REG_INDEX["rbp"]]
            value = self._pop(8)
            self.state[REG_INDEX["rbp"]] = value
            return

        if op == 0xF5:  # CMC
            rf = self.state[RFLAGS_INDEX]
            if rf & CF:
                rf &= ~CF
            else:
                rf |= CF
            self.state[RFLAGS_INDEX] = (rf | _RFLAGS_FIXED) & MASK64
            return
        if op in (0xF8, 0xF9):  # CLC / STC
            self.state[RFLAGS_INDEX] = _set_flag(self.state[RFLAGS_INDEX] | CF, CF, 1 if op == 0xF9 else 0)
            return
        if op in (0xFC, 0xFD):  # CLD / STD
            self.state[RFLAGS_INDEX] = _set_flag(self.state[RFLAGS_INDEX] | CF, DF, 1 if op == 0xFD else 0)
            return

        raise self._unsupported("opcode 0x%02x is not modelled" % op)

    def _exec_alu_legacy(self, op: int) -> None:
        alu_idx = (op >> 3) & 7
        form = op & 7
        if form in (0, 1):
            size = 1 if form == 0 else self.opsize
            self._parse_modrm()
            a = self._load_rm(size)
            b = _read_reg(self.state, self.reg_field, size, self.has_rex)
            res = self._alu(alu_idx, size, a, b)
            if alu_idx != 7:
                self._store_rm(size, res)
            return
        if form in (2, 3):
            size = 1 if form == 2 else self.opsize
            self._parse_modrm()
            a = _read_reg(self.state, self.reg_field, size, self.has_rex)
            b = self._load_rm(size)
            res = self._alu(alu_idx, size, a, b)
            if alu_idx != 7:
                _write_reg(self.state, self.reg_field, size, res, self.has_rex)
            return
        if form == 4:
            a = _read_reg(self.state, 0, 1, self.has_rex)
            imm = self._fetch_u8()
            res = self._alu(alu_idx, 1, a, imm)
            if alu_idx != 7:
                _write_reg(self.state, 0, 1, res, self.has_rex)
            return
        if form == 5:
            size = self.opsize
            a = _read_reg(self.state, 0, size, self.has_rex)
            imm = self._imm_for_size(size)
            res = self._alu(alu_idx, size, a, imm)
            if alu_idx != 7:
                _write_reg(self.state, 0, size, res, self.has_rex)
            return
        raise self._unsupported("ALU form 0x%02x is not modelled" % op)

    def _imul_r_rm_imm(self, size: int, a: int, b: int) -> None:
        bits = size * 8
        full = _sign_extend(a, bits) * _sign_extend(b, bits)
        res = full & SIZE_MASKS[size]
        overflow = 0 if _sign_extend(res, bits) == full else 1
        _write_reg(self.state, self.reg_field, size, res, self.has_rex)
        rf = self.state[RFLAGS_INDEX]
        rf &= ~(CF | OF)
        if overflow:
            rf |= CF | OF
        self.state[RFLAGS_INDEX] = (rf | _RFLAGS_FIXED) & MASK64

    def _exec_shift(self, op: int) -> None:
        size = 1 if op in (0xC0, 0xD0, 0xD2) else self.opsize
        self._parse_modrm()
        ext = self.reg_field & 7
        if op in (0xC0, 0xC1):
            count = self._fetch_u8()
        elif op in (0xD0, 0xD1):
            count = 1
        else:
            count = self.state[REG_INDEX["rcx"]] & 0xFF
        bits = size * 8
        mask = SIZE_MASKS[size]
        count_mask = 0x3F if size == 8 else 0x1F
        count &= count_mask
        value = self._load_rm(size)
        if count == 0:
            # Destination and flags are unchanged; still write the register back
            # (a no-op) without touching memory.
            if self.rm_is_reg:
                self._store_rm(size, value)
            return
        if ext == 0:  # ROL
            c = count % bits
            res = ((value << c) | (value >> (bits - c))) & mask if c else value
            cf = res & 1
            rf = self.state[RFLAGS_INDEX]
            rf = _set_flag(rf, CF, cf)
            if count == 1:
                msb = (res >> (bits - 1)) & 1
                rf = _set_flag(rf, OF, msb ^ cf)
            self.state[RFLAGS_INDEX] = (rf | _RFLAGS_FIXED) & MASK64
            self._store_rm(size, res)
            return
        if ext == 1:  # ROR
            c = count % bits
            res = ((value >> c) | (value << (bits - c))) & mask if c else value
            msb = (res >> (bits - 1)) & 1
            cf = msb
            rf = self.state[RFLAGS_INDEX]
            rf = _set_flag(rf, CF, cf)
            if count == 1:
                msb2 = (res >> (bits - 2)) & 1
                rf = _set_flag(rf, OF, msb ^ msb2)
            self.state[RFLAGS_INDEX] = (rf | _RFLAGS_FIXED) & MASK64
            self._store_rm(size, res)
            return
        if ext in (2, 3):
            raise self._unsupported("RCL/RCR are not modelled")
        if ext in (4, 6):  # SHL/SAL
            if count >= bits:
                cf = 0
                res = 0
            else:
                cf = (value >> (bits - count)) & 1
                res = (value << count) & mask
            of = ((res >> (bits - 1)) & 1) ^ cf if count == 1 else 0
            flags = _flags_logic(size, res)
            flags |= CF if cf else 0
            flags |= OF if of else 0
            self._apply_arith_flags(flags)
            self._store_rm(size, res)
            return
        if ext == 5:  # SHR
            if count >= bits:
                cf = 0
                res = 0
            else:
                cf = (value >> (count - 1)) & 1
                res = value >> count
            of = (value >> (bits - 1)) & 1 if count == 1 else 0
            flags = _flags_logic(size, res)
            flags |= CF if cf else 0
            flags |= OF if of else 0
            self._apply_arith_flags(flags)
            self._store_rm(size, res)
            return
        # SAR
        signed = _sign_extend(value, bits)
        if count >= bits:
            res = mask if signed < 0 else 0
            cf = 1 if signed < 0 else 0
        else:
            res = (signed >> count) & mask
            cf = (value >> (count - 1)) & 1
        of = 0
        flags = _flags_logic(size, res)
        flags |= CF if cf else 0
        self._apply_arith_flags(flags)
        self._store_rm(size, res)
        return

    # -- two-byte opcodes -------------------------------------------------

    def _exec_0f(self) -> None:
        op2 = self._fetch_u8()

        if op2 == 0x1F:  # multi-byte NOP r/m
            self._parse_modrm()
            return

        if op2 == 0x05:
            raise self._unsupported("SYSCALL is not modelled (expected OPAQUE or GAP)")

        if 0x40 <= op2 <= 0x4F:  # CMOVcc
            self._parse_modrm()
            size = self.opsize
            value = self._load_rm(size)
            if self._cond(op2 - 0x40):
                _write_reg(self.state, self.reg_field, size, value, self.has_rex)
            return

        if 0x90 <= op2 <= 0x9F:  # SETcc
            self._parse_modrm()
            self._store_rm(1, 1 if self._cond(op2 - 0x90) else 0)
            return

        if op2 in (0xB6, 0xB7, 0xBE, 0xBF):
            self._parse_modrm()
            src_size = 1 if op2 in (0xB6, 0xBE) else 2
            dst_size = self.opsize
            value = self._load_rm(src_size)
            if op2 in (0xBE, 0xBF):
                value = _sign_extend(value, src_size * 8)
            _write_reg(self.state, self.reg_field, dst_size, value & SIZE_MASKS[dst_size], self.has_rex)
            return

        if op2 == 0xAF:  # IMUL r, r/m
            self._parse_modrm()
            size = self.opsize
            a = _read_reg(self.state, self.reg_field, size, self.has_rex)
            b = self._load_rm(size)
            self._imul_r_rm_imm(size, b, a)
            return

        if 0xC8 <= op2 <= 0xCF:  # BSWAP
            reg = (op2 - 0xC8) | ((self.rex & 1) << 3)
            size = self.opsize
            if size == 2:
                raise self._unsupported("BSWAP with 16-bit operand")
            value = _read_reg(self.state, reg, size, self.has_rex)
            swapped = int.from_bytes(value.to_bytes(size, "little"), "big")
            _write_reg(self.state, reg, size, swapped, self.has_rex)
            return

        if op2 == 0x1E:
            raise self._unsupported("0F 1E (ENDBR/NOP variants) not modelled without F3 prefix")

        raise self._unsupported("opcode 0F %02X is not modelled" % op2)


def execute_insn(
    state: List[int],
    pc: int,
    data: bytes,
    reads: Sequence[MemAccess],
    writes: Sequence[MemAccess],
) -> None:
    """Execute one instruction in place, checking memory accesses against the trace."""

    _Executor(state, pc, data, reads, writes).run()


# ---------------------------------------------------------------------------
# Thread / package replay
# ---------------------------------------------------------------------------


def _compare_snapshot(state: List[int], snapshot: Tuple[int, ...], where: str) -> None:
    for idx in range(REGISTER_COUNT):
        if state[idx] != snapshot[idx]:
            from .registers import REGS20

            raise ConsistencyError(
                "%s: %s mismatch (computed 0x%x, trace snapshot 0x%x)"
                % (where, REGS20[idx], state[idx], snapshot[idx])
            )


def replay_thread(pkg: CapturePackage, tid: int) -> ReplayThreadReport:
    events = pkg.events.get(tid)
    report = ReplayThreadReport(tid=tid)
    if not events:
        return report
    start = pkg.starts[tid]
    state: List[int] = list(start.regs)
    state_valid = True
    n = len(events)

    def stop_reason(index: int, message: str) -> None:
        report.stopped_early = "%s (event #%d)" % (message, index)

    for i, ev in enumerate(events):
        if isinstance(ev, Gap):
            state = list(ev.regs)
            state_valid = True
            report.gaps += 1
            report.resyncs += 1
            continue
        if not isinstance(ev, Insn):
            continue

        where = "tid %d event #%d pc 0x%x" % (tid, i, ev.pc)
        if ev.snapshot:
            if state_valid:
                _compare_snapshot(state, ev.regs, where + " snapshot")
            state = list(ev.regs)
            state_valid = True
        elif not state_valid:
            report.unsupported.append(
                {
                    "pc": hex(ev.pc),
                    "bytes": ev.data.hex(),
                    "reason": "cannot resynchronise: no snapshot at this instruction",
                }
            )
            stop_reason(i, "replay stopped: no snapshot available to resynchronise")
            break

        trial = list(state)
        try:
            execute_insn(trial, ev.pc, ev.data, ev.reads, ev.writes)
        except ReplayUnsupported as exc:
            if ev.opaque:
                # Expected boundary: the next snapshot (or gap) will resync.
                state_valid = False
                report.resyncs += 1
                continue
            report.unsupported.append(
                {
                    "pc": hex(ev.pc),
                    "bytes": ev.data.hex(),
                    "reason": str(exc),
                }
            )
            state_valid = False
            # If the next event is an instruction without a snapshot, we cannot
            # continue; look ahead and stop with a clear warning.
            next_ev = events[i + 1] if i + 1 < n else None
            if isinstance(next_ev, Insn) and not next_ev.snapshot:
                stop_reason(i, "replay stopped after unsupported instruction at 0x%x" % ev.pc)
                break
            continue
        except _Mismatch as exc:
            raise ConsistencyError("%s: %s" % (where, exc))

        state = trial
        state_valid = True
        report.verified_insns += 1

        next_ev = events[i + 1] if i + 1 < n else None
        if isinstance(next_ev, Insn) and next_ev.pc != state[RIP_INDEX]:
            raise ConsistencyError(
                "%s: computed next rip 0x%x does not match next INSN pc 0x%x"
                % (where, state[RIP_INDEX], next_ev.pc)
            )

    return report


def replay_package(pkg: CapturePackage) -> ReplayReport:
    """Run concrete replay verification over all threads of *pkg*."""

    report = ReplayReport()
    for entry in pkg.manifest["threads"]:
        tid = entry["tid"]
        if tid not in pkg.starts:
            continue
        tr = replay_thread(pkg, tid)
        report.threads.append(tr)
        report.verified_insns += tr.verified_insns
        report.resyncs += tr.resyncs
        report.gaps += tr.gaps
        report.unsupported += len(tr.unsupported)
        for item in tr.unsupported:
            report.warnings.append(
                "tid %d: unsupported at pc %s (%s): %s"
                % (tid, item.get("pc"), item.get("bytes"), item.get("reason"))
            )
        if tr.stopped_early:
            report.warnings.append("tid %d: %s" % (tid, tr.stopped_early))
    return report


def _set_flag(rflags: int, bit: int, value: int) -> int:
    if value:
        return rflags | bit
    return rflags & ~bit

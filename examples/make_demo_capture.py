#!/usr/bin/env python3
"""Build a synthetic VMTrace v1 capture of a toy VM-like loop.

The trace is generated from hand-written x86-64 instructions and memory
values, so it needs no Windows guest or DBI backend:

    python examples/make_demo_capture.py -o build/demo.vmt
    vmtrace validate build/demo.vmt
    vmtrace inspect build/demo.vmt

Layout:

* ``0x140001000`` handler A: xor virtual slot with the next slot, advance rsi
* ``0x140002000`` dispatcher: load handler address from [rbx], rbx += 8, jmp rax
* ``0x140003000`` handler C: add 0x1234 to a slot, store it, return to caller
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))

from vmtrace import (  # noqa: E402
    CapturePackage,
    Insn,
    MemAccess,
    ThreadExit,
    ThreadStart,
    TraceHeader,
    replay_package,
    write_package,
)
from vmtrace.records import INSN_FLAG_OPAQUE  # noqa: E402

TID = 100
PID = 1000

A_PC = 0x140001000
D_PC = 0x140002000
C_PC = 0x140003000
RET_PC = 0x140004000

CTX = 0x14F800
TABLE = 0x14F900
STACK = 0x14FA00


def regs(**values: int) -> Tuple[int, ...]:
    """Build a REGS20 tuple from keyword overrides (all others zero)."""

    from vmtrace.registers import REG_INDEX, REGISTER_COUNT

    out = [0] * REGISTER_COUNT
    for name, value in values.items():
        out[REG_INDEX[name]] = value
    return tuple(out)


def mem(addr: int, hex_bytes: str) -> MemAccess:
    return MemAccess(addr, bytes.fromhex(hex_bytes))


def insn(
    pc: int,
    hex_bytes: str,
    *,
    reads: Iterable[MemAccess] = (),
    writes: Iterable[MemAccess] = (),
    snapshot: Optional[Tuple[int, ...]] = None,
    opaque: bool = False,
) -> Insn:
    return Insn(
        tid=TID,
        pc=pc,
        data=bytes.fromhex(hex_bytes),
        flags=INSN_FLAG_OPAQUE if opaque else 0,
        regs=snapshot,
        reads=tuple(reads),
        writes=tuple(writes),
    )


def _snapshot(pc: int, **values: int) -> Tuple[int, ...]:
    rflags = values.pop("rflags", 0x202)
    fs_base = values.pop("fs_base", 0x00007FF000000000)
    return regs(rip=pc, rflags=rflags, fs_base=fs_base, **values)


def build_records() -> List[object]:
    s0 = _snapshot(A_PC, rbx=TABLE, rdx=D_PC, rsi=CTX, rsp=STACK)
    s1 = _snapshot(
        D_PC, rax=0x1122334455667788, rbx=TABLE, rdx=D_PC, rsi=CTX + 0x10, rsp=STACK
    )
    s2 = _snapshot(
        A_PC, rax=A_PC, rbx=TABLE + 8, rdx=D_PC, rsi=CTX + 0x10, rsp=STACK
    )
    s3 = _snapshot(
        D_PC, rax=0x0102030405060708, rbx=TABLE + 8, rdx=D_PC, rsi=CTX + 0x20, rsp=STACK
    )
    s4 = _snapshot(
        C_PC,
        rax=C_PC,
        rbx=TABLE + 0x10,
        rdx=D_PC,
        rsi=CTX + 0x20,
        rsp=STACK,
        rflags=0x212,
    )

    records: List[object] = [
        TraceHeader(),
        ThreadStart(tid=TID, pid=PID, image_id=1, regs=s0),
        # Handler A, first execution.
        insn(0x140001000, "488b4608", reads=[mem(CTX + 0x08, "8877665544332211")]),
        insn(
            0x140001004,
            "483106",
            reads=[mem(CTX + 0x00, "0010000000000000")],
            writes=[mem(CTX + 0x00, "8867665544332211")],
        ),
        insn(0x140001007, "4883c610"),
        insn(0x14000100B, "48ffe2"),
        # Dispatcher, first visit.
        insn(D_PC, "488b03", reads=[mem(TABLE, "0010004001000000")], snapshot=s1),
        insn(D_PC + 3, "4883c308"),
        insn(D_PC + 7, "ffe0"),
        # Handler A, second execution.
        insn(A_PC, "488b4608", reads=[mem(CTX + 0x18, "0807060504030201")], snapshot=s2),
        insn(
            A_PC + 4,
            "483106",
            reads=[mem(CTX + 0x10, "0020000000000000")],
            writes=[mem(CTX + 0x10, "0827060504030201")],
        ),
        insn(A_PC + 7, "4883c610"),
        insn(A_PC + 0xB, "48ffe2"),
        # Dispatcher, second visit.
        insn(D_PC, "488b03", reads=[mem(TABLE + 8, "0030004001000000")], snapshot=s3),
        insn(D_PC + 3, "4883c308"),
        insn(D_PC + 7, "ffe0"),
        # Handler C (exit handler).
        insn(C_PC, "488b4608", reads=[mem(CTX + 0x28, "efbeadde00000000")], snapshot=s4),
        insn(C_PC + 4, "480534120000"),
        insn(C_PC + 0xA, "488906", writes=[mem(CTX + 0x20, "23d1adde00000000")]),
        insn(C_PC + 0xD, "c3", reads=[mem(STACK, "0040004001000000")]),
        ThreadExit(tid=TID, exit_code=0, insn_count=18),
    ]
    return records


def build_manifest() -> Dict[str, object]:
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
        "tier": "B",
        "capture": {
            "tracer": "custom",
            "tracer_version": "vmlift-demo/1",
            "started_at": "2026-01-01T00:00:00Z",
            "clock": {"kind": "none"},
            "regions": [
                {
                    "name": "handler-pool",
                    "start": "0x140001000",
                    "end": "0x140003100",
                    "note": "synthetic toy VM handlers and dispatcher",
                },
                {
                    "name": "vm-data",
                    "start": "0x14f800",
                    "end": "0x14fb00",
                    "note": "toy virtual context, handler table and stack",
                },
            ],
            "options": {"synthetic": True, "tier": "B"},
            "dropped_insns": 0,
        },
        "threads": [
            {"tid": TID, "pid": PID, "image_id": 1, "exit_code": 0, "start_insn": 0}
        ],
        "images": [
            {
                "id": 1,
                "name": "demo.exe",
                "base": "0x140000000",
                "size": 0x5000,
            }
        ],
        "notes": "Synthetic demo generated by examples/make_demo_capture.py; not a real trace.",
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Generate a synthetic VMTrace v1 demo package")
    parser.add_argument(
        "-o",
        "--output",
        default=str(REPO_ROOT / "build" / "demo.vmt"),
        help="output package directory (default: build/demo.vmt)",
    )
    args = parser.parse_args(argv)

    out = Path(args.output)
    write_package(out, build_manifest(), build_records())
    pkg = CapturePackage.load(out)
    report = replay_package(pkg)
    if report.warnings:
        print("demo capture failed self-check:", file=sys.stderr)
        for warning in report.warnings:
            print("  " + warning, file=sys.stderr)
        return 1
    print(
        "wrote %s: %d records, %d insns, %d gaps, replay verified %d insns"
        % (out, pkg.stats.record_count, pkg.stats.insn_count, pkg.stats.gap_count, report.verified_insns)
    )
    print("next: python -m vmtrace validate %s" % out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

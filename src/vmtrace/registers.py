"""Fixed x86-64 register model shared by VMTrace v1 tools."""

from __future__ import annotations

from typing import Dict, Tuple

# Exact snapshot order from docs/vmtrace-v1.md section 3.
REGS20: Tuple[str, ...] = (
    "rax",
    "rbx",
    "rcx",
    "rdx",
    "rsi",
    "rdi",
    "rbp",
    "rsp",
    "r8",
    "r9",
    "r10",
    "r11",
    "r12",
    "r13",
    "r14",
    "r15",
    "rip",
    "rflags",
    "fs_base",
    "gs_base",
)

REG_INDEX: Dict[str, int] = {name: i for i, name in enumerate(REGS20)}
REGISTER_COUNT = 20
REGISTER_WIDTH = 8

RIP_INDEX = REG_INDEX["rip"]
RFLAGS_INDEX = REG_INDEX["rflags"]
FS_BASE_INDEX = REG_INDEX["fs_base"]
GS_BASE_INDEX = REG_INDEX["gs_base"]

# x86 encoding order (0..15 = rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8..r15)
# mapped to indices into REGS20.  Used by the concrete replay engine.
ENC_TO_REGS20: Tuple[int, ...] = (
    0,  # rax
    2,  # rcx
    3,  # rdx
    1,  # rbx
    7,  # rsp
    6,  # rbp
    4,  # rsi
    5,  # rdi
    8,
    9,
    10,
    11,
    12,
    13,
    14,
    15,
)

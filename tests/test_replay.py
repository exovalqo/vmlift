"""Concrete replay tests for the supported x86-64 subset."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from tests.common import (
    BASE_PC,
    PID,
    TID,
    default_regs,
    insn,
    make_package,
    mem,
    regs,
)
from vmtrace import (
    CapturePackage,
    ConsistencyError,
    Gap,
    ThreadExit,
    ThreadStart,
    TraceHeader,
    execute_insn,
    replay_package,
)
from vmtrace.registers import REG_INDEX, RFLAGS_INDEX, RIP_INDEX


def state(**values):
    defaults = {"rip": BASE_PC, "rsp": 0x3000, "rflags": 0x202}
    defaults.update(values)
    return list(regs(**defaults))


class TestExecuteInsn(unittest.TestCase):
    def test_nop_and_sequential_rip(self):
        s = state()
        execute_insn(s, BASE_PC, b"\x90", [], [])
        self.assertEqual(s[RIP_INDEX], BASE_PC + 1)

    def test_mov_imm_and_zero_extend(self):
        s = state()
        execute_insn(s, BASE_PC, bytes.fromhex("b878563412"), [], [])
        self.assertEqual(s[REG_INDEX["rax"]], 0x12345678)

    def test_rex_register_mov(self):
        s = state()
        execute_insn(s, BASE_PC, bytes.fromhex("49b88877665544332211"), [], [])
        self.assertEqual(s[REG_INDEX["r8"]], 0x1122334455667788)

    def test_mov_load_store_and_lea(self):
        s = state(rsi=0x2000)
        execute_insn(
            s, BASE_PC, bytes.fromhex("488b4608"),
            [mem(0x2008, "8877665544332211")], [],
        )
        self.assertEqual(s[REG_INDEX["rax"]], 0x1122334455667788)
        execute_insn(
            s, BASE_PC + 4, bytes.fromhex("48894610"), [],
            [mem(0x2010, "8877665544332211")],
        )
        execute_insn(s, BASE_PC + 8, bytes.fromhex("488d4e18"), [], [])
        self.assertEqual(s[REG_INDEX["rcx"]], 0x2018)

    def test_alu_immediate_and_flags(self):
        s = state(rax=3)
        execute_insn(s, BASE_PC, bytes.fromhex("4883c005"), [], [])
        self.assertEqual(s[REG_INDEX["rax"]], 8)
        execute_insn(s, BASE_PC + 4, bytes.fromhex("4883f808"), [], [])
        self.assertTrue(s[RFLAGS_INDEX] & 0x40)

    def test_logic_shift_and_setcc(self):
        s = state(rax=0x80)
        execute_insn(s, BASE_PC, bytes.fromhex("48c1e001"), [], [])
        self.assertEqual(s[REG_INDEX["rax"]], 0x100)
        execute_insn(s, BASE_PC + 4, bytes.fromhex("0f94c1"), [], [])
        self.assertEqual(s[REG_INDEX["rcx"]] & 0xFF, 0)

    def test_stack_push_pop(self):
        s = state(rax=0x1122334455667788, rsp=0x3000)
        execute_insn(
            s, BASE_PC, b"\x50", [],
            [mem(0x2ff8, "8877665544332211")],
        )
        execute_insn(
            s, BASE_PC + 1, b"\x59",
            [mem(0x2ff8, "8877665544332211")], [],
        )
        self.assertEqual(s[REG_INDEX["rcx"]], 0x1122334455667788)
        self.assertEqual(s[REG_INDEX["rsp"]], 0x3000)

    def test_relative_branch(self):
        s = state()
        execute_insn(s, BASE_PC, bytes.fromhex("7505"), [], [])
        self.assertEqual(s[RIP_INDEX], BASE_PC + 7)
        s[RFLAGS_INDEX] |= 0x40
        execute_insn(s, BASE_PC, bytes.fromhex("7505"), [], [])
        self.assertEqual(s[RIP_INDEX], BASE_PC + 2)

    def test_call_and_ret(self):
        s = state(rsp=0x3000)
        ret = (BASE_PC + 5).to_bytes(8, "little")
        execute_insn(s, BASE_PC, bytes.fromhex("e805000000"), [], [mem(0x2ff8, ret)])
        self.assertEqual(s[RIP_INDEX], BASE_PC + 10)
        execute_insn(s, BASE_PC + 10, b"\xc3", [mem(0x2ff8, ret)], [])
        self.assertEqual(s[RIP_INDEX], BASE_PC + 5)

    def test_segment_base_is_applied(self):
        s = state(rsi=0x10, fs_base=0x1000)
        execute_insn(
            s, BASE_PC, bytes.fromhex("64488b4600"),
            [mem(0x1010, "0100000000000000")], [],
        )
        self.assertEqual(s[REG_INDEX["rax"]], 1)

    def test_memory_mismatch_is_raised(self):
        s = state(rsi=0x2000)
        with self.assertRaises(Exception) as cm:
            execute_insn(
                s, BASE_PC, bytes.fromhex("488b4608"),
                [mem(0x9999, "00" * 8)], [],
            )
        self.assertIn("memory read", str(cm.exception))


class TestReplayPackage(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.path = Path(self.td.name) / "sample.vmt"

    def valid_package(self, records):
        return CapturePackage.load(make_package(self.path, records))

    def test_replay_valid_nops(self):
        pkg = self.valid_package([
            TraceHeader(),
            ThreadStart(tid=TID, pid=PID, image_id=1, regs=default_regs()),
            insn(BASE_PC, "90"),
            insn(BASE_PC + 1, "90", regs=default_regs(rip=BASE_PC + 1)),
            ThreadExit(tid=TID, exit_code=0, insn_count=2),
        ])
        report = replay_package(pkg)
        self.assertEqual(report.verified_insns, 2)
        self.assertEqual(report.warnings, [])

    def test_replay_opaque_resyncs(self):
        pkg = self.valid_package([
            TraceHeader(),
            ThreadStart(tid=TID, pid=PID, image_id=1, regs=default_regs()),
            insn(BASE_PC, "0f31", opaque=True),
            insn(BASE_PC + 2, "90", regs=default_regs(rip=BASE_PC + 2)),
            ThreadExit(tid=TID, exit_code=0, insn_count=2),
        ])
        report = replay_package(pkg)
        self.assertEqual(report.verified_insns, 1)
        self.assertEqual(report.resyncs, 1)
        self.assertEqual(report.warnings, [])

    def test_unmarked_unsupported_is_warning(self):
        pkg = self.valid_package([
            TraceHeader(),
            ThreadStart(tid=TID, pid=PID, image_id=1, regs=default_regs()),
            insn(BASE_PC, "0f31"),
            insn(BASE_PC + 2, "90", regs=default_regs(rip=BASE_PC + 2)),
            ThreadExit(tid=TID, exit_code=0, insn_count=2),
        ])
        report = replay_package(pkg)
        self.assertEqual(report.unsupported, 1)
        self.assertTrue(report.warnings)

    def test_snapshot_mismatch_is_consistency_error(self):
        pkg = self.valid_package([
            TraceHeader(),
            ThreadStart(tid=TID, pid=PID, image_id=1, regs=default_regs()),
            insn(BASE_PC, "90", regs=regs(rip=BASE_PC, rax=1, rsp=0x14FA00, rflags=0x202)),
            ThreadExit(tid=TID, exit_code=0, insn_count=1),
        ])
        with self.assertRaises(ConsistencyError):
            replay_package(pkg)

    def test_memory_mismatch_is_consistency_error(self):
        pkg = self.valid_package([
            TraceHeader(),
            ThreadStart(
                tid=TID, pid=PID, image_id=1,
                regs=regs(rip=BASE_PC, rsi=0x2000, rsp=0x14FA00, rflags=0x202),
            ),
            insn(BASE_PC, "488b4608", reads=[mem(0x9999, "00" * 8)]),
            ThreadExit(tid=TID, exit_code=0, insn_count=1),
        ])
        with self.assertRaises(ConsistencyError):
            replay_package(pkg)

    def test_gap_resets_state_and_replay_continues(self):
        pkg = self.valid_package([
            TraceHeader(),
            ThreadStart(tid=TID, pid=PID, image_id=1, regs=default_regs()),
            insn(BASE_PC, "90"),
            Gap(
                tid=TID, reason=2, pc=BASE_PC + 1,
                regs=default_regs(rip=BASE_PC + 1),
            ),
            insn(BASE_PC + 1, "90"),
            ThreadExit(tid=TID, exit_code=0, insn_count=2),
        ])
        report = replay_package(pkg)
        self.assertEqual(report.verified_insns, 2)
        self.assertEqual(report.gaps, 1)
        self.assertEqual(report.resyncs, 1)


if __name__ == "__main__":
    unittest.main()

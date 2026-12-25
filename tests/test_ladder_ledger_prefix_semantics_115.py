#!/usr/bin/env python3
"""Mandatory-prefix order and m128 alignment (#115).

The last of 66/F2/F3 is the mandatory SSE prefix.  hyperliquidity_
ladder's helper claimed F2/F3 wins over 66 in either order, so
f2 66 0f 58 (addpd) ran as addsd and f3 66 0f 28 (movapd) was
refused; ledger_maps kept only p66/rep booleans, so f2 66 0f 10
(movupd) decoded as movsd, 66 f2 0f 70 as pshufd instead of
pshuflw, f3 66 0f bc (bsf) as tzcnt, and f3 0f 10 (movss) as a
64-bit movups.  Its legacy-SSE m128 sources also loaded any
address; they must be 16-byte aligned (#GP otherwise).
"""
import importlib.util
import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


LADDER = load("hyperliquidity_ladder_115")
LEDGER = load("ledger_maps_115")
VA = 0x1000


class FakeImage:
    """Minimal image: decode() over the byte string, no ELF sections."""

    def __init__(self, cpu, code):
        self.cpu = cpu
        self.data = code.ljust(32, b"\x90")
        self.cache = {}
        self.slots = {}
        self.note_target = -1
        self.panic_targets = set()

    def fetch(self, va):
        return self.cpu.decode(self.data, va - VA, va)

    def read_only(self, va):
        return None


def ladder_machine(hexbytes):
    machine = LADDER.Machine(FakeImage(LADDER.cpu, bytes.fromhex(hexbytes)))
    machine.pc = VA
    machine.xmm[0] = struct.pack("<dd", 1.5, 9.0)
    machine.xmm[1] = struct.pack("<dd", 2.5, 7.0)
    return machine


def decode(hexbytes):
    return LEDGER.decode_one(bytes.fromhex(hexbytes) + b"\x90" * 8, 0, VA)


class LadderMandatoryPrefix(unittest.TestCase):
    def test_scalar_double_needs_f2_last(self):
        # f2 0f 58 c1 addsd and 66 f2 0f 58 c1 (F2 last) controls.
        for code in ("f20f58c1", "66f20f58c1"):
            machine = ladder_machine(code)
            machine.step()
            self.assertEqual(struct.unpack("<dd", machine.xmm[0]), (4.0, 9.0))
        # f2 66 0f 58 c1 is addpd, not modelled: refused, xmm intact.
        # f2 66 0f 10 c1 movupd / 66 f2 0f 2e c1 (#UD) likewise.
        for code in ("f2660f58c1", "f2660f10c1", "66f20f2ec1",
                     "f0660f57c1", "67660f57c1"):
            machine = ladder_machine(code)
            with self.assertRaises(LADDER.cpu.ToolError):
                machine.step()
            self.assertEqual(struct.unpack("<dd", machine.xmm[0]), (1.5, 9.0))

    def test_packed_forms_need_66_last(self):
        # f2 66 0f 5c c1 subpd (66 last) and f3 66 0f 28 c1 movapd.
        machine = ladder_machine("f2660f5cc1")
        machine.step()
        self.assertEqual(struct.unpack("<dd", machine.xmm[0]), (-1.0, 2.0))
        machine = ladder_machine("f3660f28c1")
        machine.step()
        self.assertEqual(struct.unpack("<dd", machine.xmm[0]), (2.5, 7.0))
        # 66 f2 0f 5c c1 is subsd: only the low qword changes.
        machine = ladder_machine("66f20f5cc1")
        machine.step()
        self.assertEqual(struct.unpack("<dd", machine.xmm[0]), (-1.0, 9.0))

    def test_movaps_alignment(self):
        # 0f 28 00 movaps xmm0, [rax]: unaligned m128 is #GP, as
        # with the 66h movapd form.
        for code in ("0f2800", "660f2800"):
            machine = ladder_machine(code)
            machine.set_reg(LADDER.cpu.RAX, 0x8008)
            for i in range(16):
                machine.mem[0x8008 + i] = i
            with self.assertRaises(LADDER.cpu.ToolError):
                machine.step()


    def test_mandatory_prefix_synthetic_and_truncated(self):
        import types
        # Synthetic insn without off: decoder fields win.
        insn = types.SimpleNamespace(rep=0xF2, wide16=False)
        self.assertEqual(LADDER._mandatory_prefix(b"\xca", insn), (0xF2, False))
        # Stub image whose byte at off is a ModRM, not a prefix:
        # rep still wins (direct two_byte unit-test surface).
        insn = types.SimpleNamespace(rep=0xF2, wide16=False, off=0)
        self.assertEqual(LADDER._mandatory_prefix(b"\xca", insn), (0xF2, False))
        # Real bytes: scan stops at REX, mandatory is pre-REX.
        insn = types.SimpleNamespace(rep=0, wide16=False, off=0)
        self.assertEqual(
            LADDER._mandatory_prefix(bytes.fromhex("f266480f58c1"), insn),
            (0x66, False))
        # Truncated all-prefix image: ToolError, not IndexError.
        with self.assertRaises(LADDER.cpu.ToolError):
            LADDER._mandatory_prefix(bytes.fromhex("f266"), insn)


class LedgerMandatoryPrefix(unittest.TestCase):
    def test_decode_by_last_mandatory_prefix(self):
        cases = {
            "f20f10c1": "movsd", "66f20f10c1": "movsd",
            "f2660f10c1": "movupd", "0f10c1": "movups",
            "f3660f28c1": "movapd", "0f28c1": "movaps",
            "66f20f7001": "pshuflw", "f2660f7001": "pshufd",
            "660f6fc1": "movdqa", "66f30f6fc1": "movdqu",
            "f3660f6fc1": "movdqa",
            "f20f58c1": "addsd", "f2660f5cc1": "subpd",
            "660f57c1": "xorpd", "0f57c1": "xorps",
            "f30fbcc1": "tzcnt",
        }
        for code, op in cases.items():
            self.assertEqual(decode(code).op, op, code)

    def test_invalid_or_unmodelled_prefix_forms_refused(self):
        # 66 f3 0f 28 (#UD), f3 0f 10 movss (unmodelled),
        # 66 f2 0f 76 / 66 f2 0f 2e (#UD), f3 66 0f bc bsf
        # (unmodelled), 66 0f d7 00 pmovmskb memory source (#UD).
        for code in ("66f30f28c1", "f30f10c1", "66f20f76c1",
                     "66f20f2ec1", "f3660fbcc1", "660fd700"):
            with self.assertRaises(LEDGER.EvidenceError, msg=code):
                decode(code)
        # Register pmovmskb control.
        self.assertEqual(decode("660fd7c1").op, "pmovmskb")

    def test_convert_widths_ignore_66_before_f2(self):
        # 66 f2 0f 2a c1 cvtsi2sd xmm0, ecx: 32-bit source, not 16.
        insn = decode("66f20f2ac1")
        self.assertEqual((insn.op, insn.width), ("cvtsi2sd", 32))
        # 66 f2 0f 2c c1 cvttsd2si eax, xmm1: 32-bit destination.
        insn = decode("66f20f2cc1")
        self.assertEqual((insn.op, insn.width, insn.ops[0][2]),
                         ("cvttsd2si", 32, 32))

    def test_m128_alignment(self):
        # 66 0f 76 00 pcmpeqd xmm0, [rax] at an unaligned address.
        insn = decode("660f7600")
        ret = LEDGER.decode_one(b"\xc3", 0, VA + insn.size)
        machine = LEDGER.Machine(None, [insn, ret])
        arena = machine.arena(0x1000, strict=False)
        machine.regs[LEDGER.R["rax"]] = arena.base + 8
        with self.assertRaises(LEDGER.Unmodelled):
            machine.run(VA)
    def test_unaligned_movups_movupd_movdqu_load(self):
        # movups/movupd/movdqu explicitly allow unaligned m128;
        # only the legacy arithmetic forms (pcmpeqd above) fault.
        for code in ("0f1000", "660f1000", "f30f6f00"):
            insn = decode(code)
            ret = LEDGER.decode_one(b"\xc3", 0, VA + insn.size)
            machine = LEDGER.Machine(None, [insn, ret])
            arena = machine.arena(0x1000, strict=False)
            machine.regs[LEDGER.R["rax"]] = arena.base + 8
            machine.run(VA)

        # Aligned control runs.
        machine = LEDGER.Machine(None, [insn, ret])
        arena = machine.arena(0x1000, strict=False)
        machine.regs[LEDGER.R["rax"]] = arena.base
        machine.run(VA)


if __name__ == "__main__":
    unittest.main()

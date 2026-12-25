#!/usr/bin/env python3
"""Mandatory-prefix order, 66h push/call and m128 alignment (#115).

F2/F3 wins over 66 in either order: f2 66 0f 58 and 66 f2 0f 58 are both
addsd, and 0f 74/28 with F3 is #UD with a 66 too.  The subclass overrides
in hash_signature_record_115 and hyperliquidity_ladder_115 key on it.  66 ff /6 pushes 2 bytes; 66 ff /2 is call r/m16.
Legacy SSE m128 sources must be 16-byte aligned.
"""
import importlib.util
import pathlib
import struct
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
for name, attrs in (("elf_index", {"sections": lambda blob: []}),
                    ("fde_extents", {"eh_frame_records": lambda blob, secs: []})):
    stub = types.ModuleType(name)
    for key, value in attrs.items():
        setattr(stub, key, value)
    sys.modules.setdefault(name, stub)


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


HASH = load("hash_signature_record_115")
LADDER = load("hyperliquidity_ladder_115")
VA = 0x1000


class FakeImage:
    """Minimal image: decode() over the byte string, no ELF sections."""

    def __init__(self, cpu, code):
        self.cpu = cpu
        self.data = code.ljust(32, b"\x90")
        self.cache = {}
        self.slots = {}

    def fetch(self, va):
        return self.cpu.decode(self.data, va - VA, va)

    def read_only(self, va):
        return None


def hash_machine(hexbytes):
    machine = HASH.Machine(FakeImage(HASH.cpu, bytes.fromhex(hexbytes)), {}, {})
    machine.pc = VA
    machine.xmm[0] = bytes(range(16))
    machine.xmm[1] = bytes([0, 1, 9, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 99])
    return machine


def ladder_machine(hexbytes):
    machine = LADDER.Machine(FakeImage(LADDER.cpu, bytes.fromhex(hexbytes)))
    machine.pc = VA
    machine.xmm[0] = struct.pack("<dd", 1.5, 9.0)
    machine.xmm[1] = struct.pack("<dd", 2.5, 7.0)
    return machine


class HashMandatoryPrefix(unittest.TestCase):
    def test_pcmpeqb_pand_pmovmskb_need_66_alone(self):
        # 66 0f 74 c1 pcmpeqb xmm0, xmm1 (control).
        for code in ("660f74c1",):
            machine = hash_machine(code)
            machine.step()
            self.assertEqual(machine.xmm[0][:4], bytes([0xFF, 0xFF, 0, 0xFF]))
        # 66 f3 0f 74 c1 / 66 f2 0f db c1 / 66 f3 0f d7 c1: F2/F3
        # wins over 66 in either order, so these are not the 66h forms.
        for code in ("66f30f74c1", "f3660f74c1", "66f20fdbc1", "f2660fdbc1", "66f30fd7c1"):
            machine = hash_machine(code)
            with self.assertRaises(HASH.cpu.ToolError):
                machine.step()
        # 66 0f db c1 pand and 66 0f d7 c1 pmovmskb controls.
        machine = hash_machine("660fdbc1")
        machine.step()
        self.assertEqual(machine.xmm[0][3], 3)
        machine = hash_machine("660fd7c1")
        machine.xmm[1] = bytes([0x80] + [0] * 15)
        machine.step()
        self.assertEqual(machine.get(HASH.cpu.RAX, 32), 1)

    def test_push_r16_and_call_r16(self):
        # 66 ff f0 push ax: RSP -2, exactly the low 2 bytes stored.
        machine = hash_machine("66fff0")
        machine.set_reg(HASH.cpu.RAX, 0x1122334455667788)
        machine.set_reg(HASH.cpu.RSP, 0x8000)
        machine.mem[0x8000] = 0xAA
        machine.step()
        self.assertEqual(machine.get(HASH.cpu.RSP, 64), 0x7FFE)
        self.assertEqual([machine.mem[0x7FFE], machine.mem[0x7FFF]], [0x88, 0x77])
        self.assertEqual(machine.mem[0x8000], 0xAA)
        # ff f0 push rax and 66 48 ff f0 (REX.W wins) controls: 8 bytes.
        for code in ("fff0", "6648fff0"):
            machine = hash_machine(code)
            machine.set_reg(HASH.cpu.RAX, 0x1122334455667788)
            machine.set_reg(HASH.cpu.RSP, 0x8000)
            machine.step()
            self.assertEqual(machine.get(HASH.cpu.RSP, 64), 0x7FF8)
            self.assertEqual(machine.load(0x7FF8, 8), 0x1122334455667788)
        # 66 ff d0 call ax is call r/m16, refused; ff d0 call rax
        # reaches the call hook (unknown role here) instead.
        machine = hash_machine("66ffd0")
        machine.set_reg(HASH.cpu.RAX, 0x1234)
        with self.assertRaises(HASH.cpu.ToolError):
            machine.step()
        machine = hash_machine("ffd0")
        machine.set_reg(HASH.cpu.RAX, 0x1234)
        with self.assertRaises(HASH.cpu.Done):
            machine.step()


class LadderMandatoryPrefix(unittest.TestCase):
    def test_scalar_vs_packed_double(self):
        # 66 f2 0f 58 c1 addsd: low lane only, upper preserved.
        for code in ("66f20f58c1", "f2660f58c1"):
            machine = ladder_machine(code)
            machine.step()
            self.assertEqual(struct.unpack("<dd", machine.xmm[0]), (4.0, 9.0))
        # 66 0f 58 c1 is addpd, not modelled: refused, xmm intact.
        machine = ladder_machine("660f58c1")
        with self.assertRaises(LADDER.cpu.ToolError):
            machine.step()
        self.assertEqual(struct.unpack("<dd", machine.xmm[0]), (1.5, 9.0))
        # 66 0f 5c c1 subpd packs both lanes; 66 f2 / f2 66 subsd is scalar.
        machine = ladder_machine("660f5cc1")
        machine.step()
        self.assertEqual(struct.unpack("<dd", machine.xmm[0]), (-1.0, 2.0))
        for code in ("66f20f5cc1", "f2660f5cc1"):
            machine = ladder_machine(code)
            machine.step()
            self.assertEqual(struct.unpack("<dd", machine.xmm[0]), (-1.0, 9.0))

    def test_movsd_movapd_xorpd_ucomisd_cvttsd2si_prefixes(self):
        # 66 f2 0f 10 c1 movsd merges low qword, f2 66 too; 66 alone is movupd.
        for code in ("66f20f10c1", "f2660f10c1"):
            machine = ladder_machine(code)
            machine.step()
            self.assertEqual(struct.unpack("<dd", machine.xmm[0]), (2.5, 9.0))
        machine = ladder_machine("660f10c1")
        with self.assertRaises(LADDER.cpu.ToolError):
            machine.step()
        # 0f 28 / 57 / 2e with F2/F3 are #UD in either order; 66 movapd,
        # 66 xorpd and bare xorps controls decode.
        for code in ("66f30f28c1", "f3660f28c1", "66f30f57c0", "66f20f2ec1", "f2660f2ec1"):
            machine = ladder_machine(code)
            with self.assertRaises(LADDER.cpu.ToolError):
                machine.step()
        machine = ladder_machine("660f28c1")
        machine.step()
        self.assertEqual(struct.unpack("<dd", machine.xmm[0]), (2.5, 7.0))
        for code in ("660f57c0", "0f57c0"):
            machine = ladder_machine(code)
            machine.step()
            self.assertEqual(machine.xmm[0], bytes(16))
        # 66 0f 2e c1 ucomisd: 1.5 < 2.5 sets CF only.
        machine = ladder_machine("660f2ec1")
        machine.step()
        self.assertEqual(machine.flags, [True, False, False, False, False])
        # 66 f2 48 0f 2c c1 cvttsd2si rax, xmm1, also f2 66 48; 66 48 is not it.
        for code in ("66f2480f2cc1", "f266480f2cc1"):
            machine = ladder_machine(code)
            machine.step()
            self.assertEqual(machine.get(LADDER.cpu.RAX, 64), 2)
        machine = ladder_machine("66480f2cc1")
        with self.assertRaises(LADDER.cpu.ToolError):
            machine.step()

    def test_m128_source_alignment(self):
        # 66 0f 5c 00 subpd xmm0, [rax]: unaligned m128 is #GP.
        machine = ladder_machine("660f5c00")
        machine.set_reg(LADDER.cpu.RAX, 0x9001)
        machine.store(0x9001, 8, struct.unpack("<Q", struct.pack("<d", 0.5))[0])
        machine.store(0x9009, 8, struct.unpack("<Q", struct.pack("<d", 1.0))[0])
        with self.assertRaises(LADDER.cpu.ToolError):
            machine.step()
        machine = ladder_machine("660f5c00")
        machine.set_reg(LADDER.cpu.RAX, 0x9000)
        machine.store(0x9000, 8, struct.unpack("<Q", struct.pack("<d", 0.5))[0])
        machine.store(0x9008, 8, struct.unpack("<Q", struct.pack("<d", 1.0))[0])
        machine.step()
        self.assertEqual(struct.unpack("<dd", machine.xmm[0]), (1.0, 8.0))
        # 66 0f 28 00 movapd xmm0, [rax] unaligned likewise refused.
        machine = ladder_machine("660f2800")
        machine.set_reg(LADDER.cpu.RAX, 0x9001)
        with self.assertRaises(LADDER.cpu.ToolError):
            machine.step()


if __name__ == "__main__":
    unittest.main()

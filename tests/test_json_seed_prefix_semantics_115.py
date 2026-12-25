#!/usr/bin/env python3
"""Mandatory-prefix order, m128 alignment, indirect-call prefixes (#115).

The last of 66/F2/F3 is the mandatory SSE prefix: f2 66 0f 59 is
mulpd (not mulsd), 66 f3 0f 57/28 is #UD.  The shared decoder keeps
only wide16/rep booleans, so the hyperliquidity_seed override must
re-read the prefix order; its xorpd/pcmpeqd/movapd m128 sources must
be 16-byte aligned.  In json_pretty_writers, 66 ff /2 is call r/m16
(not call r/m64), F0 ff /2 is #UD and 67 ff /2 truncates the
effective address to 32 bits.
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


SEED = load("hyperliquidity_seed_115")
JSON = load("json_pretty_writers_115")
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


def seed_machine(hexbytes):
    machine = SEED.Machine(FakeImage(SEED.cpu, bytes.fromhex(hexbytes)))
    machine.pc = VA
    machine.xmm[0] = struct.pack("<dd", 1.5, 9.0)
    machine.xmm[1] = struct.pack("<dd", 2.5, 7.0)
    return machine


def json_machine(hexbytes):
    image = FakeImage(JSON.core, bytes.fromhex(hexbytes))
    image.slots = {JSON.SLOT_ESC: 0x3000, JSON.SLOT_HEX: 0x3008}
    machine = JSON.Emu(image, {})
    machine.pc = VA
    machine.set_reg(JSON.core.RAX, 0x2000)
    return machine


class SeedMandatoryPrefix(unittest.TestCase):
    def test_scalar_double_needs_f2_last(self):
        # f2 0f 59 c1 mulsd and 66 f2 0f 59 c1 (F2 last) controls.
        for code in ("f20f59c1", "66f20f59c1"):
            machine = seed_machine(code)
            machine.step()
            self.assertEqual(struct.unpack("<dd", machine.xmm[0]), (3.75, 9.0))
        # f2 66 0f 59 c1 is mulpd, not modelled: refused, xmm intact.
        machine = seed_machine("f2660f59c1")
        with self.assertRaises(SEED.cpu.ToolError):
            machine.step()
        self.assertEqual(struct.unpack("<dd", machine.xmm[0]), (1.5, 9.0))
        # f2 66 0f 10 c1 movupd / f2 66 48 0f 2c c1 cvttpd2pi refused;
        # 66 f2 0f 10 c1 movsd merges the low qword, upper preserved.
        for code in ("f2660f10c1", "f266480f2cc1", "66f20f2ec1"):
            machine = seed_machine(code)
            with self.assertRaises(SEED.cpu.ToolError):
                machine.step()
        machine = seed_machine("66f20f10c1")
        machine.step()
        self.assertEqual(struct.unpack("<dd", machine.xmm[0]), (2.5, 9.0))

    def test_packed_forms_need_66_last(self):
        # 66 0f 57 c1 xorpd and f3 66 0f 57 c1 (66 last) controls.
        for code in ("660f57c1", "f3660f57c1"):
            machine = seed_machine(code)
            machine.step()
            self.assertEqual(machine.xmm[0],
                             bytes(a ^ b for a, b in zip(struct.pack("<dd", 1.5, 9.0),
                                                         struct.pack("<dd", 2.5, 7.0))))
        # 66 f3 0f 57 c1 / 66 f3 0f 28 c1 / 66 f2 0f 76 c1: the last
        # mandatory prefix is F3/F2, so these are not the 66h forms.
        for code in ("66f30f57c1", "66f30f28c1", "66f20f76c1", "f0660f57c1"):
            machine = seed_machine(code)
            with self.assertRaises(SEED.cpu.ToolError):
                machine.step()
        # 66 0f 28 c1 movapd register control.
        machine = seed_machine("660f28c1")
        machine.step()
        self.assertEqual(struct.unpack("<dd", machine.xmm[0]), (2.5, 7.0))

    def test_m128_alignment(self):
        # 66 0f 57 00 xorpd xmm0, [rax]; 66 0f 76 00 pcmpeqd;
        # 66 0f 28 00 movapd xmm0, [rax]: unaligned m128 is #GP.
        for code in ("660f5700", "660f7600", "660f2800", "0f2800"):
            machine = seed_machine(code)
            machine.set_reg(SEED.cpu.RAX, 0x8008)
            for i in range(16):
                machine.mem[0x8008 + i] = i
            with self.assertRaises(SEED.cpu.ToolError):
                machine.step()
        # Aligned movapd load control.
        machine = seed_machine("660f2800")
        machine.set_reg(SEED.cpu.RAX, 0x8000)
        for i in range(16):
            machine.mem[0x8000 + i] = i
        machine.step()
        self.assertEqual(machine.xmm[0], bytes(range(16)))


class JsonIndirectCallPrefixes(unittest.TestCase):
    def test_call_r64_control(self):
        # ff d0 call rax: return address pushed, pc = target.
        machine = json_machine("ffd0")
        rsp = machine.get(JSON.core.RSP, 64)
        machine.step()
        self.assertEqual(machine.pc, 0x2000)
        self.assertEqual(machine.get(JSON.core.RSP, 64), rsp - 8)
        self.assertEqual(machine.load(rsp - 8, 8), VA + 2)
        # 66 48 ff d0: REX.W wins over 66h, still call rax.
        machine = json_machine("6648ffd0")
        machine.step()
        self.assertEqual(machine.pc, 0x2000)

    def test_call_prefixes_refused(self):
        # 66 ff d0 call ax (r/m16), f0 ff d0 lock call (#UD),
        # 67 ff 10 call [eax] (32-bit effective address).
        for code in ("66ffd0", "f0ffd0", "67ff10"):
            machine = json_machine(code)
            with self.assertRaises(JSON.core.ToolError):
                machine.step()
            self.assertEqual(machine.pc, VA)


if __name__ == "__main__":
    unittest.main()

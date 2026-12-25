#!/usr/bin/env python3
"""POR 66 0F EB / PANDN 66 0F DF xmm, xmm/m128 (#115).

hash_signature_record_115 modelled PCMPEQB/PAND/PMOVMSKB in its
step() override and hyperliquidity_ladder_115 modelled its scalar
and packed-double forms in two_byte(), but neither modelled POR
or PANDN, so both refused every 66 0f eb / 66 0f df as not
modelled. POR is the bitwise or; PANDN is (not dest) and src
with the destination as first operand. Bare forms are MMX,
F2/F3 forms are #UD, F0/67 prefixes are refused, and the legacy
SSE m128 source must be 16-byte aligned.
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


HASH = load("hash_signature_record_115")
LADDER = load("hyperliquidity_ladder_115")
VA = 0x1000
DEST = bytes(range(0x00, 0x10))
SRC = bytes(range(0xF0, 0x100))
MEM = 0x2000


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


def hash_machine(hexbytes, dest=DEST, src=SRC):
    machine = HASH.Machine(FakeImage(HASH.cpu, bytes.fromhex(hexbytes)), {}, {})
    machine.pc = VA
    machine.xmm[1] = dest
    machine.xmm[2] = src
    return machine


def ladder_machine(hexbytes, dest=DEST, src=SRC):
    machine = LADDER.Machine(FakeImage(LADDER.cpu, bytes.fromhex(hexbytes)))
    machine.pc = VA
    machine.xmm[1] = dest
    machine.xmm[2] = src
    return machine


MACHINES = (hash_machine, ladder_machine)


class PorPandn(unittest.TestCase):
    def test_por_register(self):
        # 66 0f eb ca: por xmm1, xmm2
        for make in MACHINES:
            machine = make("660febca")
            machine.step()
            self.assertEqual(machine.xmm[1], bytes(a | b for a, b in zip(DEST, SRC)))
            self.assertEqual(machine.xmm[2], SRC)
            self.assertEqual(machine.pc, VA + 4)

    def test_pandn_register_dest_is_first_operand(self):
        # 66 0f df ca: pandn xmm1, xmm2 == (not xmm1) and xmm2,
        # not (not xmm2) and xmm1.
        for make in MACHINES:
            machine = make("660fdfca")
            machine.step()
            self.assertEqual(machine.xmm[1],
                             bytes((~a & 0xFF) & b for a, b in zip(DEST, SRC)))
            self.assertNotEqual(machine.xmm[1],
                                bytes((~b & 0xFF) & a for a, b in zip(DEST, SRC)))

    def test_memory_source_aligned(self):
        # 66 0f eb 08: por xmm1, [rax]; 66 0f df 08: pandn xmm1, [rax]
        for make in MACHINES:
            for code, want in (
                    ("660feb08", bytes(a | b for a, b in zip(DEST, SRC))),
                    ("660fdf08", bytes((~a & 0xFF) & b for a, b in zip(DEST, SRC)))):
                machine = make(code)
                machine.set_reg(0, MEM)
                machine.store(MEM, 8, struct.unpack("<Q", SRC[:8])[0])
                machine.store(MEM + 8, 8, struct.unpack("<Q", SRC[8:])[0])
                machine.step()
                self.assertEqual(machine.xmm[1], want)

    def test_memory_source_unaligned_faults(self):
        # Both POR (66 0f eb 08) and PANDN (66 0f df 08) fault on an
        # unaligned m128 source, in both tools.
        for make in MACHINES:
            for code in ("660feb08", "660fdf08"):
                machine = make(code)
                machine.set_reg(0, MEM + 1)
                with self.assertRaises(Exception):
                    machine.step()
                self.assertEqual(machine.xmm[1], DEST)

    def test_rex_extends_xmm_registers(self):
        # 66 45 0f eb ca: por xmm9, xmm10 (REX.R + REX.B)
        for make in MACHINES:
            machine = make("66450febca")
            machine.xmm[9] = DEST
            machine.xmm[10] = SRC
            machine.step()
            self.assertEqual(machine.xmm[9], bytes(a | b for a, b in zip(DEST, SRC)))
            self.assertEqual(machine.xmm[1], DEST)

    def test_unknown_source_stays_unknown(self):
        for make in MACHINES:
            machine = make("660febca", src=None)
            machine.step()
            self.assertIsNone(machine.xmm[1])

    def test_mmx_and_rep_forms_refused(self):
        # Bare 0f eb/df is MMX; f2/f3 66 forms are #UD (F2/F3 wins).
        for make in MACHINES:
            for code in ("0febca", "0fdfca", "f2660febca", "66f30febca",
                         "f3660fdfca"):
                machine = make(code)
                with self.assertRaises(Exception):
                    machine.step()
                self.assertEqual(machine.xmm[1], DEST)

    def test_lock_and_address_size_refused(self):
        for make in MACHINES:
            for code in ("f0660febca", "67660fdfca"):
                machine = make(code)
                with self.assertRaises(Exception):
                    machine.step()
                self.assertEqual(machine.xmm[1], DEST)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""LOOPNE/LOOPE/LOOP/JRCXZ (E0-E3) in the #115 interpreters.

Neither transport_peer_count_115 nor transport_lz4_stream_api_115
decoded E0-E3, although both model RCX, ZF and rel8 branches
(EB/Jcc).  LOOP (E2) decrements RCX by one (full 64 bits) and
branches while the result is non-zero; LOOPE (E1) also requires
ZF=1 and LOOPNE (E0) ZF=0; JRCXZ (E3) branches when RCX is zero
without decrementing.  None of them touches the flags.  The 67h
ECX forms and other prefixed forms stay outside both subsets.
"""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
_stub = types.ModuleType("elf_index")
_stub.sections = lambda blob: []
sys.modules.setdefault("elf_index", _stub)


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PEER = load("transport_peer_count_115")
LZ4 = load("transport_lz4_stream_api_115")
CODE = 0x1000
TARGET = CODE + 0x12          # rel8 = 0x10 from the end of E?-form


class FakeImage:
    def __init__(self, code):
        self.code = code + b"\x90" * 16
        self.cache = {}
        self.patches = {}

    def byte(self, va):
        return self.code[va - CODE]

    def window(self, va, n):
        return self.code[va - CODE:va - CODE + n]


def run_peer(code, rcx, zf):
    machine = PEER.Machine(None, None)
    machine.fresh()
    machine.regs[1] = rcx
    machine.f.update(c=1, z=int(zf), s=1)
    row = PEER.decode(code + b"\x90" * 16, CODE, CODE)
    nxt = machine.step(row)
    return machine, row, CODE + len(code) if nxt is None else nxt


def run_lz4(code, rcx, zf):
    image = FakeImage(code)
    machine = LZ4.Machine(image, CODE, CODE + 0x100)
    machine.regs[1] = rcx
    machine.flags.update(zf=int(zf), cf=1, sf=1)
    row = LZ4.decode(image, CODE)
    return machine, row, machine.step(row)


class LoopTests(unittest.TestCase):
    def both(self, code, rcx, zf=False):
        return run_peer(code, rcx, zf), run_lz4(code, rcx, zf)

    @staticmethod
    def rcx(machine):
        return machine.regs[1]

    def test_loop_decrements_and_branches_while_nonzero(self):
        for machine, row, nxt in self.both(b"\xe2\x10", rcx=3):
            self.assertEqual(row.op, "loop")
            self.assertEqual(self.rcx(machine), 2)
            self.assertEqual(nxt, TARGET)
        for machine, row, nxt in self.both(b"\xe2\x10", rcx=1):
            self.assertEqual(self.rcx(machine), 0)
            self.assertEqual(nxt, CODE + 2)
        # RCX=0 wraps to 2**64-1, which is non-zero: branch taken.
        for machine, row, nxt in self.both(b"\xe2\x10", rcx=0):
            self.assertEqual(self.rcx(machine), (1 << 64) - 1)
            self.assertEqual(nxt, TARGET)
        # Backward rel8: e2 fe loops to itself.
        for machine, row, nxt in self.both(b"\xe2\xfe", rcx=2):
            self.assertEqual(nxt, CODE)

    def test_loope_and_loopne_also_test_zf(self):
        for machine, row, nxt in self.both(b"\xe1\x10", rcx=3, zf=True):
            self.assertEqual(row.op, "loope")
            self.assertEqual((self.rcx(machine), nxt), (2, TARGET))
        for machine, row, nxt in self.both(b"\xe1\x10", rcx=3, zf=False):
            self.assertEqual((self.rcx(machine), nxt), (2, CODE + 2))
        for machine, row, nxt in self.both(b"\xe0\x10", rcx=3, zf=False):
            self.assertEqual(row.op, "loopne")
            self.assertEqual((self.rcx(machine), nxt), (2, TARGET))
        for machine, row, nxt in self.both(b"\xe0\x10", rcx=3, zf=True):
            self.assertEqual((self.rcx(machine), nxt), (2, CODE + 2))
        # The RCX result gates both even when ZF matches.
        for code, zf in ((b"\xe1\x10", True), (b"\xe0\x10", False)):
            for machine, row, nxt in self.both(code, rcx=1, zf=zf):
                self.assertEqual((self.rcx(machine), nxt), (0, CODE + 2))

    def test_jrcxz_branches_on_zero_without_decrement(self):
        for machine, row, nxt in self.both(b"\xe3\x10", rcx=0, zf=True):
            self.assertEqual(row.op, "jrcxz")
            self.assertEqual((self.rcx(machine), nxt), (0, TARGET))
        for machine, row, nxt in self.both(b"\xe3\x10", rcx=5, zf=False):
            self.assertEqual((self.rcx(machine), nxt), (5, CODE + 2))

    def test_flags_untouched(self):
        peer, _, _ = run_peer(b"\xe1\x10", rcx=3, zf=True)
        self.assertEqual(peer.f, dict(c=1, z=1, s=1, o=0, p=0))
        lz4, _, _ = run_lz4(b"\xe0\x10", rcx=3, zf=False)
        self.assertEqual(lz4.flags,
                         {"zf": 0, "sf": 1, "cf": 1, "of": 0, "pf": 0})

    def test_prefixed_forms_refused(self):
        for code in (b"\x66\xe2\x10", b"\xf3\xe2\x10", b"\xf0\xe2\x10",
                     b"\x67\xe2\x10", b"\x67\xe3\x10"):
            with self.assertRaises(PEER.EvidenceError):
                PEER.decode(code + b"\x90" * 16, CODE, CODE)
            with self.assertRaises(LZ4.Fault):
                LZ4.decode_uncached(FakeImage(code), CODE)

    def test_jmp_rel8_control_still_decodes(self):
        for machine, row, nxt in self.both(b"\xeb\x10", rcx=3):
            self.assertEqual(row.op, "jmp")
            self.assertEqual(nxt, TARGET)
            self.assertEqual(self.rcx(machine), 3)


if __name__ == "__main__":
    unittest.main()

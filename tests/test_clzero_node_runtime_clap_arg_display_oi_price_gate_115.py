import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node_runtime_clap_arg_display_115 as node  # noqa: E402
import oi_price_gate_115 as oi  # noqa: E402

VA = 0x1000
MODULES = (node, oi)


def decode(mod, code):
    blob = code.ljust(16, b"\x90")
    return mod.decode(lambda va, n: blob[va - VA:va - VA + n], VA)


class Memory:
    def __init__(self, mod):
        self.mod = mod
        self.writes = []

    def write(self, va, n, val):
        if va != 0x4000:
            raise self.mod.Halt("write outside stack and heap: %#x" % va)
        self.writes.append((va, n, val))


def machine(mod):
    emu = mod.Machine.__new__(mod.Machine)
    emu.regs = [0] * 16
    emu.regs[mod.RAX] = 0x4025  # inside the 0x4000 cache line
    emu.memory = Memory(mod)
    emu.cf = emu.zf = emu.sf = emu.of = emu.pf = True
    return emu


class ClzeroTests(unittest.TestCase):
    def test_decode_clzero_and_siblings(self):
        for mod in MODULES:
            row = decode(mod, bytes.fromhex("0f01fc"))  # clzero
            self.assertEqual((row.op, row.size, row.width), ("clzero", 3, 8))
            # Neighbouring cache/fence forms keep decoding as before.
            self.assertEqual(decode(mod, bytes.fromhex("0faee8")).op, "lfence")
            self.assertEqual(decode(mod, bytes.fromhex("0f1808")).op,
                             "prefetcht0")
            # A 66/F2/F3 prefix is not CLZERO.
            for code in ("660f01fc", "f20f01fc", "f30f01fc"):
                with self.assertRaises(mod.EvidenceError):
                    decode(mod, bytes.fromhex(code))
            # 0F 01 F9 is RDTSCP, not CLZERO: still undecodable.
            with self.assertRaises(mod.EvidenceError):
                decode(mod, bytes.fromhex("0f01f9"))

    def test_clzero_zeroes_aligned_line_only(self):
        for mod in MODULES:
            emu = machine(mod)
            row = decode(mod, bytes.fromhex("0f01fc"))
            self.assertEqual(emu.step(row), row.next)
            self.assertEqual(emu.memory.writes, [(0x4000, 64, 0)])
            self.assertEqual(emu.regs[mod.RAX], 0x4025)
            self.assertTrue(emu.cf and emu.zf and emu.sf
                            and emu.of and emu.pf)

    def test_clzero_bad_address_faults_like_store(self):
        for mod in MODULES:
            emu = machine(mod)
            emu.regs[mod.RAX] = 0x9025
            with self.assertRaises(mod.Halt):
                emu.step(decode(mod, bytes.fromhex("0f01fc")))


if __name__ == "__main__":
    unittest.main()

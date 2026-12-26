import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import mid_market_order_builder_115 as mid  # noqa: E402
import oi_fold_scale_115 as oi  # noqa: E402

VA = 0x1000
MODULES = (mid, oi)


def decode(mod, code):
    blob = code.ljust(16, b"\x90")
    return mod.decode(lambda va, n: blob[va - VA:va - VA + n], VA)


class Memory:
    def __init__(self, mod):
        self.mod = mod
        self.data = {0x4000: 0x5A}

    def read(self, va, n):
        if va not in self.data:
            raise self.mod.Halt("read outside every mapping: %#x" % va)
        return self.data[va]

    def write(self, va, n, val):
        self.data[va] = val


def machine(mod):
    emu = mod.Machine.__new__(mod.Machine)
    emu.regs = [0] * 16
    emu.regs[mod.RAX] = 0x4000
    emu.memory = Memory(mod)
    emu.cf = emu.zf = emu.sf = emu.of = emu.pf = True
    return emu


class ClwbTests(unittest.TestCase):
    def test_decode_clwb_and_siblings(self):
        for mod in MODULES:
            row = decode(mod, bytes.fromhex("660fae30"))  # clwb [rax]
            self.assertEqual((row.op, row.size, row.width), ("clwb", 4, 1))
            self.assertEqual(row.a, ("m", mod.RAX, None, 1, 0, False))
            row = decode(mod, bytes.fromhex("660fae7310"))  # clwb [rbx+0x10]
            self.assertEqual((row.op, row.size), ("clwb", 5))
            self.assertEqual(row.a, ("m", mod.RBX, None, 1, 0x10, False))
            # Group-15 siblings keep decoding as before.
            self.assertEqual(decode(mod, bytes.fromhex("0faee8")).op, "lfence")
            self.assertEqual(decode(mod, bytes.fromhex("0faef0")).op, "mfence")
            self.assertEqual(decode(mod, bytes.fromhex("0f1808")).op,
                             "prefetcht0")
            # Without 66, 0F AE /6 memory is XSAVEOPT, not CLWB.
            with self.assertRaises(mod.EvidenceError):
                decode(mod, bytes.fromhex("0fae30"))
            # 66 0F AE /7 is CLFLUSHOPT, not CLWB: still undecodable.
            with self.assertRaises(mod.EvidenceError):
                decode(mod, bytes.fromhex("660fae38"))
            # Register operand (mod=3) is not CLWB.
            with self.assertRaises(mod.EvidenceError):
                decode(mod, bytes.fromhex("660faef0"))

    def test_clwb_leaves_state_untouched(self):
        for mod in MODULES:
            emu = machine(mod)
            row = decode(mod, bytes.fromhex("660fae30"))
            self.assertEqual(emu.step(row), row.next)
            self.assertEqual(emu.regs[mod.RAX], 0x4000)
            self.assertEqual(emu.memory.data, {0x4000: 0x5A})
            self.assertTrue(emu.cf and emu.zf and emu.sf
                            and emu.of and emu.pf)

    def test_clwb_bad_address_faults_unlike_prefetch(self):
        for mod in MODULES:
            emu = machine(mod)
            emu.regs[mod.RAX] = 0x9000
            with self.assertRaises(mod.Halt):
                emu.step(decode(mod, bytes.fromhex("660fae30")))


if __name__ == "__main__":
    unittest.main()

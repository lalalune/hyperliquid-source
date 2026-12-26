import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import consensus_block_batch_115 as batch  # noqa: E402
import consensus_round_floor_115 as floor  # noqa: E402

VA = 0x1000
MODULES = (batch, floor)


class Memory:
    def __init__(self):
        self.data = {}

    def read(self, va, n):
        return int.from_bytes(
            bytes(self.data.get(va + i, 0) for i in range(n)), "little")

    def write(self, va, n, val):
        for i in range(n):
            self.data[va + i] = (val >> (8 * i)) & 0xFF


def decode(mod, code):
    blob = code.ljust(16, b"\x90")
    return mod.decode(lambda va, n: blob[va - VA:va - VA + n], VA)


def run(mod, code, rcx=0, rdx=0, mem=0, cf=False, of=False):
    row = decode(mod, code)
    emu = mod.Machine.__new__(mod.Machine)
    emu.regs = [0] * 16
    emu.regs[1] = rcx  # rcx, the destination
    emu.regs[2] = rdx  # rdx, the register source
    emu.regs[3] = 0x2000  # rbx, the memory base
    emu.regs[8] = rcx  # r8, for the REX.R form
    emu.memory = Memory()
    emu.memory.write(0x2000, 16, mem)
    emu.cf, emu.of = cf, of
    emu.zf = emu.sf = emu.pf = True
    emu.step(row)
    return emu, row


class AdcxAdoxTests(unittest.TestCase):
    def test_decode_forms_and_invalid_rejected(self):
        for mod in MODULES:
            row = decode(mod, bytes.fromhex("66480f38f6ca"))
            self.assertEqual((row.op, row.width, row.size),
                             ("adcx", 8, 6))
            self.assertEqual((row.a, row.b), (("r", 1), ("r", 2)))
            row = decode(mod, bytes.fromhex("f3480f38f6ca"))
            self.assertEqual((row.op, row.width, row.size),
                             ("adox", 8, 6))
            # No REX.W: the mandatory prefix is not an operand size,
            # so both forms are 32-bit, never 16-bit.
            self.assertEqual(
                (decode(mod, bytes.fromhex("660f38f6ca")).op,
                 decode(mod, bytes.fromhex("660f38f6ca")).width),
                ("adcx", 4))
            self.assertEqual(
                (decode(mod, bytes.fromhex("f30f38f6ca")).op,
                 decode(mod, bytes.fromhex("f30f38f6ca")).width),
                ("adox", 4))
            row = decode(mod, bytes.fromhex("66480f38f60b"))
            self.assertEqual(row.op, "adcx")
            self.assertEqual(row.b[0], "m")
            row = decode(mod, bytes.fromhex("f34c0f38f64308"))
            self.assertEqual((row.op, row.a), ("adox", ("r", 8)))
            # F2 form, mixed 66+F3 and bare 0F 38 F6 stay rejected;
            # the ADC/SBB siblings still decode.
            for code in ("f2480f38f6ca", "66f3480f38f6ca",
                         "f366480f38f6ca", "480f38f6ca"):
                with self.assertRaises(mod.EvidenceError):
                    decode(mod, bytes.fromhex(code))
            self.assertEqual(decode(mod, bytes.fromhex("4811ca")).op,
                             "adc")
            self.assertEqual(decode(mod, bytes.fromhex("4819ca")).op,
                             "sbb")

    def test_adcx_adds_cf_and_preserves_other_flags(self):
        for mod in MODULES:
            # Carry in, carry out: CF stays set, OF/SF/ZF/PF untouched
            # even though the result is zero (ADC would set ZF).
            emu, _ = run(mod, bytes.fromhex("66480f38f6ca"),
                         rcx=(1 << 64) - 1, rdx=0, cf=True, of=True)
            self.assertEqual(emu.regs[1], 0)
            self.assertTrue(emu.cf)
            self.assertTrue(emu.of and emu.zf and emu.sf and emu.pf)
            # No carry in, no carry out: CF clears, OF preserved.
            emu, _ = run(mod, bytes.fromhex("66480f38f6ca"),
                         rcx=5, rdx=7, cf=False, of=True)
            self.assertEqual(emu.regs[1], 12)
            self.assertFalse(emu.cf)
            self.assertTrue(emu.of and emu.zf and emu.sf and emu.pf)
            # OF is not an input to ADCX.
            emu, _ = run(mod, bytes.fromhex("66480f38f6ca"),
                         rcx=5, rdx=7, cf=False, of=True)
            self.assertEqual(emu.regs[1], 12)

    def test_adox_adds_of_and_preserves_other_flags(self):
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("f3480f38f6ca"),
                         rcx=(1 << 64) - 2, rdx=1, cf=True, of=True)
            self.assertEqual(emu.regs[1], 0)
            self.assertTrue(emu.of)
            self.assertTrue(emu.cf and emu.zf and emu.sf and emu.pf)
            emu, _ = run(mod, bytes.fromhex("f3480f38f6ca"),
                         rcx=5, rdx=7, cf=True, of=False)
            self.assertEqual(emu.regs[1], 12)
            self.assertFalse(emu.of)
            self.assertTrue(emu.cf and emu.zf and emu.sf and emu.pf)

    def test_32bit_zero_extends_and_memory_source(self):
        for mod in MODULES:
            # 32-bit form wraps at 32 bits and zero-extends the dest.
            emu, _ = run(mod, bytes.fromhex("660f38f6ca"),
                         rcx=(1 << 64) - 1, rdx=0, cf=True)
            self.assertEqual(emu.regs[1], 0)
            self.assertTrue(emu.cf)
            emu, _ = run(mod, bytes.fromhex("f30f38f6ca"),
                         rcx=0xDEADBEEF_00000005, rdx=7, of=False)
            self.assertEqual(emu.regs[1], 12)
            self.assertFalse(emu.of)
            # Memory source is read, not written; self-source doubles.
            emu, _ = run(mod, bytes.fromhex("66480f38f60b"),
                         rcx=10, mem=32, cf=True)
            self.assertEqual(emu.regs[1], 43)
            self.assertEqual(emu.memory.read(0x2000, 8), 32)
            emu, _ = run(mod, bytes.fromhex("66480f38f6c9"),
                         rcx=21, rdx=99, cf=False)
            self.assertEqual(emu.regs[1], 42)


if __name__ == "__main__":
    unittest.main()

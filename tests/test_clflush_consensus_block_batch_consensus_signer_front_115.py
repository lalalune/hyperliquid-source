import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import consensus_block_batch_115 as batch  # noqa: E402
import consensus_signer_front_115 as signer  # noqa: E402

VA = 0x1000
MODULES = (batch, signer)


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


def run(mod, code, rdx=0):
    row = decode(mod, code)
    emu = mod.Machine.__new__(mod.Machine)
    emu.regs = list(range(16))
    emu.regs[2] = rdx
    emu.xmm = [0xA5] * 16
    emu.memory = Memory()
    emu.memory.write(0x2000, 8, 0x0123456789ABCDEF)
    emu.cf = emu.zf = emu.sf = emu.of = emu.pf = emu.af = True
    emu.step(row)
    return emu, row


class ClflushTests(unittest.TestCase):
    def test_decode_forms_and_invalid_rejected(self):
        for mod in MODULES:
            # clflush byte ptr [rdx]
            row = decode(mod, bytes.fromhex("0fae3a"))
            self.assertEqual((row.op, row.size), ("clflush", 3))
            self.assertEqual(row.a[0], "m")
            # clflush byte ptr [rdx+0x10] and [rax+rcx] (SIB)
            self.assertEqual(
                decode(mod, bytes.fromhex("0fae7a10")).size, 4)
            self.assertEqual(
                decode(mod, bytes.fromhex("0fae3c08")).op, "clflush")
            # register form is #UD; 66 (CLFLUSHOPT) / F2 / F3 prefixes
            # and other group-15 forms stay undecodable
            for code in ("0faefa", "660fae3a", "f20fae3a", "f30fae3a",
                         "0fae0a", "0fae12"):
                with self.assertRaises(mod.EvidenceError):
                    decode(mod, bytes.fromhex(code))
            # sibling prefetcht0 and the fences still decode
            self.assertEqual(decode(mod, bytes.fromhex("0f180a")).op,
                             "prefetcht0")
            self.assertEqual(decode(mod, bytes.fromhex("0faef8")).op,
                             "sfence")
            self.assertEqual(decode(mod, bytes.fromhex("0faee8")).op,
                             "lfence")
            self.assertEqual(decode(mod, bytes.fromhex("0faef0")).op,
                             "mfence")

    def test_execute_changes_no_state(self):
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("0fae3a"), rdx=0x2000)
            self.assertEqual(emu.memory.read(0x2000, 8),
                             0x0123456789ABCDEF)
            self.assertEqual(emu.regs[2], 0x2000)
            self.assertEqual(emu.regs[0], 0)
            self.assertEqual(emu.xmm, [0xA5] * 16)
            self.assertTrue(emu.cf and emu.zf and emu.sf
                            and emu.of and emu.pf and emu.af)

    def test_execute_displaced_form(self):
        for mod in MODULES:
            emu, row = run(mod, bytes.fromhex("0fae7a10"), rdx=0x1FF0)
            self.assertEqual(row.size, 4)
            self.assertEqual(emu.memory.read(0x2000, 8),
                             0x0123456789ABCDEF)
            self.assertEqual(emu.regs[2], 0x1FF0)


if __name__ == "__main__":
    unittest.main()

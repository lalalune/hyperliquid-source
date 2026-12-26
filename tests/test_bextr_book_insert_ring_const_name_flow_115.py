import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import book_insert_ring_115 as ring  # noqa: E402
import const_name_flow_115 as flow  # noqa: E402

VA = 0x1000
MODULES = (ring, flow)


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


def run(mod, code, rcx=0, rbx=0, mem=0):
    row = decode(mod, code)
    emu = mod.Machine.__new__(mod.Machine)
    emu.regs = [0xAAAAAAAAAAAAAAAA] * 16
    emu.regs[1] = rcx  # rcx, the VEX.vvvv control register
    emu.regs[3] = rbx  # rbx, register source / memory base
    emu.memory = Memory()
    emu.memory.write(0x2000, 16, mem)
    emu.cf = emu.of = emu.zf = emu.sf = emu.pf = True
    emu.step(row)
    return emu, row


class BextrTests(unittest.TestCase):
    def test_decode_forms_and_invalid_rejected(self):
        for mod in MODULES:
            # bextr %rcx,%rbx,%rax (gcc): dest=rax, src=rbx, ctrl=rcx.
            row = decode(mod, bytes.fromhex("c4e2f0f7c3"))
            self.assertEqual((row.op, row.width, row.size), ("bextr", 8, 5))
            self.assertEqual((row.a, row.b, row.target),
                             (("r", 0), ("r", 3), 1))
            # bextr %ecx,%ebx,%eax (gcc): 32-bit form.
            row = decode(mod, bytes.fromhex("c4e270f7c3"))
            self.assertEqual((row.op, row.width, row.size), ("bextr", 4, 5))
            self.assertEqual((row.a, row.b, row.target),
                             (("r", 0), ("r", 3), 1))
            # Memory source: bextr %rcx,(%rbx),%rax.
            row = decode(mod, bytes.fromhex("c4e2f0f703"))
            self.assertEqual(row.b[0], "m")
            # Wrong pp, L=1, wrong map, and non-F7 stay undecodable.
            for bad in ("c4e2f2f7c3", "c4e2f4f7c3", "c4e3f0f7c3",
                        "c4e2f0f5c3"):
                with self.assertRaises(mod.EvidenceError):
                    decode(mod, bytes.fromhex(bad))
            # Sibling SHR still decodes.
            self.assertEqual(decode(mod, bytes.fromhex("48d3e8")).op, "shr")

    def test_execute_64_flags(self):
        for mod in MODULES:
            # start=4, length=8 over 0x123456789ABCDEF0 -> 0xEF.
            emu, _ = run(mod, bytes.fromhex("c4e2f0f7c3"),
                         rcx=0x0804, rbx=0x123456789ABCDEF0)
            self.assertEqual(emu.regs[0], 0xEF)
            # SDM: CF=OF=0, ZF=(result==0); SF/PF undefined (kept).
            self.assertFalse(emu.cf or emu.of or emu.zf)
            self.assertTrue(emu.sf and emu.pf)
            # Length 0 and start past the operand both yield 0.
            emu, _ = run(mod, bytes.fromhex("c4e2f0f7c3"),
                         rcx=0x0004, rbx=0xFFFFFFFFFFFFFFFF)
            self.assertEqual(emu.regs[0], 0)
            self.assertFalse(emu.cf or emu.of)
            self.assertTrue(emu.zf)
            emu, _ = run(mod, bytes.fromhex("c4e2f0f7c3"),
                         rcx=0x0840, rbx=0xFFFFFFFFFFFFFFFF)
            self.assertEqual(emu.regs[0], 0)

    def test_execute_32_zero_extends_and_memory_source(self):
        for mod in MODULES:
            # start=0, length=4 over 0xFFFFFFFF -> 0xF, zero-extended.
            emu, _ = run(mod, bytes.fromhex("c4e270f7c3"),
                         rcx=0x0400, rbx=0xFFFFFFFF)
            self.assertEqual(emu.regs[0], 0xF)
            # Memory source at [rbx=0x2000], start=8, length=8.
            emu, _ = run(mod, bytes.fromhex("c4e2f0f703"),
                         rcx=0x0808, rbx=0x2000, mem=0x123456789ABCDEF0)
            self.assertEqual(emu.regs[0], 0xDE)


if __name__ == "__main__":
    unittest.main()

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


def run(mod, code, rdx=0, rcx=0, mem=0):
    row = decode(mod, code)
    emu = mod.Machine.__new__(mod.Machine)
    emu.regs = [0xAAAAAAAAAAAAAAAA] * 16
    emu.regs[2] = rdx  # rdx, the implicit multiplicand
    emu.regs[1] = rcx  # rcx, register source / high destination
    emu.regs[3] = 0x2000  # rbx, the memory base
    emu.memory = Memory()
    emu.memory.write(0x2000, 16, mem)
    emu.cf = emu.of = emu.zf = emu.sf = emu.pf = True
    emu.step(row)
    return emu, row


class MulxTests(unittest.TestCase):
    def test_decode_forms_and_invalid_rejected(self):
        for mod in MODULES:
            # mulx %rdx,%rax,%rcx (gcc): high=rcx, low=rax, src=rdx.
            row = decode(mod, bytes.fromhex("c4e2fbf6ca"))
            self.assertEqual((row.op, row.width, row.size), ("mulx", 8, 5))
            self.assertEqual((row.a, row.b, row.target),
                             (("r", 1), ("r", 2), 0))
            # mulx %ecx,%eax,%ebx (gcc): 32-bit form.
            row = decode(mod, bytes.fromhex("c4e27bf6d9"))
            self.assertEqual((row.op, row.width, row.size), ("mulx", 4, 5))
            self.assertEqual((row.a, row.b, row.target),
                             (("r", 3), ("r", 1), 0))
            # Memory source: mulx (%rbx),%rax,%rcx.
            row = decode(mod, bytes.fromhex("c4e2fbf60b"))
            self.assertEqual(row.b[0], "m")
            # Wrong pp (66), L=1, wrong map, and non-F6 stay undecodable.
            for bad in ("c4e2faf6ca", "c4e2fff6ca", "c4e3fbf6ca",
                        "c4e2fbf5ca"):
                with self.assertRaises(mod.EvidenceError):
                    decode(mod, bytes.fromhex(bad))
            # Sibling MUL still decodes.
            self.assertEqual(decode(mod, bytes.fromhex("48f7e2")).op, "mul")

    def test_execute_64_flags_preserved(self):
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("c4e2fbf6ca"),
                         rdx=0xFFFFFFFFFFFFFFFF, rcx=0)
            # src is rdx itself: (2^64-1)^2 = 0xFFFF...FE000...001.
            self.assertEqual(emu.regs[0], 1)  # low -> rax
            self.assertEqual(emu.regs[1], 0xFFFFFFFFFFFFFFFE)  # high
            self.assertTrue(emu.cf and emu.of and emu.zf and emu.sf
                            and emu.pf)

    def test_execute_32_zero_extends_and_memory_source(self):
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("c4e27bf6d9"),
                         rdx=0x100000000, rcx=0xFFFFFFFF)
            # 32-bit: edx=0, so product 0; both destinations zeroed
            # in full (zero-extended), rbx base overwritten as high.
            self.assertEqual(emu.regs[0], 0)
            self.assertEqual(emu.regs[3], 0)
            emu, _ = run(mod, bytes.fromhex("c4e2fbf60b"),
                         rdx=3, mem=0xFFFFFFFFFFFFFFFF)
            self.assertEqual(emu.regs[0], 0xFFFFFFFFFFFFFFFD)
            self.assertEqual(emu.regs[1], 2)
            self.assertEqual(emu.memory.read(0x2000, 8),
                             0xFFFFFFFFFFFFFFFF)


if __name__ == "__main__":
    unittest.main()

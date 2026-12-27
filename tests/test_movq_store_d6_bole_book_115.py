import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bole_index_writer_115  # noqa: E402
import book_insert_ring_115  # noqa: E402

MODULES = (bole_index_writer_115, book_insert_ring_115)
LOW = 0x1122334455667788
HIGH = 0xAABBCCDDEEFF0011


class StubMemory:
    def __init__(self):
        self.writes = []

    def read(self, addr, count):
        return 0

    def write(self, addr, count, value):
        self.writes.append((addr, count, value))


def decode(module, hex_bytes):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    return module.decode(lambda va, count: data[:count], 0)


def run(module, hex_bytes, xmm0, xmm1=0):
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.regs[1] = 0x4000  # rcx
    machine.xmm = [0] * 16
    machine.xmm[0] = xmm0
    machine.xmm[1] = xmm1
    machine.memory = StubMemory()
    machine.step(decode(module, hex_bytes))
    return machine


class MovqStoreD6Tests(unittest.TestCase):
    def test_decode_memory_and_register_forms(self):
        for module in MODULES:
            # movq [rcx], xmm0 (gcc+objdump encoding 66 0f d6 01)
            row = decode(module, "660fd601")
            self.assertEqual((row.op, row.size, row.width, row.b),
                             ("movq", 4, 8, ("x", 0)))
            self.assertEqual(row.a[0], "m")
            # movq xmm0, xmm1 (66 0f d6 c8)
            row = decode(module, "660fd6c8")
            self.assertEqual((row.op, row.size, row.width, row.a, row.b),
                             ("movq", 4, 8, ("x", 0), ("x", 1)))
            # F3/F2 0F D6 are MOVQ2DQ/MOVDQ2Q and bare 0F D6 is not
            # MOVQ: they stay undecodable here.
            for bad in ("f30fd6c8", "f20fd6c8", "0fd601"):
                with self.assertRaises(module.EvidenceError):
                    decode(module, bad)

    def test_execute_memory_store_writes_low_qword(self):
        for module in MODULES:
            machine = run(module, "660fd601", (HIGH << 64) | LOW)
            self.assertEqual(machine.memory.writes, [(0x4000, 8, LOW)])

    def test_execute_register_form_zeroes_high_half(self):
        for module in MODULES:
            machine = run(module, "660fd6c8", (HIGH << 64) | 0xFF,
                          (HIGH << 64) | LOW)
            self.assertEqual(machine.xmm[0], LOW)
            self.assertEqual(machine.memory.writes, [])


if __name__ == "__main__":
    unittest.main()

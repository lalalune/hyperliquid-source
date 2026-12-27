import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bole_index_writer_115  # noqa: E402
import book_insert_ring_115  # noqa: E402

MODULES = (bole_index_writer_115, book_insert_ring_115)
MASK = (1 << 128) - 1
DST = 0xFF00FF00FF00FF00_0F0F0F0F0F0F0F0F
SRC = 0x1234567890ABCDEF_FEDCBA0987654321


class StubMemory:
    def __init__(self, value=0):
        self.value = value

    def bytes_at(self, addr, count):
        assert (addr, count) == (0x4000, 16)
        return self.value.to_bytes(16, "little")


def decode(module, hex_bytes):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    return module.decode(lambda va, count: data[:count], 0)


def run(module, hex_bytes, xmm0, xmm1=0, mem=0):
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.regs[1] = 0x4000  # rcx
    machine.xmm = [0] * 16
    machine.xmm[0] = xmm0
    machine.xmm[1] = xmm1
    machine.memory = StubMemory(mem)
    machine.step(decode(module, hex_bytes))
    return machine


class PandnTests(unittest.TestCase):
    def test_decode_register_and_memory_forms(self):
        for module in MODULES:
            # pandn xmm0, xmm1 / pandn xmm0, [rcx] (gcc+objdump:
            # 66 0f df c1 / 66 0f df 01). PANDN is bitwise ~dst & src,
            # the ANDNPD operation both tools already execute (bole
            # likewise maps PAND 66 0F DB onto andpd).
            row = decode(module, "660fdfc1")
            self.assertEqual((row.op, row.size, row.width, row.a, row.b),
                             ("andnpd", 4, 16, ("x", 0), ("x", 1)))
            row = decode(module, "660fdf01")
            self.assertEqual((row.op, row.size, row.width, row.a),
                             ("andnpd", 4, 16, ("x", 0)))
            self.assertEqual(row.b[0], "m")
            # Bare 0F DF is MMX PANDN and F3 0F DF is not PANDN:
            # both stay undecodable here.
            for bad in ("0fdfc1", "f30fdfc1"):
                with self.assertRaises(module.EvidenceError):
                    decode(module, bad)

    def test_execute_register_form(self):
        for module in MODULES:
            machine = run(module, "660fdfc1", DST, SRC)
            self.assertEqual(machine.xmm[0], (~DST & MASK) & SRC)
            self.assertEqual(machine.xmm[1], SRC)

    def test_execute_memory_form(self):
        for module in MODULES:
            machine = run(module, "660fdf01", DST, mem=SRC)
            self.assertEqual(machine.xmm[0], (~DST & MASK) & SRC)


if __name__ == "__main__":
    unittest.main()

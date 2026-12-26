import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import risk_position_ratio115  # noqa: E402
import risk_position_update115  # noqa: E402

MODULES = (risk_position_ratio115, risk_position_update115)
DATA = bytes(range(16))
MASK = bytes((0x80, 0x00, 0xFF, 0x7F, 0x80, 0x00, 0x00, 0x80,
              0x00, 0x80, 0x00, 0x00, 0x80, 0x00, 0x00, 0x80))
# Native SSE2 _mm_maskmoveu_si128 result over an 0xEE-filled buffer.
EXPECTED = bytes.fromhex("00ee02ee04eeee07ee09eeee0ceeee0f")


def decode(module, hex_bytes):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    return module.decode(lambda va, count: data[:count], 0)


class StubMemory:
    def __init__(self):
        self.buf = bytearray(b"\xee" * 16)

    def write(self, addr, count, value):
        assert count == 1
        self.buf[addr - 0x1000] = value


def run(module, hex_bytes):
    row = decode(module, hex_bytes)
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.regs[module.RDI] = 0x1000
    machine.xmm = [0] * 16
    machine.xmm[row.a[1]] = int.from_bytes(DATA, "little")
    machine.xmm[2] = int.from_bytes(MASK, "little")
    machine.memory = StubMemory()
    machine.cf = machine.zf = machine.sf = True
    machine.of = machine.pf = False
    machine.step(row)
    return machine


class MaskmovdquTests(unittest.TestCase):
    def test_decode_and_reject_invalid_forms(self):
        for module in MODULES:
            for hex_bytes, size, data_reg in (("660ff7ca", 4, 1),
                                              ("66440ff7ca", 5, 9)):
                row = decode(module, hex_bytes)
                self.assertEqual((row.op, row.size, row.a, row.b),
                                 ("maskmovdqu", size, ("x", data_reg), ("x", 2)))
            # Bare 0F F7 is the unmodelled MMX MASKMOVQ; a memory mask
            # operand and REP-prefixed forms are not valid encodings.
            for hex_bytes in ("0ff7ca", "660ff70a", "f30ff7ca", "f20ff7ca"):
                with self.assertRaises(module.EvidenceError):
                    decode(module, hex_bytes)
            # Sibling PMOVMSKB still decodes.
            self.assertEqual(decode(module, "660fd7ca").op, "pmovmskb")

    def test_execute_masked_store_to_rdi(self):
        for module in MODULES:
            machine = run(module, "660ff7ca")
            self.assertEqual(bytes(machine.memory.buf), EXPECTED)
            # REX.R data register form stores the same masked bytes.
            machine = run(module, "66440ff7ca")
            self.assertEqual(bytes(machine.memory.buf), EXPECTED)
            self.assertTrue(machine.cf and machine.zf and machine.sf)
            self.assertFalse(machine.of or machine.pf)


if __name__ == "__main__":
    unittest.main()

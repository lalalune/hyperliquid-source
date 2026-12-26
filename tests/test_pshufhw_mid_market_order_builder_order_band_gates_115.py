import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import mid_market_order_builder_115  # noqa: E402
import order_band_gates_115  # noqa: E402

MODULES = (mid_market_order_builder_115, order_band_gates_115)
WORDS = (0x1111, 0x2222, 0x3333, 0x4444, 0x5555, 0x6666, 0x7777, 0x8888)
DATA = b"".join(word.to_bytes(2, "little") for word in WORDS)


def decode(module, hex_bytes):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    return module.decode(lambda va, count: data[:count], 0)


class FakeMemory:
    def bytes_at(self, address, count):
        assert address == 0x4000 and count == 16
        return DATA


def run(module, hex_bytes, memory_source=False):
    row = decode(module, hex_bytes)
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.regs[2] = 0x4000
    machine.xmm = [0] * 16
    machine.xmm[1] = 0
    machine.xmm[2] = int.from_bytes(DATA, "little")
    machine.memory = FakeMemory() if memory_source else None
    machine.cf = machine.zf = machine.sf = True
    machine.of = machine.pf = machine.af = False
    machine.step(row)
    return machine


class PshufhwTests(unittest.TestCase):
    def test_decode_and_reject_bare_mmx_form(self):
        for module in MODULES:
            for hex_bytes, size in (("f30f70ca1b", 5),
                                    ("f30f700a1b", 5),
                                    ("f3440f70ca1b", 6)):
                row = decode(module, hex_bytes)
                self.assertEqual((row.op, row.size, row.target),
                                 ("pshufhw", size, 0x1B))
            self.assertEqual(decode(module, "f3440f70ca1b").a, ("x", 9))
            # Bare 0F 70 is the unmodelled MMX PSHUFW encoding.
            with self.assertRaises(module.EvidenceError):
                decode(module, "0f70ca1b")
            # Sibling packed shuffles still decode.
            self.assertEqual(decode(module, "f20f70ca1b").op, "pshuflw")
            self.assertEqual(decode(module, "660f70ca1b").op, "pshufd")

    def test_execute_high_word_shuffle_and_memory_source(self):
        # imm8 0x1B reverses the high words; the low qword is copied.
        expected = (0x1111, 0x2222, 0x3333, 0x4444,
                    0x8888, 0x7777, 0x6666, 0x5555)
        for module in MODULES:
            for hex_bytes, memory in (("f30f70ca1b", False),
                                      ("f30f700a1b", True)):
                machine = run(module, hex_bytes, memory_source=memory)
                got = tuple(int.from_bytes(
                    machine.xmm[1].to_bytes(16, "little")[i:i + 2],
                    "little") for i in range(0, 16, 2))
                self.assertEqual(got, expected)
                self.assertTrue(machine.cf and machine.zf and machine.sf)
                self.assertFalse(machine.of or machine.pf or machine.af)


if __name__ == "__main__":
    unittest.main()

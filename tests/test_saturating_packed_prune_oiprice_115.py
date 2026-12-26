import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import oi_price_gate_115  # noqa: E402
import prune_user_states_115  # noqa: E402

MODULES = (prune_user_states_115, oi_price_gate_115)


class FakeMemory:
    def __init__(self, data):
        self.data = data

    def bytes_at(self, address, count):
        return self.data[:count]


def run(module, hex_bytes, xmm=None, regs=None, memory=None):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    row = module.decode(lambda va, count: data[:count], 0)
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = FakeMemory(memory) if memory is not None else None
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    for reg, value in (xmm or {}).items():
        machine.xmm[reg] = value
    machine.step(row)
    return row, machine


def pack(lanes, size):
    return sum((lane & ((1 << (8 * size)) - 1)) << (8 * size * i)
               for i, lane in enumerate(lanes))


class SaturatingPackedTests(unittest.TestCase):
    def test_decode_family(self):
        cases = {
            "660fecc1": "paddsb", "660fedc1": "paddsw",
            "660fdcc1": "paddusb", "660fddc1": "paddusw",
            "660fe8c1": "psubsb", "660fe9c1": "psubsw",
            "660fd8c1": "psubusb", "660fd9c1": "psubusw",
            "66440fecc1": "paddsb",   # paddsb xmm8, xmm1 (REX.R)
            "66410fd9c1": "psubusw",  # psubusw xmm0, xmm9 (REX.B)
        }
        for module in MODULES:
            for hex_bytes, op in cases.items():
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                row = module.decode(lambda va, count: data[:count], 0)
                self.assertEqual((row.op, row.width), (op, 16),
                                 (module.__name__, hex_bytes))
            # Without 66 these are the MMX forms, not xmm ops.
            for hex_bytes in ("0fecc1", "0fdcc1", "0fe8c1", "0fd8c1"):
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                with self.assertRaises(module.EvidenceError):
                    module.decode(lambda va, count: data[:count], 0)

    def test_signed_byte_saturation(self):
        # 100+100 clamps to 127, -100+-100 to -128, in-range lanes add;
        # psubsb: -100-100 clamps to -128, 100--100 to 127.
        left = pack([100, -100, 10, -10] * 4, 1)
        right = pack([100, -100, 5, -5] * 4, 1)
        for module in MODULES:
            _, machine = run(module, "660fecc1", xmm={0: left, 1: right})
            self.assertEqual(machine.xmm[0],
                             pack([127, -128, 15, -15] * 4, 1),
                             module.__name__)
            _, machine = run(module, "660fe8c1", xmm={0: left, 1: right})
            self.assertEqual(machine.xmm[0],
                             pack([0, 0, 5, -5] * 4, 1), module.__name__)
            _, machine = run(module, "660fe8c1",
                             xmm={0: pack([-100, 100] * 8, 1),
                                  1: pack([100, -100] * 8, 1)})
            self.assertEqual(machine.xmm[0],
                             pack([-128, 127] * 8, 1), module.__name__)

    def test_unsigned_and_word_saturation_and_memory(self):
        for module in MODULES:
            # paddusb: 200+100 clamps to 255; psubusb: 3-10 clamps to 0.
            _, machine = run(module, "660fdcc1",
                             xmm={0: pack([200, 3] * 8, 1),
                                  1: pack([100, 10] * 8, 1)})
            self.assertEqual(machine.xmm[0], pack([255, 13] * 8, 1),
                             module.__name__)
            _, machine = run(module, "660fd8c1",
                             xmm={0: pack([200, 3] * 8, 1),
                                  1: pack([100, 10] * 8, 1)})
            self.assertEqual(machine.xmm[0], pack([100, 0] * 8, 1),
                             module.__name__)
            # paddsw/psubusw word lanes, incl. memory source operand.
            _, machine = run(module, "660fedc1",
                             xmm={0: pack([30000, -30000] * 4, 2),
                                  1: pack([10000, -10000] * 4, 2)})
            self.assertEqual(machine.xmm[0],
                             pack([32767, -32768] * 4, 2), module.__name__)
            source = pack([60000, 5] * 4, 2)
            _, machine = run(module, "660fdd01",  # paddusw xmm0, [rcx]
                             xmm={0: pack([10000, 7] * 4, 2)},
                             regs={1: 0x1000},
                             memory=source.to_bytes(16, "little"))
            self.assertEqual(machine.xmm[0], pack([65535, 12] * 4, 2),
                             module.__name__)


if __name__ == "__main__":
    unittest.main()

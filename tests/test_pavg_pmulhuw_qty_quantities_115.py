import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import quantities_price_map_115  # noqa: E402
import qty_map_entry_115  # noqa: E402

MODULES = (qty_map_entry_115, quantities_price_map_115)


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


class PavgPmulhuwTests(unittest.TestCase):
    def test_decode_family_and_reject_mmx_and_rep(self):
        cases = {"660fe0c1": "pavgb", "660fe3c1": "pavgw",
                 "660fe4c1": "pmulhuw",
                 "66440fe0c1": "pavgb",    # pavgb xmm8, xmm1 (REX.R)
                 "66410fe4c1": "pmulhuw"}  # pmulhuw xmm0, xmm9 (REX.B)
        for module in MODULES:
            for hex_bytes, op in cases.items():
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                row = module.decode(lambda va, count: data[:count], 0)
                self.assertEqual((row.op, row.width), (op, 16),
                                 (module.__name__, hex_bytes))
            # No 66 is the MMX form; F2/F3 forms are not defined.
            for hex_bytes in ("0fe0c1", "0fe3c1", "0fe4c1",
                              "f3660fe0c1", "f2660fe4c1"):
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                with self.assertRaises(module.EvidenceError,
                                       msg=(module.__name__, hex_bytes)):
                    module.decode(lambda va, count: data[:count], 0)

    def test_pavgb_rounding(self):
        dest = pack([0, 1, 255, 10] + [0] * 12, 1)
        src = pack([0, 2, 255, 11] + [0] * 12, 1)
        want = pack([0, 2, 255, 11] + [0] * 12, 1)
        for module in MODULES:
            _, machine = run(module, "660fe0c1", xmm={0: dest, 1: src})
            self.assertEqual(machine.xmm[0], want, module.__name__)

    def test_pavgw_rounding_and_memory_operand(self):
        dest = pack([0, 1, 65535, 100] + [0] * 4, 2)
        src = pack([1, 2, 65535, 101] + [0] * 4, 2)
        want = pack([1, 2, 65535, 101] + [0] * 4, 2)
        for module in MODULES:
            _, machine = run(module, "660fe3c1", xmm={0: dest, 1: src})
            self.assertEqual(machine.xmm[0], want, module.__name__)
            # pavgw xmm0, [rax]
            _, machine = run(module, "660fe300", xmm={0: dest},
                             regs={0: 0x1000},
                             memory=src.to_bytes(16, "little"))
            self.assertEqual(machine.xmm[0], want, module.__name__)

    def test_pmulhuw_high_word(self):
        dest = pack([65535, 32768, 256, 0] + [0] * 4, 2)
        src = pack([65535, 2, 256, 65535] + [0] * 4, 2)
        want = pack([65534, 1, 1, 0] + [0] * 4, 2)
        for module in MODULES:
            _, machine = run(module, "660fe4c1", xmm={0: dest, 1: src})
            self.assertEqual(machine.xmm[0], want, module.__name__)


if __name__ == "__main__":
    unittest.main()

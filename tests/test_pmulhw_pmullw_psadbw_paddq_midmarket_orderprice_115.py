import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import mid_market_order_builder_115  # noqa: E402
import order_price_shape_115  # noqa: E402

MODULES = (mid_market_order_builder_115, order_price_shape_115)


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


class PmulhwPmullwPsadbwPaddqTests(unittest.TestCase):
    def test_decode_family_and_reject_mmx_and_rep(self):
        cases = {"660fe5c1": "pmulhw", "660fd5c1": "pmullw",
                 "660ff6c1": "psadbw", "660fd4c1": "paddq",
                 "66440fe5c1": "pmulhw",   # pmulhw xmm8, xmm1 (REX.R)
                 "66410fd4c1": "paddq"}    # paddq xmm0, xmm9 (REX.B)
        for module in MODULES:
            for hex_bytes, op in cases.items():
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                row = module.decode(lambda va, count: data[:count], 0)
                self.assertEqual((row.op, row.width), (op, 16),
                                 (module.__name__, hex_bytes))
            # No 66 is the MMX form; F2/F3 forms are not defined.
            for hex_bytes in ("0fe5c1", "0fd5c1", "0ff6c1", "0fd4c1",
                              "f3660fe5c1", "f2660ff6c1"):
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                with self.assertRaises(module.EvidenceError,
                                       msg=(module.__name__, hex_bytes)):
                    module.decode(lambda va, count: data[:count], 0)

    def test_pmullw_and_pmulhw_signed(self):
        # Lanes: 3*4, -2*5, 32767*2, -32768*-1, then zeroes.
        dest = pack([3, -2, 32767, -32768] + [0] * 4, 2)
        src = pack([4, 5, 2, -1] + [0] * 4, 2)
        for module in MODULES:
            _, machine = run(module, "660fd5c1", xmm={0: dest, 1: src})
            self.assertEqual(machine.xmm[0],
                             pack([12, -10, -2, -32768] + [0] * 4, 2),
                             module.__name__)
            _, machine = run(module, "660fe5c1", xmm={0: dest, 1: src})
            self.assertEqual(machine.xmm[0],
                             pack([0, -1, 0, 0] + [0] * 4, 2),
                             module.__name__)

    def test_psadbw_halves_and_memory_operand(self):
        dest = pack([10, 0, 255] + [0] * 5 + [100] + [0] * 7, 1)
        src = pack([3, 5, 0] + [0] * 5 + [40] + [0] * 7, 1)
        # Low half: 7 + 5 + 255 = 267; high half: 60; rest zeroed.
        want = 267 | 60 << 64
        for module in MODULES:
            _, machine = run(module, "660ff6c1", xmm={0: dest, 1: src})
            self.assertEqual(machine.xmm[0], want, module.__name__)
            # psadbw xmm0, [rax]
            _, machine = run(module, "660ff600", xmm={0: dest},
                             regs={0: 0x1000},
                             memory=src.to_bytes(16, "little"))
            self.assertEqual(machine.xmm[0], want, module.__name__)

    def test_paddq_wraps_each_qword(self):
        dest = pack([(1 << 64) - 1, 5], 8)
        src = pack([2, (1 << 64) - 3], 8)
        want = pack([1, 2], 8)
        for module in MODULES:
            _, machine = run(module, "660fd4c1", xmm={0: dest, 1: src})
            self.assertEqual(machine.xmm[0], want, module.__name__)


if __name__ == "__main__":
    unittest.main()

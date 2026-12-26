import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import qty_map_entry_115  # noqa: E402
import quantity_pass_x86_115  # noqa: E402

MODULES = (qty_map_entry_115, quantity_pass_x86_115)


def words(*values):
    return sum((value & 0xFFFF) << (16 * index)
               for index, value in enumerate(values))


def dwords(*values):
    return sum((value & 0xFFFFFFFF) << (32 * index)
               for index, value in enumerate(values))


def qwords(low, high):
    return (low & ((1 << 64) - 1)) | (high & ((1 << 64) - 1)) << 64


def run(module, hex_bytes, xmm=None):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    row = module.decode(lambda va, count: data[:count], 0)
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = None
    for reg, value in (xmm or {}).items():
        machine.xmm[reg] = value
    machine.step(row)
    return row, machine


class PmaddwdPmuludqPsubqTests(unittest.TestCase):
    def test_decode_family(self):
        cases = {
            "660ff4c1": "pmuludq", "660ff5c1": "pmaddwd",
            "660ffbc1": "psubq",
            "66440ff5c1": "pmaddwd",   # pmaddwd xmm8, xmm1 (REX.R)
            "66410ffbc1": "psubq",     # psubq xmm0, xmm9 (REX.B)
        }
        for module in MODULES:
            for hex_bytes, op in cases.items():
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                row = module.decode(lambda va, count: data[:count], 0)
                self.assertEqual((row.op, row.width), (op, 16),
                                 (module.__name__, hex_bytes))
            # Bare 0F F4/F5/FB are the MMX forms, not claimed here.
            for hex_bytes in ("0ff4c1", "0ff5c1", "0ffbc1"):
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                with self.assertRaises(module.EvidenceError,
                                       msg=(module.__name__, hex_bytes)):
                    module.decode(lambda va, count: data[:count], 0)

    def test_pmaddwd_lanes(self):
        for module in MODULES:
            # 1*5+2*6=17, 3*7+(-4)*8=-11, -32768 pair wraps,
            # 32767*32767+32767*32767.
            _, machine = run(
                module, "660ff5c1",
                xmm={0: words(1, 2, 3, -4, -32768, -32768, 32767, 32767),
                     1: words(5, 6, 7, 8, -32768, -32768, 32767, 32767)})
            self.assertEqual(
                machine.xmm[0],
                dwords(17, -11, 0x80000000, 2 * 32767 * 32767),
                module.__name__)

    def test_pmuludq_and_psubq_lanes(self):
        for module in MODULES:
            # Only the low dword of each qword lane is multiplied.
            _, machine = run(
                module, "660ff4c1",
                xmm={0: qwords(0xFFFFFFFF00000003, 0x12345678FFFFFFFF),
                     1: qwords(0xAAAAAAAA00000007, 2)})
            self.assertEqual(machine.xmm[0],
                             qwords(21, 0x1FFFFFFFE), module.__name__)
            _, machine = run(
                module, "660ffbc1",
                xmm={0: qwords(5, 0), 1: qwords(7, 1)})
            self.assertEqual(machine.xmm[0],
                             qwords(-2, -1), module.__name__)


if __name__ == "__main__":
    unittest.main()

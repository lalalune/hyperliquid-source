import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import oi_fold_scale_115  # noqa: E402
import order_band_gates_115  # noqa: E402

MODULES = (oi_fold_scale_115, order_band_gates_115)


def lanes(words):
    return int.from_bytes(struct.pack("<8h", *words), "little")


def decode(module, hex_bytes):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    return module.decode(lambda va, count: data[:count], 0)


class FakeMemory:
    def __init__(self, value):
        self.value = value

    def bytes_at(self, address, count):
        assert address == 0x4000 and count == 16
        return self.value.to_bytes(16, "little")


def run(module, hex_bytes, dest, src, memory=False):
    row = decode(module, hex_bytes)
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.regs[1] = 0x4000
    machine.xmm = [0] * 16
    machine.xmm[row.a[1]] = dest
    machine.xmm[1] = src
    machine.memory = FakeMemory(src) if memory else None
    machine.cf = machine.zf = machine.sf = True
    machine.of = machine.pf = True
    machine.step(row)
    return row, machine


class PmaddwdTests(unittest.TestCase):
    def test_decode_and_reject_invalid_forms(self):
        for module in MODULES:
            row = decode(module, "660ff5c1")  # pmaddwd xmm0, xmm1
            self.assertEqual((row.op, row.a, row.b),
                             ("pmaddwd", ("x", 0), ("x", 1)),
                             module.__name__)
            self.assertEqual(decode(module, "66440ff5c1").a, ("x", 8))
            self.assertEqual(decode(module, "66410ff5c1").b, ("x", 9))
            self.assertEqual(decode(module, "660ff501").op, "pmaddwd")
            # Bare 0F F5 is the MMX form; F2/F3 forms do not exist.
            for hex_bytes in ("0ff5c1", "f2660ff5c1", "f3660ff5c1"):
                with self.assertRaises(module.EvidenceError,
                                       msg=(module.__name__, hex_bytes)):
                    decode(module, hex_bytes)
            # Neighbouring packed ops still decode.
            self.assertEqual(decode(module, "660f63c1").op, "packsswb")
            self.assertEqual(decode(module, "660f61c1").op, "punpcklwd")

    def test_signed_word_pair_products(self):
        dest = lanes([1, 2, -3, 4, 0, -1, -32768, -32768])
        src = lanes([10, 20, 5, -6, 12345, 7, -32768, -32768])
        # 1*10+2*20=50; -3*5+4*-6=-39; 0-7=-7;
        # (-32768)^2*2 wraps to 0x80000000.
        expected = int.from_bytes(
            struct.pack("<4I", 50, (-39) & 0xFFFFFFFF,
                        (-7) & 0xFFFFFFFF, 0x80000000), "little")
        for module in MODULES:
            _, machine = run(module, "660ff5c1", dest, src)
            self.assertEqual(machine.xmm[0], expected, module.__name__)
            self.assertEqual(machine.xmm[1], src, module.__name__)
            self.assertTrue(machine.cf and machine.zf and machine.sf
                            and machine.of and machine.pf)
            _, machine = run(module, "660ff501", dest, src, memory=True)
            self.assertEqual(machine.xmm[0], expected, module.__name__)


if __name__ == "__main__":
    unittest.main()

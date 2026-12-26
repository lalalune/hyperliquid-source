import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import oi_price_gate_115  # noqa: E402
import order_price_shape_115  # noqa: E402

MODULES = (oi_price_gate_115, order_price_shape_115)
# Byte lanes exercise wrap both ways (0xFF+1, 0-1); dword/qword
# lanes include all-ones and sign-bit values.
LEFT = 0x8000000000000001_FFFFFFFF00000002
RIGHT = 0x0000000000000002_0000000100000003
SIZES = {"paddb": 1, "psubb": 1, "paddd": 4, "paddq": 8, "psubq": 8}


def expected(op):
    size = SIZES[op]
    mask = (1 << (8 * size)) - 1
    lanes = 0
    for at in range(0, 128, 8 * size):
        lv = (LEFT >> at) & mask
        rv = (RIGHT >> at) & mask
        lane = lv + rv if op.startswith("padd") else lv - rv
        lanes |= (lane & mask) << at
    return lanes


def decode(module, hex_bytes):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    return module.decode(lambda va, count: data[:count], 0)


class FakeMemory:
    def bytes_at(self, address, count):
        assert address == 0x4000 and count == 16
        return RIGHT.to_bytes(16, "little")


def run(module, hex_bytes, memory_source=False):
    row = decode(module, hex_bytes)
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.regs[1] = 0x4000
    machine.xmm = [0] * 16
    machine.xmm[0] = LEFT
    machine.xmm[1] = RIGHT
    machine.memory = FakeMemory() if memory_source else None
    machine.cf = machine.zf = machine.sf = True
    machine.of = machine.pf = machine.af = False
    machine.step(row)
    return row, machine


class PaddPsubTests(unittest.TestCase):
    def test_decode_and_reject_invalid_forms(self):
        cases = {"660ffcc1": "paddb", "660ff8c1": "psubb",
                 "660ffec1": "paddd", "660fd4c1": "paddq",
                 "660ffbc1": "psubq"}
        for module in MODULES:
            for hex_bytes, op in cases.items():
                row = decode(module, hex_bytes)
                self.assertEqual((row.op, row.a, row.b, row.size),
                                 (op, ("x", 0), ("x", 1), 4),
                                 (module.__name__, hex_bytes))
            # REX.R / REX.B extend the xmm registers; memory source.
            self.assertEqual(decode(module, "66440ffcc1").a, ("x", 8))
            self.assertEqual(decode(module, "66410ffbc1").b, ("x", 9))
            self.assertEqual(decode(module, "660ff801").a, ("x", 0))
            # The 66 prefix is required; F2/F3 forms stay invalid.
            for hex_bytes in ("0ffcc1", "f2660ffcc1", "f3660ff8c1",
                              "0fd4c1", "f20ffbc1"):
                with self.assertRaises(module.EvidenceError,
                                       msg=(module.__name__, hex_bytes)):
                    decode(module, hex_bytes)
            # Handled siblings stay intact.
            self.assertEqual(decode(module, "660f75c1").op, "pcmpeqw")
            self.assertEqual(decode(module, "660f61c1").op, "punpcklwd")

    def test_execute_packed_add_sub(self):
        for module in MODULES:
            for hex_bytes, op in (("660ffcc1", "paddb"),
                                  ("660ff8c1", "psubb"),
                                  ("660ffec1", "paddd"),
                                  ("660fd4c1", "paddq"),
                                  ("660ffbc1", "psubq")):
                _, machine = run(module, hex_bytes)
                self.assertEqual(machine.xmm[0], expected(op),
                                 (module.__name__, op))
                # EFLAGS untouched.
                self.assertTrue(machine.cf and machine.zf and machine.sf)
                self.assertFalse(machine.of or machine.pf or machine.af)
            # Memory source operand.
            _, machine = run(module, "660ffc01", memory_source=True)
            self.assertEqual(machine.xmm[0], expected("paddb"),
                             module.__name__)
        # Spot-check wraparound: low byte 0x02+0x03=0x05, second
        # byte 0x00+0x00; paddq low lane 2+3, psubq high lane
        # 0x8000000000000001-2 wraps below the sign bit.
        self.assertEqual(expected("paddb") & 0xFF, 0x05)
        self.assertEqual(expected("paddq") & ((1 << 64) - 1), 5)
        self.assertEqual(expected("psubq") >> 64, 0x7FFFFFFFFFFFFFFF)
        self.assertEqual(expected("psubb") & 0xFF, 0xFF)


if __name__ == "__main__":
    unittest.main()

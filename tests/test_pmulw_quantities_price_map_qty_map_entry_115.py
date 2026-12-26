import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import quantities_price_map_115  # noqa: E402
import qty_map_entry_115  # noqa: E402

MODULES = (quantities_price_map_115, qty_map_entry_115)
# Eight signed word lanes: 2, -3, 0x4000, -32768, 0xFFFF(-1), 0, 12345, -12345
LEFT = [2, 0xFFFD, 0x4000, 0x8000, 0xFFFF, 0, 12345, 0xCFC7]
RIGHT = [3, 4, 4, 2, 0xFFFF, 999, 0x8000, 2]


def pack(lanes):
    return sum(lane << (16 * i) for i, lane in enumerate(lanes))


def signed(lane):
    return lane - 0x10000 if lane & 0x8000 else lane


def expected(op):
    lanes = []
    for lv, rv in zip(LEFT, RIGHT):
        if op == "pmulhuw":
            lanes.append((lv * rv) >> 16)
        else:
            product = signed(lv) * signed(rv)
            lanes.append(product & 0xFFFF if op == "pmullw"
                         else (product >> 16) & 0xFFFF)
    return pack(lanes)


def decode(module, hex_bytes):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    return module.decode(lambda va, count: data[:count], 0)


class FakeMemory:
    def bytes_at(self, address, count):
        assert address == 0x4000 and count == 16
        return pack(RIGHT).to_bytes(16, "little")


def run(module, hex_bytes, memory_source=False):
    row = decode(module, hex_bytes)
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.regs[1] = 0x4000
    machine.xmm = [0] * 16
    machine.xmm[0] = pack(LEFT)
    machine.xmm[1] = pack(RIGHT)
    machine.memory = FakeMemory() if memory_source else None
    machine.cf = machine.zf = machine.sf = True
    machine.of = machine.pf = machine.af = False
    machine.step(row)
    return row, machine


class PmulwTests(unittest.TestCase):
    def test_decode_and_reject_invalid_forms(self):
        cases = {"660fd5c1": "pmullw", "660fe4c1": "pmulhuw",
                 "660fe5c1": "pmulhw"}
        for module in MODULES:
            for hex_bytes, op in cases.items():
                row = decode(module, hex_bytes)
                self.assertEqual((row.op, row.a, row.b, row.size),
                                 (op, ("x", 0), ("x", 1), 4),
                                 (module.__name__, hex_bytes))
            # REX.R / REX.B extend the xmm registers; memory source.
            self.assertEqual(decode(module, "66440fd5c1").a, ("x", 8))
            self.assertEqual(decode(module, "66410fe4c1").b, ("x", 9))
            self.assertEqual(decode(module, "660fe501").a, ("x", 0))
            # The 66 prefix is required, F2/F3 forms and neighbouring
            # 0F opcodes stay undecodable.
            for hex_bytes in ("0fd5c1", "f2660fd5c1", "f3660fe4c1",
                              "660fe3c1", "660fe6c1"):
                with self.assertRaises(module.EvidenceError,
                                       msg=(module.__name__, hex_bytes)):
                    decode(module, hex_bytes)
            # Handled siblings stay intact.
            self.assertEqual(decode(module, "660f75c1").op, "pcmpeqw")
            self.assertEqual(decode(module, "660f61c1").op, "punpcklwd")

    def test_execute_word_products(self):
        for module in MODULES:
            for hex_bytes, op in (("660fd5c1", "pmullw"),
                                  ("660fe4c1", "pmulhuw"),
                                  ("660fe5c1", "pmulhw")):
                _, machine = run(module, hex_bytes)
                self.assertEqual(machine.xmm[0], expected(op),
                                 (module.__name__, op))
                # EFLAGS untouched.
                self.assertTrue(machine.cf and machine.zf and machine.sf)
                self.assertFalse(machine.of or machine.pf or machine.af)
            # Memory source operand.
            _, machine = run(module, "660fd501", memory_source=True)
            self.assertEqual(machine.xmm[0], expected("pmullw"),
                             module.__name__)
        # Spot-check the signed/unsigned high-half split: lane 4 is
        # (-1)*(-1)=1 signed (high 0) but 0xFFFF*0xFFFF unsigned
        # (high 0xFFFE); lane 3 is -32768*2 (low 0, signed high
        # 0xFFFF, unsigned high 1).
        self.assertEqual((expected("pmullw") >> 48) & 0xFFFF, 0)
        self.assertEqual((expected("pmulhw") >> 48) & 0xFFFF, 0xFFFF)
        self.assertEqual((expected("pmulhuw") >> 48) & 0xFFFF, 1)
        self.assertEqual((expected("pmulhw") >> 64) & 0xFFFF, 0)
        self.assertEqual((expected("pmulhuw") >> 64) & 0xFFFF, 0xFFFE)


if __name__ == "__main__":
    unittest.main()

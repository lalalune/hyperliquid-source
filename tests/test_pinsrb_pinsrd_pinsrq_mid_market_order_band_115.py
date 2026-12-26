import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import mid_market_order_builder_115  # noqa: E402
import order_band_gates_115  # noqa: E402

MODULES = (mid_market_order_builder_115, order_band_gates_115)
DST = bytes(range(16))


def decode(module, hex_bytes):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    return module.decode(lambda va, count: data[:count], 0)


class FakeMemory:
    def read(self, address, count):
        assert address == 0x4000
        return int.from_bytes(b"\xef\xbe\xad\xde\x88\x77\x66\x55"[:count],
                              "little")


def run(module, hex_bytes, value=0, memory_source=False):
    row = decode(module, hex_bytes)
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.regs[0] = 0x4000 if memory_source else value
    machine.xmm = [0] * 16
    machine.xmm[1] = int.from_bytes(DST, "little")
    machine.memory = FakeMemory() if memory_source else None
    machine.cf = machine.zf = machine.sf = True
    machine.of = machine.pf = machine.af = False
    machine.step(row)
    return row, machine


def inserted(size, imm, value):
    lane = imm & (15 // size)
    out = bytearray(DST)
    out[size * lane:size * lane + size] = \
        (value & ((1 << (8 * size)) - 1)).to_bytes(size, "little")
    return int.from_bytes(out, "little")


class PinsrTests(unittest.TestCase):
    def test_decode_and_reject_invalid_forms(self):
        for module in MODULES:
            for hex_bytes, op, size in (
                    ("660f3a20c801", "pinsrb", 6),
                    ("660f3a22c801", "pinsrd", 6),
                    ("66480f3a22c801", "pinsrq", 7),
                    ("660f3a200801", "pinsrb", 6)):
                row = decode(module, hex_bytes)
                self.assertEqual((row.op, row.a, row.size, row.target),
                                 (op, ("x", 1), size, 1),
                                 (module.__name__, hex_bytes))
            self.assertEqual(decode(module, "660f3a20c801").b, ("r", 0))
            self.assertEqual(decode(module, "66440f3a20c801").a, ("x", 9))
            # 66 required, only 0F 3A 20/22 added, and the byte form
            # rejects a high-byte source without REX; the pinsrw
            # sibling keeps its own mnemonic.
            for bad in ("0f3a20c801", "f20f3a20c801", "f30f3a22c801",
                        "660f3a21c801", "660f3a20cc01"):
                with self.assertRaises(module.EvidenceError,
                                       msg=(module.__name__, bad)):
                    decode(module, bad)
            self.assertEqual(decode(module, "660fc4c801").op, "pinsrw")

    def test_execute_inserts_masked_lane(self):
        for module in MODULES:
            # imm8 is masked to the lane count (native-verified:
            # pinsrb $17 -> lane 1, pinsrd $6 -> lane 2,
            # pinsrq $3 -> lane 1); other lanes are preserved.
            for hex_bytes, size, imm, value in (
                    ("660f3a20c811", 1, 17, 0xAB),
                    ("660f3a20c80f", 1, 15, 0xAB),
                    ("660f3a22c806", 4, 6, 0xDEADBEEF),
                    ("66480f3a22c803", 8, 3, 0x1122334455667788)):
                _, machine = run(module, hex_bytes, value)
                self.assertEqual(machine.xmm[1],
                                 inserted(size, imm, value),
                                 (module.__name__, hex_bytes))
                self.assertTrue(machine.cf and machine.zf and machine.sf)
                self.assertFalse(machine.of or machine.pf or machine.af)
            _, machine = run(module, "660f3a220802", memory_source=True)
            self.assertEqual(machine.xmm[1],
                             inserted(4, 2, 0xDEADBEEF), module.__name__)


if __name__ == "__main__":
    unittest.main()

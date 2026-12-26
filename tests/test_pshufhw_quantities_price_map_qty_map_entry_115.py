import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import quantities_price_map_115  # noqa: E402
import qty_map_entry_115  # noqa: E402

MODULES = (quantities_price_map_115, qty_map_entry_115)
# Distinct word lanes so every selector is observable.
SRC_W = [0x1111, 0x2222, 0x3333, 0x4444, 0xAAAA, 0xBBBB, 0xCCCC, 0xDDDD]
DST_W = [0x9999] * 8


def pack(lanes):
    return sum(lane << (16 * i) for i, lane in enumerate(lanes))


def expected(imm):
    high = [SRC_W[4 + ((imm >> (2 * i)) & 3)] for i in range(4)]
    return pack(SRC_W[:4] + high)


def decode(module, hex_bytes):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    return module.decode(lambda va, count: data[:count], 0)


class FakeMemory:
    def bytes_at(self, address, count):
        assert address == 0x4000 and count == 16
        return pack(SRC_W).to_bytes(16, "little")


def run(module, hex_bytes, memory_source=False):
    row = decode(module, hex_bytes)
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.regs[1] = 0x4000
    machine.xmm = [0] * 16
    machine.xmm[0] = pack(DST_W)
    machine.xmm[1] = pack(SRC_W)
    machine.memory = FakeMemory() if memory_source else None
    machine.cf = machine.zf = machine.sf = True
    machine.of = machine.pf = machine.af = False
    machine.step(row)
    return row, machine


class PshufhwTests(unittest.TestCase):
    def test_decode_and_reject_invalid_forms(self):
        for module in MODULES:
            row = decode(module, "f30f70c11b")
            self.assertEqual((row.op, row.a, row.b, row.size, row.target),
                             ("pshufhw", ("x", 0), ("x", 1), 5, 0x1B),
                             module.__name__)
            self.assertEqual(decode(module, "f3440f70c11b").a, ("x", 8))
            self.assertEqual(decode(module, "f3410f70c11b").b, ("x", 9))
            self.assertEqual(decode(module, "f30f70011b").a, ("x", 0))
            # F3 required: bare 0F 70 stays undecodable; the F2/66
            # siblings keep their own mnemonics.
            with self.assertRaises(module.EvidenceError,
                                   msg=module.__name__):
                decode(module, "0f70c11b")
            self.assertEqual(decode(module, "f20f70c11b").op, "pshuflw")
            self.assertEqual(decode(module, "660f70c11b").op, "pshufd")

    def test_execute_shuffles_high_words_only(self):
        for module in MODULES:
            # 0x1B = reverse high words; 0x00 = broadcast word 4;
            # 0xE4 = identity.
            for imm in (0x1B, 0x00, 0xE4, 0x55):
                _, machine = run(module, "f30f70c1%02x" % imm)
                self.assertEqual(machine.xmm[0], expected(imm),
                                 (module.__name__, imm))
                # Low qword comes from the source, not old dest.
                self.assertEqual(machine.xmm[0] & ((1 << 64) - 1),
                                 pack(SRC_W[:4]))
                self.assertTrue(machine.cf and machine.zf and machine.sf)
                self.assertFalse(machine.of or machine.pf or machine.af)
            _, machine = run(module, "f30f70011b", memory_source=True)
            self.assertEqual(machine.xmm[0], expected(0x1B),
                             module.__name__)


if __name__ == "__main__":
    unittest.main()

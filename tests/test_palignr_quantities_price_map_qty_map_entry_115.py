import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import quantities_price_map_115  # noqa: E402
import qty_map_entry_115  # noqa: E402

MODULES = (quantities_price_map_115, qty_map_entry_115)
# Distinct bytes so every alignment offset is observable.
SRC = bytes(range(0x10, 0x20))
DST = bytes(range(0xA0, 0xB0))


def expected(imm):
    if imm >= 32:
        return 0
    joined = (SRC + DST)[imm:imm + 16]
    return int.from_bytes(joined + bytes(16 - len(joined)), "little")


def decode(module, hex_bytes):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    return module.decode(lambda va, count: data[:count], 0)


class FakeMemory:
    def bytes_at(self, address, count):
        assert address == 0x4000 and count == 16
        return SRC


def run(module, hex_bytes, memory_source=False):
    row = decode(module, hex_bytes)
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.regs[1] = 0x4000
    machine.xmm = [0] * 16
    machine.xmm[0] = int.from_bytes(DST, "little")
    machine.xmm[1] = int.from_bytes(SRC, "little")
    machine.memory = FakeMemory() if memory_source else None
    machine.cf = machine.zf = machine.sf = True
    machine.of = machine.pf = machine.af = False
    machine.step(row)
    return row, machine


class PalignrTests(unittest.TestCase):
    def test_decode_and_reject_invalid_forms(self):
        for module in MODULES:
            row = decode(module, "660f3a0fc104")
            self.assertEqual((row.op, row.a, row.b, row.size, row.target),
                             ("palignr", ("x", 0), ("x", 1), 6, 4),
                             module.__name__)
            self.assertEqual(decode(module, "66440f3a0fc104").a, ("x", 8))
            self.assertEqual(decode(module, "66410f3a0fc104").b, ("x", 9))
            self.assertEqual(decode(module, "660f3a0f0104").a, ("x", 0))
            # 66 required and only the 0F 3A 0F form is added: the
            # bare/F2/F3 forms and other 0F 3A opcodes stay
            # undecodable; the 0F 70 shuffle siblings keep their
            # own mnemonics.
            for bad in ("0f3a0fc104", "f20f3a0fc104", "f30f3a0fc104",
                        "660f3a0ec104"):
                with self.assertRaises(module.EvidenceError,
                                       msg=(module.__name__, bad)):
                    decode(module, bad)
            self.assertEqual(decode(module, "660f70c11b").op, "pshufd")
            self.assertEqual(decode(module, "f20f70c11b").op, "pshuflw")

    def test_execute_byte_aligns_concatenation(self):
        for module in MODULES:
            # 0 = source, 4 = src[4:]+dst[:4], 16 = destination,
            # 20/31 = destination tail zero-filled, >=32 = zero.
            for imm in (0, 4, 15, 16, 20, 31, 32, 255):
                _, machine = run(module, "660f3a0fc1%02x" % imm)
                self.assertEqual(machine.xmm[0], expected(imm),
                                 (module.__name__, imm))
                self.assertTrue(machine.cf and machine.zf and machine.sf)
                self.assertFalse(machine.of or machine.pf or machine.af)
            _, machine = run(module, "660f3a0f0104", memory_source=True)
            self.assertEqual(machine.xmm[0], expected(4),
                             module.__name__)


if __name__ == "__main__":
    unittest.main()

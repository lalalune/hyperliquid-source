import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import oi_cap_predicate_115  # noqa: E402
import oi_price_gate_115  # noqa: E402

MODULES = (oi_cap_predicate_115, oi_price_gate_115)


def decode(module, hex_bytes):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    return module.decode(lambda va, count: data[:count], 0)


class FakeMemory:
    def __init__(self, value):
        self.value = value

    def bytes_at(self, address, count):
        assert address == 0x4000 and count == 16
        return self.value.to_bytes(16, "little")


def run(module, hex_bytes, dst, src, memory_source=False):
    row = decode(module, hex_bytes)
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.regs[2] = 0x4000
    machine.xmm = [0] * 16
    machine.xmm[1] = dst
    machine.xmm[2] = src
    machine.memory = FakeMemory(src) if memory_source else None
    machine.cf = machine.zf = machine.sf = True
    machine.of = machine.pf = machine.af = False
    machine.step(row)
    return machine


def words(value):
    return struct.unpack("<8H", value.to_bytes(16, "little"))


class MpsadbwTests(unittest.TestCase):
    def test_decode_and_reject_invalid_forms(self):
        for module in MODULES:
            for hex_bytes, size, target in (
                    ("660f3a42ca00", 6, 0),
                    ("660f3a42ca05", 6, 5),
                    ("660f3a420a05", 6, 5),
                    ("66440f3a42ca05", 7, 5)):
                row = decode(module, hex_bytes)
                self.assertEqual((row.op, row.size, row.target),
                                 ("mpsadbw", size, target))
            self.assertEqual(decode(module, "66440f3a42ca05").a, ("x", 9))
            for hex_bytes in ("0f3a42ca00", "f20f3a42ca00",
                              "f30f3a42ca00"):
                with self.assertRaises(module.EvidenceError):
                    decode(module, hex_bytes)
            # Sibling shuffles still decode.
            self.assertEqual(decode(module, "660f70ca1b").op, "pshufd")
            self.assertEqual(decode(module, "0fc6ca1b").op, "shufps")

    def test_execute_offsets_and_memory_source(self):
        dst = int.from_bytes(bytes(i * 10 for i in range(16)), "little")
        src = int.from_bytes(bytes(range(16)), "little")
        expected = {
            0: (54, 94, 134, 174, 214, 254, 294, 334),
            1: (46, 78, 118, 158, 198, 238, 278, 318),
            2: (38, 62, 102, 142, 182, 222, 262, 302),
            3: (36, 50, 86, 126, 166, 206, 246, 286),
            4: (214, 254, 294, 334, 374, 414, 454, 494),
            5: (198, 238, 278, 318, 358, 398, 438, 478),
            6: (182, 222, 262, 302, 342, 382, 422, 462),
            7: (166, 206, 246, 286, 326, 366, 406, 446),
        }
        for module in MODULES:
            for imm, want in expected.items():
                machine = run(module, "660f3a42ca%02x" % imm, dst, src)
                self.assertEqual(words(machine.xmm[1]), want)
                self.assertEqual(machine.xmm[2], src)
                self.assertTrue(machine.cf and machine.zf and machine.sf)
                self.assertFalse(machine.of or machine.pf or machine.af)
            # High imm8 bits are ignored; memory source matches.
            machine = run(module, "660f3a420af8", dst, src,
                          memory_source=True)
            self.assertEqual(words(machine.xmm[1]), expected[0])
            # Extremes: 0xff against 0x00 sums to 4 * 255 per word.
            machine = run(module, "660f3a42ca00", (1 << 128) - 1, 0)
            self.assertEqual(words(machine.xmm[1]), (1020,) * 8)


if __name__ == "__main__":
    unittest.main()

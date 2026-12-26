import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import oi_cap_predicate_115  # noqa: E402
import oi_fold_scale_115  # noqa: E402

MODULES = (oi_cap_predicate_115, oi_fold_scale_115)


def bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def pack(low, high):
    return bits(low) | bits(high) << 64


def decode(module, hex_bytes):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    return module.decode(lambda va, count: data[:count], 0)


class FakeMemory:
    def bytes_at(self, address, count):
        assert address == 0x4000 and count == 16
        return pack(1.5, -7.0).to_bytes(16, "little")


def run(module, hex_bytes, dst, src, memory_source=False):
    row = decode(module, hex_bytes)
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.regs[1] = 0x4000
    machine.xmm = [0] * 16
    machine.xmm[0] = dst
    machine.xmm[1] = src
    machine.memory = FakeMemory() if memory_source else None
    machine.cf = machine.zf = machine.sf = True
    machine.of = machine.pf = False
    machine.step(row)
    return row, machine


class MinpdMaxpdTests(unittest.TestCase):
    def test_decode_and_reject_bare(self):
        for module in MODULES:
            for hex_bytes, op in (("660f5dc1", "minpd"),
                                  ("660f5fc1", "maxpd")):
                row = decode(module, hex_bytes)
                self.assertEqual((row.op, row.a, row.b, row.size),
                                 (op, ("x", 0), ("x", 1), 4),
                                 module.__name__)
            self.assertEqual(decode(module, "66440f5dc1").a, ("x", 8))
            self.assertEqual(decode(module, "66410f5fc1").b, ("x", 9))
            self.assertEqual(decode(module, "660f5d01").op, "minpd")
            # 66 required: bare 0F 5D/5F stays undecodable; the
            # F2/F3 scalar siblings keep their own mnemonics.
            for hex_bytes in ("0f5dc1", "0f5fc1"):
                with self.assertRaises(module.EvidenceError,
                                       msg=module.__name__):
                    decode(module, hex_bytes)
            self.assertEqual(decode(module, "f20f5dc1").op, "minsd")
            self.assertEqual(decode(module, "f30f5fc1").op, "maxss")
            self.assertEqual(decode(module, "660f5cc1").op, "subpd")

    def test_execute_packed_min_max(self):
        for module in MODULES:
            dst, src = pack(2.5, -3.0), pack(1.5, -7.0)
            _, machine = run(module, "660f5dc1", dst, src)
            self.assertEqual(machine.xmm[0], pack(1.5, -7.0),
                             module.__name__)
            _, machine = run(module, "660f5fc1", dst, src)
            self.assertEqual(machine.xmm[0], pack(2.5, -3.0),
                             module.__name__)
            # Source register and EFLAGS are untouched.
            self.assertEqual(machine.xmm[1], src)
            self.assertTrue(machine.cf and machine.zf and machine.sf)
            self.assertFalse(machine.of or machine.pf)
            # Memory source (m128) works the same.
            _, machine = run(module, "660f5d01", dst, 0,
                             memory_source=True)
            self.assertEqual(machine.xmm[0], pack(1.5, -7.0),
                             module.__name__)

    def test_second_operand_wins_unordered_and_zero(self):
        nan = 0x7FF8000000000001
        for module in MODULES:
            # NaN in either lane: the second operand is returned.
            _, machine = run(module, "660f5dc1",
                             nan | bits(4.0) << 64,
                             bits(1.0) | nan << 64)
            self.assertEqual(machine.xmm[0],
                             bits(1.0) | nan << 64, module.__name__)
            _, machine = run(module, "660f5fc1",
                             bits(1.0) | nan << 64,
                             nan | bits(4.0) << 64)
            self.assertEqual(machine.xmm[0],
                             nan | bits(4.0) << 64, module.__name__)
            # +0 vs -0 compare equal: second operand returned.
            _, machine = run(module, "660f5dc1",
                             pack(0.0, -0.0), pack(-0.0, 0.0))
            self.assertEqual(machine.xmm[0], pack(-0.0, 0.0),
                             module.__name__)


if __name__ == "__main__":
    unittest.main()

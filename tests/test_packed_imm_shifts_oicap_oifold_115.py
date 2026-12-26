import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import oi_cap_predicate_115  # noqa: E402
import oi_fold_scale_115  # noqa: E402

MODULES = (oi_cap_predicate_115, oi_fold_scale_115)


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


def pack(lanes, size):
    return sum((lane & ((1 << (8 * size)) - 1)) << (8 * size * i)
               for i, lane in enumerate(lanes))


class PackedImmShiftTests(unittest.TestCase):
    def test_decode_family(self):
        cases = {
            "660f72d002": "psrld", "660f72e002": "psrad",
            "660f72f002": "pslld", "660f73d002": "psrlq",
            "660f73d802": "psrldq", "660f73f002": "psllq",
            "660f73f802": "pslldq",
            "66410f72e002": "psrad",   # psrad xmm8, 2 (REX.B)
        }
        for module in MODULES:
            for hex_bytes, op in cases.items():
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                row = module.decode(lambda va, count: data[:count], 0)
                self.assertEqual((row.op, row.width), (op, 16),
                                 (module.__name__, hex_bytes))
            # Without 66 these are the MMX forms; reserved /reg and a
            # memory destination stay undecodable.
            for hex_bytes in ("0f72e002", "0f73d802", "660f72c802",
                              "660f73e802", "660f722102"):
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                with self.assertRaises(module.EvidenceError,
                                       msg=(module.__name__, hex_bytes)):
                    module.decode(lambda va, count: data[:count], 0)

    def test_dword_shifts(self):
        for module in MODULES:
            # psrad keeps the sign: -16>>2=-4, 64>>2=16.
            _, machine = run(module, "660f72e002",
                             xmm={0: pack([-16, 64, -1, 0x40000000], 4)})
            self.assertEqual(machine.xmm[0],
                             pack([-4, 16, -1, 0x10000000], 4),
                             module.__name__)
            # Oversized psrad count sign-fills; pslld/psrld zero lanes.
            _, machine = run(module, "660f72e040",
                             xmm={0: pack([-16, 64, -1, 1], 4)})
            self.assertEqual(machine.xmm[0], pack([-1, 0, -1, 0], 4),
                             module.__name__)
            _, machine = run(module, "660f72f004",
                             xmm={0: pack([1, 0x10000000, -1, 3], 4)})
            self.assertEqual(machine.xmm[0],
                             pack([16, 0, 0xFFFFFFF0, 48], 4),
                             module.__name__)
            _, machine = run(module, "660f72f020",
                             xmm={0: pack([1, 2, 3, 4], 4)})
            self.assertEqual(machine.xmm[0], 0, module.__name__)
            # Existing psrld still steps.
            _, machine = run(module, "660f72d004",
                             xmm={0: pack([0x80000000, 0x10, 1, 0], 4)})
            self.assertEqual(machine.xmm[0],
                             pack([0x08000000, 1, 0, 0], 4),
                             module.__name__)

    def test_qword_and_byte_shifts(self):
        for module in MODULES:
            _, machine = run(module, "660f73d008",
                             xmm={0: pack([0x8000000000000000, 0x100], 8)})
            self.assertEqual(machine.xmm[0],
                             pack([0x0080000000000000, 1], 8),
                             module.__name__)
            _, machine = run(module, "660f73f008",
                             xmm={0: pack([1, 0xFF00000000000000], 8)})
            self.assertEqual(machine.xmm[0], pack([0x100, 0], 8),
                             module.__name__)
            _, machine = run(module, "660f73f040",
                             xmm={0: pack([1, 2], 8)})
            self.assertEqual(machine.xmm[0], 0, module.__name__)
            value = int.from_bytes(bytes(range(16)), "little")
            _, machine = run(module, "660f73d802", xmm={0: value})
            self.assertEqual(machine.xmm[0], value >> 16, module.__name__)
            _, machine = run(module, "660f73f802", xmm={0: value})
            self.assertEqual(machine.xmm[0],
                             (value << 16) & ((1 << 128) - 1),
                             module.__name__)
            for hex_bytes in ("660f73d810", "660f73f8ff"):
                _, machine = run(module, hex_bytes, xmm={0: value})
                self.assertEqual(machine.xmm[0], 0,
                                 (module.__name__, hex_bytes))


if __name__ == "__main__":
    unittest.main()

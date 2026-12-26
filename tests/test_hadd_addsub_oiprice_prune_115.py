import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import oi_price_gate_115  # noqa: E402
import prune_user_states_115  # noqa: E402

MODULES = (oi_price_gate_115, prune_user_states_115)


def d64(low, high):
    pack = lambda v: struct.unpack("<Q", struct.pack("<d", v))[0]
    return pack(low) | pack(high) << 64


def f32(*lanes):
    return sum(struct.unpack("<I", struct.pack("<f", v))[0] << (32 * i)
               for i, v in enumerate(lanes))


def run(module, hex_bytes, xmm):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    row = module.decode(lambda va, count: data[:count], 0)
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = None
    for reg, value in xmm.items():
        machine.xmm[reg] = value
    machine.step(row)
    return row, machine


class HaddAddsubTests(unittest.TestCase):
    def test_decode_family_and_reject_undefined(self):
        cases = {"660f7cc1": "haddpd", "f20f7cc1": "haddps",
                 "f20f7dc1": "hsubps", "660fd0c1": "addsubpd",
                 "f20fd0c1": "addsubps",
                 "66440f7cc1": "haddpd",   # haddpd xmm8, xmm1 (REX.R)
                 "f2410fd0c1": "addsubps"}  # addsubps xmm0, xmm9 (REX.B)
        for module in MODULES:
            for hex_bytes, op in cases.items():
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                row = module.decode(lambda va, count: data[:count], 0)
                self.assertEqual((row.op, row.width), (op, 16),
                                 (module.__name__, hex_bytes))
            # Bare and F3 forms are not these SSE3 instructions.
            for hex_bytes in ("0f7cc1", "0f7dc1", "0fd0c1",
                              "f30f7cc1", "f30f7dc1", "f30fd0c1"):
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                with self.assertRaises(module.EvidenceError,
                                       msg=(module.__name__, hex_bytes)):
                    module.decode(lambda va, count: data[:count], 0)
            # Neighbouring packed-double subpd still decodes.
            data = bytes.fromhex("660f5cc1") + b"\x00" * 8
            row = module.decode(lambda va, count: data[:count], 0)
            self.assertEqual(row.op, "subpd", module.__name__)

    def test_double_lanes(self):
        for module in MODULES:
            # haddpd: [1.5+2.25, 10+(-4)] from dest then source pairs.
            _, m = run(module, "660f7cc1",
                       {0: d64(1.5, 2.25), 1: d64(10.0, -4.0)})
            self.assertEqual(m.xmm[0], d64(3.75, 6.0), module.__name__)
            # addsubpd: low subtracts, high adds.
            _, m = run(module, "660fd0c1",
                       {0: d64(5.0, 5.0), 1: d64(2.0, 2.0)})
            self.assertEqual(m.xmm[0], d64(3.0, 7.0), module.__name__)

    def test_single_lanes(self):
        for module in MODULES:
            src = {0: f32(1.0, 2.0, 4.0, 8.0), 1: f32(16.0, 32.0, 64.0, 128.0)}
            _, m = run(module, "f20f7cc1", src)
            self.assertEqual(m.xmm[0], f32(3.0, 12.0, 48.0, 192.0),
                             module.__name__)
            _, m = run(module, "f20f7dc1", src)
            self.assertEqual(m.xmm[0], f32(-1.0, -4.0, -16.0, -64.0),
                             module.__name__)
            _, m = run(module, "f20fd0c1", src)
            self.assertEqual(m.xmm[0], f32(-15.0, 34.0, -60.0, 136.0),
                             module.__name__)
            # Lane overflow saturates to signed infinity instead of
            # raising OverflowError from struct.pack("<f", ...).
            big = {0: f32(3.4e38, 3.4e38, -3.4e38, -3.4e38),
                   1: f32(0.0, 0.0, 0.0, 0.0)}
            _, m = run(module, "f20f7cc1", big)
            self.assertEqual(m.xmm[0] & 0xFFFFFFFF, 0x7F800000,
                             module.__name__)
            self.assertEqual((m.xmm[0] >> 32) & 0xFFFFFFFF, 0xFF800000,
                             module.__name__)
            _, m = run(module, "f20fd0c1",
                       {0: f32(3.4e38, 3.4e38, 0.0, 0.0),
                        1: f32(-3.4e38, 3.4e38, 0.0, 0.0)})
            self.assertEqual(m.xmm[0] & 0xFFFFFFFF, 0x7F800000,
                             module.__name__)
            self.assertEqual((m.xmm[0] >> 32) & 0xFFFFFFFF, 0x7F800000,
                             module.__name__)


if __name__ == "__main__":
    unittest.main()

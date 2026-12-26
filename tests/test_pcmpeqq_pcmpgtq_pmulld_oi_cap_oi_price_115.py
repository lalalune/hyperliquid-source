import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import oi_cap_predicate_115  # noqa: E402
import oi_price_gate_115  # noqa: E402

MODULES = (oi_cap_predicate_115, oi_price_gate_115)
MASK64 = (1 << 64) - 1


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


class PcmpeqqPcmpgtqPmulldTests(unittest.TestCase):
    def test_decode_family_and_reject_non_sse41_forms(self):
        cases = {"660f3829c1": "pcmpeqq", "660f3837c1": "pcmpgtq",
                 "660f3840c1": "pmulld",
                 "66440f3829c1": "pcmpeqq",   # pcmpeqq xmm8, xmm1 (REX.R)
                 "66410f3840c1": "pmulld",    # pmulld xmm0, xmm9 (REX.B)
                 "660f382901": "pcmpeqq"}     # pcmpeqq xmm0, [rcx]
        for module in MODULES:
            for hex_bytes, op in cases.items():
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                row = module.decode(lambda va, count: data[:count], 0)
                self.assertEqual((row.op, row.width), (op, 16),
                                 (module.__name__, hex_bytes))
            # Bare and F2/F3 forms are not these SSE4.1 instructions.
            for hex_bytes in ("0f3829c1", "0f3837c1", "0f3840c1",
                              "f20f3829c1", "f30f3840c1",
                              "66f20f3829c1", "66f30f3837c1"):
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                with self.assertRaises(module.EvidenceError,
                                       msg=(module.__name__, hex_bytes)):
                    module.decode(lambda va, count: data[:count], 0)
            # Neighbouring compares still decode: pcmpeqb, pcmpgtd.
            for hex_bytes, op in (("660f74c1", "pcmpeqb"),
                                  ("660f66c1", "pcmpgtd")):
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                row = module.decode(lambda va, count: data[:count], 0)
                self.assertEqual(row.op, op, module.__name__)

    def test_lane_step(self):
        for module in MODULES:
            # pcmpeqq: low qword equal, high qword differs.
            left = (MASK64 << 64) | 5
            right = (1 << 64) | 5
            _, m = run(module, "660f3829c1", {0: left, 1: right})
            self.assertEqual(m.xmm[0], MASK64, module.__name__)
            # pcmpgtq is signed: -1 > -2 in the low lane, while
            # 0x8000... (INT64_MIN) is not greater than 1 above.
            left = (0x8000000000000000 << 64) | MASK64
            right = (1 << 64) | (MASK64 - 1)
            _, m = run(module, "660f3837c1", {0: left, 1: right})
            self.assertEqual(m.xmm[0], MASK64, module.__name__)
            # pmulld keeps the low 32 bits of each dword product,
            # including wrap: 0xFFFFFFFF*2, 0x10000*0x10000 -> 0.
            left = (4 << 96) | (0x10000 << 64) | (3 << 32) | 0xFFFFFFFF
            right = (5 << 96) | (0x10000 << 64) | (7 << 32) | 2
            _, m = run(module, "660f3840c1", {0: left, 1: right})
            self.assertEqual(
                m.xmm[0],
                (20 << 96) | (0 << 64) | (21 << 32) | 0xFFFFFFFE,
                module.__name__)
            # REX.B form reads the source from xmm9.
            _, m = run(module, "66410f3840c1", {0: left, 9: right})
            self.assertEqual(
                m.xmm[0],
                (20 << 96) | (0 << 64) | (21 << 32) | 0xFFFFFFFE,
                module.__name__)


if __name__ == "__main__":
    unittest.main()

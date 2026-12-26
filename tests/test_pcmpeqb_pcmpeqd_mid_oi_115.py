import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import mid_market_order_builder_115  # noqa: E402
import oi_fold_scale_115  # noqa: E402

MODULES = (mid_market_order_builder_115, oi_fold_scale_115)


class FakeMemory:
    def __init__(self, data):
        self.data = data

    def bytes_at(self, address, count):
        return self.data[:count]


def run(module, hex_bytes, xmm=None, regs=None, memory=None):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    row = module.decode(lambda va, count: data[:count], 0)
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = FakeMemory(memory) if memory is not None else None
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    for reg, value in (xmm or {}).items():
        machine.xmm[reg] = value
    machine.step(row)
    return row, machine


class PcmpeqbPcmpeqdTests(unittest.TestCase):
    def test_decode_family(self):
        cases = {
            "660f74c1": "pcmpeqb",   # pcmpeqb xmm0, xmm1
            "660f75c1": "pcmpeqw",   # pre-existing form
            "660f76c1": "pcmpeqd",   # pcmpeqd xmm0, xmm1
            "66440f74c1": "pcmpeqb",  # pcmpeqb xmm8, xmm1 (REX.R)
            "66410f76c1": "pcmpeqd",  # pcmpeqd xmm0, xmm9 (REX.B)
        }
        for module in MODULES:
            for hex_bytes, op in cases.items():
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                row = module.decode(lambda va, count: data[:count], 0)
                self.assertEqual((row.op, row.width), (op, 16),
                                 (module.__name__, hex_bytes))
            # Without 66 these are the MMX forms, not xmm compares.
            for hex_bytes in ("0f74c1", "0f76c1"):
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                with self.assertRaises(module.EvidenceError):
                    module.decode(lambda va, count: data[:count], 0)

    def test_pcmpeqb_lanes(self):
        left = bytes(range(16))
        right = bytes([0, 9, 2, 9, 4, 5, 9, 7, 8, 9, 10, 11, 9, 13, 14, 15])
        expected = int.from_bytes(
            bytes(0xFF if a == b else 0 for a, b in zip(left, right)),
            "little")
        for module in MODULES:
            _, machine = run(
                module, "660f74c1",
                xmm={0: int.from_bytes(left, "little"),
                     1: int.from_bytes(right, "little")})
            self.assertEqual(machine.xmm[0], expected, module.__name__)

    def test_pcmpeqd_lanes_and_memory(self):
        left = sum(lane << (32 * i) for i, lane in enumerate((1, 2, 3, 4)))
        right = sum(lane << (32 * i) for i, lane in enumerate((1, 9, 3, 9)))
        expected = 0xFFFFFFFF | (0xFFFFFFFF << 64)
        for module in MODULES:
            _, machine = run(module, "660f76c1", xmm={0: left, 1: right})
            self.assertEqual(machine.xmm[0], expected, module.__name__)
            # pcmpeqb xmm0, [rcx]: memory source, all lanes equal.
            _, machine = run(module, "660f7401", xmm={0: left},
                             regs={1: 0x1000},
                             memory=left.to_bytes(16, "little"))
            self.assertEqual(machine.xmm[0], (1 << 128) - 1,
                             module.__name__)


if __name__ == "__main__":
    unittest.main()

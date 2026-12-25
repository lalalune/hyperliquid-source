import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import hl_quantities_deploy_dispatch_115  # noqa: E402
import hl_quantities_ring_map_115  # noqa: E402
import hl_storage_owned_home_path_115  # noqa: E402
import mid_market_order_builder_115  # noqa: E402
import node115_consensus_timeout_flow  # noqa: E402

TOOLS = (hl_quantities_deploy_dispatch_115, hl_quantities_ring_map_115, hl_storage_owned_home_path_115, mid_market_order_builder_115, node115_consensus_timeout_flow,)


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def make(tool):
    try:
        return tool.Machine(None)
    except Exception:
        machine = tool.Machine.__new__(tool.Machine)
        machine.regs = [0] * 16
        machine.xmm = [0] * 16
        machine.cf = machine.zf = machine.sf = machine.of = False
        machine.pf = machine.af = False
        machine.unsupported_flags = set()
        machine.steps = 0
        machine.seen = set()
        machine.calls = {}
        machine.real = frozenset()
        machine.slots = {}
        machine.cache = {}
        return machine


class WordShiftDecodeTests(unittest.TestCase):
    def test_word_shifts_decode(self):
        cases = [([0x66, 0x0F, 0x71, 0xD1, 0x04], "psrlw"),
                 ([0x66, 0x0F, 0x71, 0xE1, 0x04], "psraw"),
                 ([0x66, 0x0F, 0x71, 0xF1, 0x04], "psllw")]
        for tool in TOOLS:
            for raw, op in cases:
                with self.subTest(tool=tool.__name__, raw=raw):
                    row = tool.decode(window(raw), 0)
                    self.assertEqual((row.op, row.size, row.a, row.b),
                                     (op, 5, ("x", 1), ("i", 4)))

    def test_invalid_forms_stay_undecodable(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                with self.assertRaises(tool.EvidenceError):
                    tool.decode(window([0x66, 0x0F, 0x71, 0xC1, 0x04]), 0)  # /0
                with self.assertRaises(tool.EvidenceError):
                    tool.decode(window([0x66, 0x0F, 0x71, 0x11, 0x04]), 0)  # memory dest
                with self.assertRaises(tool.EvidenceError):
                    tool.decode(window([0x0F, 0x71, 0xD1, 0x04]), 0)  # MMX form, no 66

    def test_word_shift_step(self):
        lanes = sum(word << (16 * index) for index, word in
                    enumerate((0x8000, 0x00FF, 0x1234, 0xFFFF,
                               0x0001, 0x7FFF, 0xAAAA, 0x5555)))
        expected = {
            "psrlw": sum((word >> 4) << (16 * index) for index, word in
                         enumerate((0x8000, 0x00FF, 0x1234, 0xFFFF,
                                    0x0001, 0x7FFF, 0xAAAA, 0x5555))),
            "psllw": sum(((word << 4) & 0xFFFF) << (16 * index) for index, word in
                         enumerate((0x8000, 0x00FF, 0x1234, 0xFFFF,
                                    0x0001, 0x7FFF, 0xAAAA, 0x5555))),
            "psraw": sum((((word - (1 << 16) if word & 0x8000 else word) >> 4)
                          & 0xFFFF) << (16 * index) for index, word in
                         enumerate((0x8000, 0x00FF, 0x1234, 0xFFFF,
                                    0x0001, 0x7FFF, 0xAAAA, 0x5555))),
        }
        for tool in TOOLS:
            for op, want in expected.items():
                with self.subTest(tool=tool.__name__, op=op):
                    machine = make(tool)
                    machine.xmm[1] = lanes
                    machine.step(tool.Insn(0, 5, op, ("x", 1), ("i", 4), 16))
                    self.assertEqual(machine.xmm[1], want)
            with self.subTest(tool=tool.__name__, op="overshift"):
                machine = make(tool)
                machine.xmm[1] = lanes
                machine.step(tool.Insn(0, 5, "psrlw", ("x", 1), ("i", 16), 16))
                self.assertEqual(machine.xmm[1], 0)
                machine.xmm[1] = lanes
                machine.step(tool.Insn(0, 5, "psraw", ("x", 1), ("i", 20), 16))
                self.assertEqual(machine.xmm[1],
                                 sum((0xFFFF if word & 0x8000 else 0) << (16 * index)
                                     for index, word in
                                     enumerate((0x8000, 0x00FF, 0x1234, 0xFFFF,
                                                0x0001, 0x7FFF, 0xAAAA, 0x5555))))


if __name__ == "__main__":
    unittest.main()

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


class FenceDecodeTests(unittest.TestCase):
    def test_fences_decode(self):
        cases = [([0x0F, 0xAE, 0xE8], "lfence"),
                 ([0x0F, 0xAE, 0xF0], "mfence"),
                 ([0x0F, 0xAE, 0xF8], "sfence")]
        for tool in TOOLS:
            for raw, op in cases:
                with self.subTest(tool=tool.__name__, raw=raw):
                    row = tool.decode(window(raw), 0)
                    self.assertEqual((row.op, row.size), (op, 3))

    def test_other_group15_forms_stay_undecodable(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                with self.assertRaises(tool.EvidenceError):
                    tool.decode(window([0x0F, 0xAE, 0x00]), 0)  # fxsave
                with self.assertRaises(tool.EvidenceError):
                    tool.decode(window([0xF3, 0x0F, 0xAE, 0xF0]), 0)

    def test_fence_step_leaves_state_untouched(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = make(tool)
                machine.regs[tool.RAX] = 0x1234
                machine.step(tool.Insn(0, 3, "mfence"))
                self.assertEqual(machine.regs[tool.RAX], 0x1234)


if __name__ == "__main__":
    unittest.main()

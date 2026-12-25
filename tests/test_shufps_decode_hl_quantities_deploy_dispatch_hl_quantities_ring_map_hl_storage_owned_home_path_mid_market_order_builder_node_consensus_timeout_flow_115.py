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


class Memory:
    def __init__(self):
        self.writes = []

    def write(self, address, width, value):
        self.writes.append((address, width, value))

    def read(self, address, width):
        return 0


def make(tool):
    try:
        machine = tool.Machine(None)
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
    machine.memory = Memory()
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    return machine


class ShufpsDecodeTests(unittest.TestCase):
    def test_shufps_decodes(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                row = tool.decode(window([0x0F, 0xC6, 0xCA, 0x1B]), 0)
                self.assertEqual((row.op, row.size, row.a, row.b, row.width, row.target),
                                 ("shufps", 4, ("x", 1), ("x", 2), 16, 0x1B))

    def test_prefixed_forms_stay_undecodable(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                with self.assertRaises(tool.EvidenceError):
                    tool.decode(window([0xF2, 0x0F, 0xC6, 0xCA, 0x1B]), 0)
                with self.assertRaises(tool.EvidenceError):
                    tool.decode(window([0xF3, 0x0F, 0xC6, 0xCA, 0x1B]), 0)

    def test_shufps_step(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = make(tool)
                machine.xmm[1] = 0xA3A3A3A3_A2A2A2A2_A1A1A1A1_A0A0A0A0
                machine.xmm[2] = 0xB3B3B3B3_B2B2B2B2_B1B1B1B1_B0B0B0B0
                row = tool.decode(window([0x0F, 0xC6, 0xCA, 0x1B]), 0)
                machine.step(row)
                self.assertEqual(machine.xmm[1],
                                 0xB0B0B0B0_B1B1B1B1_A2A2A2A2_A3A3A3A3)


if __name__ == "__main__":
    unittest.main()

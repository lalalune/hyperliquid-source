import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import consensus_block_batch_115  # noqa: E402
import consensus_round_floor_115  # noqa: E402
import consensus_signer_front_115  # noqa: E402
import const_name_flow_115  # noqa: E402
import evm_blake2f_compress115  # noqa: E402

TOOLS = (consensus_block_batch_115, consensus_round_floor_115, consensus_signer_front_115, const_name_flow_115, evm_blake2f_compress115,)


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


class MovhpsStoreDecodeTests(unittest.TestCase):
    def test_movhps_store_decodes(self):
        for tool in TOOLS:
            for raw, size in (([0x0F, 0x17, 0x08], 3), ([0x66, 0x0F, 0x17, 0x08], 4)):
                with self.subTest(tool=tool.__name__, raw=raw):
                    row = tool.decode(window(raw), 0)
                    self.assertEqual((row.op, row.size, row.b, row.width),
                                     ("movhpsout", size, ("x", 1), 8))
                    self.assertEqual(row.a[0], "m")

    def test_invalid_forms_stay_undecodable(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                with self.assertRaises(tool.EvidenceError):
                    tool.decode(window([0x0F, 0x17, 0xC8]), 0)  # register dest
                with self.assertRaises(tool.EvidenceError):
                    tool.decode(window([0xF2, 0x0F, 0x17, 0x08]), 0)
                with self.assertRaises(tool.EvidenceError):
                    tool.decode(window([0xF3, 0x0F, 0x17, 0x08]), 0)

    def test_movhps_store_step(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = make(tool)
                machine.regs[0] = 0x1000
                machine.xmm[1] = 0x1122334455667788_99AABBCCDDEEFF00
                row = tool.decode(window([0x0F, 0x17, 0x08]), 0)
                machine.step(row)
                self.assertEqual(machine.memory.writes,
                                 [(0x1000, 8, 0x1122334455667788)])


if __name__ == "__main__":
    unittest.main()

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


class PsrldDecodeTests(unittest.TestCase):
    def test_psrld_decodes(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                row = tool.decode(window([0x66, 0x0F, 0x72, 0xD1, 0x04]), 0)
                self.assertEqual((row.op, row.size, row.a, row.b, row.width),
                                 ("psrld", 5, ("x", 1), ("i", 4), 16))

    def test_other_forms_stay_undecodable(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                with self.assertRaises(tool.EvidenceError):
                    tool.decode(window([0x0F, 0x72, 0xD1, 0x04]), 0)
                with self.assertRaises(tool.EvidenceError):
                    tool.decode(window([0x66, 0x0F, 0x72, 0x10, 0x04]), 0)
                with self.assertRaises(tool.EvidenceError):
                    tool.decode(window([0x66, 0x0F, 0x72, 0xC1, 0x04]), 0)

    def test_psrld_step(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = make(tool)
                machine.xmm[1] = 0x80000000_FFFFFFFF_12345678_9ABCDEF0
                row = tool.decode(window([0x66, 0x0F, 0x72, 0xD1, 0x04]), 0)
                machine.step(row)
                self.assertEqual(machine.xmm[1],
                                 0x08000000_0FFFFFFF_01234567_09ABCDEF)
                machine.xmm[1] = (1 << 128) - 1
                row = tool.decode(window([0x66, 0x0F, 0x72, 0xD1, 0x20]), 0)
                machine.step(row)
                self.assertEqual(machine.xmm[1], 0)


if __name__ == "__main__":
    unittest.main()

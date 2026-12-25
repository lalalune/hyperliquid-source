import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402

TOOLS = (staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115, transport_hpack_encode_115,)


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


class PinsrwDecodeTests(unittest.TestCase):
    def test_pinsrw_decodes(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                row = tool.decode(window([0x66, 0x0F, 0xC4, 0xC8, 0x03]), 0)
                self.assertEqual((row.op, row.size, row.a, row.b, row.width, row.target),
                                 ("pinsrw", 5, ("x", 1), ("r", 0), 16, 3))
                row = tool.decode(window([0x66, 0x0F, 0xC4, 0x08, 0x05]), 0)
                self.assertEqual((row.op, row.size, row.a, row.target),
                                 ("pinsrw", 5, ("x", 1), 5))
                self.assertEqual(row.b[0], "m")

    def test_mmx_form_stays_undecodable(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                with self.assertRaises(tool.EvidenceError):
                    tool.decode(window([0x0F, 0xC4, 0xC8, 0x03]), 0)

    def test_pinsrw_step(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = make(tool)
                machine.regs[0] = 0xDEADBEEF_CAFEBABE
                machine.xmm[1] = (1 << 128) - 1
                row = tool.decode(window([0x66, 0x0F, 0xC4, 0xC8, 0x03]), 0)
                machine.step(row)
                self.assertEqual(machine.xmm[1],
                                 ((1 << 128) - 1) & ~(0xFFFF << 48) | 0xBABE << 48)


if __name__ == "__main__":
    unittest.main()

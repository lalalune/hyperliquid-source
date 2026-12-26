import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402

MODS = (staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115,)

class FakeMemory:
    def __init__(self):
        self.mem = {}
    def write(self, addr, count, value):
        for i in range(count):
            self.mem[addr + i] = (value >> (8 * i)) & 0xFF
    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0)
                                    for i in range(count)), "little")
    def bytes_at(self, addr, count):
        return bytes(self.mem.get(addr + i, 0) for i in range(count))


def dec(mod, raw):
    data = bytes(raw).ljust(16, b"\x90")
    return mod.decode(lambda va, n: data[va:va + n], 0)


def run(mod, raw, xmm, regs=None, mem=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine


CASES = {"vaesenc": [0x62, 0xF2, 0x6D, 0x08, 0xDC, 0xCB],
         "vaesenclast": [0x62, 0xF2, 0x6D, 0x08, 0xDD, 0xCB],
         "vaesdec": [0x62, 0xF2, 0x6D, 0x08, 0xDE, 0xCB],
         "vaesdeclast": [0x62, 0xF2, 0x6D, 0x08, 0xDF, 0xCB]}
STATE = bytes((i * 17 + 3) & 0xFF for i in range(16))
KEY = bytes((i * 29 + 7) & 0xFF for i in range(16))
EXPECTED = {
    "vaesenc": "ad58f8c2fd629d5c4873fe702e5bed7b",
    "vaesenclast": "7c4ed429db4614d7d2ed169ce97a6414",
    "vaesdec": "2b911b4dc50cd564c942734c9760cf7f",
    "vaesdeclast": "d28459e36d039e882152eb2c3c9c799e"}


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for op, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("x", 1), ("x", 3), 2))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x08, 0xDC, 0x48, 0x01])
                self.assertEqual((row.b[0], row.b[4], row.cc),
                                 ("m", 16, 2))
                for raw in ([0x62, 0xF2, 0x6D, 0x09, 0xDC, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x28, 0xDC, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x18, 0xDC, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x08, 0xDC, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x08, 0xDC, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        state = int.from_bytes(STATE, "little")
        key = int.from_bytes(KEY, "little")
        for mod in MODS:
            for op, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=op):
                    m = run(mod, raw, {2: state, 3: key})
                    self.assertEqual(
                        m.xmm[1].to_bytes(16, "little").hex(),
                        EXPECTED[op])
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0xDC, 0x48, 0x01],
                        {2: state}, {0: 0x1000}, {0x1010: key})
                self.assertEqual(m.xmm[1].to_bytes(16, "little").hex(),
                                 EXPECTED["vaesenc"])


if __name__ == "__main__":
    unittest.main()

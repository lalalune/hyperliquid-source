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


CASES = {
    "movdiri": [0x0F, 0x38, 0xF9, 0x03],
    "movdir64b": [0x66, 0x0F, 0x38, 0xF8, 0x03],
    "enqcmd": [0xF2, 0x0F, 0x38, 0xF8, 0x03],
    "enqcmds": [0xF3, 0x0F, 0x38, 0xF8, 0x03],
    "serialize": [0x0F, 0x01, 0xE8],
}
SRC64 = int.from_bytes(bytes(range(64)), "little")


class DirectStoreTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for op, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.size, len(raw))
            with self.subTest(mod=mod.__name__):
                self.assertEqual(dec(mod, [0x48, 0x0F, 0x38, 0xF9, 0x03]).width, 8)
                self.assertEqual(dec(mod, CASES["movdiri"]).width, 4)
                # Register operands, a prefixed MOVDIRI and a
                # prefix-less 0F38 F8 are not valid forms.
                for raw in ([0x0F, 0x38, 0xF9, 0xC3],
                            [0x66, 0x0F, 0x38, 0xF8, 0xC3],
                            [0x66, 0x0F, 0x38, 0xF9, 0x03],
                            [0x0F, 0x38, 0xF8, 0x03]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # MOVDIRI stores the low 32 bits; REX.W stores 64.
                m = run(mod, CASES["movdiri"], {}, {0: 0xDEADBEEFCAFEBABE, 3: 0x1000})
                self.assertEqual(m.memory.read(0x1000, 8), 0xCAFEBABE)
                m = run(mod, [0x48, 0x0F, 0x38, 0xF9, 0x03], {},
                        {0: 0xDEADBEEFCAFEBABE, 3: 0x1000})
                self.assertEqual(m.memory.read(0x1000, 8), 0xDEADBEEFCAFEBABE)
                # MOVDIR64B copies all 64 source bytes to the
                # aligned destination address held in RAX.
                mem = {0x1000 + 16 * i: (SRC64 >> (128 * i)) & ((1 << 128) - 1)
                       for i in range(4)}
                m = run(mod, CASES["movdir64b"], {}, {0: 0x2000, 3: 0x1000}, mem)
                self.assertEqual(m.memory.read(0x2000, 64), SRC64)
                with self.assertRaises(mod.Halt):
                    run(mod, CASES["movdir64b"], {}, {0: 0x2008, 3: 0x1000}, mem)
                # SERIALIZE changes no register or memory state.
                m = run(mod, CASES["serialize"], {1: 0x1234}, {0: 0x77, 3: 0x1000})
                self.assertEqual((m.regs[0], m.xmm[1]), (0x77, 0x1234))
                # ENQCMD/ENQCMDS halt explicitly: no device model.
                for op in ("enqcmd", "enqcmds"):
                    with self.assertRaises(mod.Halt):
                        run(mod, CASES[op], {}, {0: 0x2000, 3: 0x1000}, mem)


if __name__ == "__main__":
    unittest.main()

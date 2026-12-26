import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import consensus_round_floor_115  # noqa: E402
import consensus_signer_front_115  # noqa: E402
import evm_keccak_ripemd_115  # noqa: E402
import hl_storage_owned_home_path_115  # noqa: E402
import node115_consensus_timeout_flow  # noqa: E402

MODS = (consensus_round_floor_115, consensus_signer_front_115, evm_keccak_ripemd_115, hl_storage_owned_home_path_115, node115_consensus_timeout_flow,)
EXPECTED = {'consensus_round_floor_115': ['endbr32', 'rdsspq', 'rdsspd', 'incsspq', 'incsspd', 'saveprevssp', 'setssbsy', 'clrssbsy', 'wrssq', 'wrssd', 'wrussq', 'wrussd'], 'consensus_signer_front_115': ['endbr32', 'rdsspq', 'rdsspd', 'incsspq', 'incsspd', 'saveprevssp', 'setssbsy', 'clrssbsy', 'wrssq', 'wrssd', 'wrussq', 'wrussd'], 'evm_keccak_ripemd_115': ['endbr32', 'rdsspq', 'rdsspd', 'incsspq', 'incsspd', 'saveprevssp', 'setssbsy', 'clrssbsy', 'wrssq', 'wrssd', 'wrussq', 'wrussd'], 'hl_storage_owned_home_path_115': ['endbr32', 'rdsspq', 'rdsspd', 'incsspq', 'incsspd', 'saveprevssp', 'setssbsy', 'clrssbsy', 'wrssq', 'wrssd', 'wrussq', 'wrussd'], 'node115_consensus_timeout_flow': ['endbr32', 'rdsspq', 'rdsspd', 'incsspq', 'incsspd', 'saveprevssp', 'setssbsy', 'clrssbsy', 'wrssq', 'wrssd', 'wrussq', 'wrussd']}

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


CASES = {
    "endbr32": [0xF3, 0x0F, 0x1E, 0xFB],
    "rdsspq": [0xF3, 0x48, 0x0F, 0x1E, 0xC8],
    "rdsspd": [0xF3, 0x0F, 0x1E, 0xC8],
    "incsspq": [0xF3, 0x48, 0x0F, 0xAE, 0xE8],
    "incsspd": [0xF3, 0x0F, 0xAE, 0xE8],
    "saveprevssp": [0xF3, 0x0F, 0x01, 0xEA],
    "setssbsy": [0xF3, 0x0F, 0x01, 0xE8],
    "clrssbsy": [0xF3, 0x0F, 0xAE, 0x33],
    "wrssq": [0x48, 0x0F, 0x38, 0xF6, 0x03],
    "wrssd": [0x0F, 0x38, 0xF6, 0x03],
    "wrussq": [0x66, 0x48, 0x0F, 0x38, 0xF5, 0x03],
    "wrussd": [0x66, 0x0F, 0x38, 0xF5, 0x03],
}


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for op in EXPECTED[mod.__name__]:
                raw = CASES[op]
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.size, len(raw))
            with self.subTest(mod=mod.__name__):
                # endbr64 was already a nop and stays one.
                self.assertEqual(dec(mod, [0xF3, 0x0F, 0x1E, 0xFA]).op, "nop")
                if "rdsspq" in EXPECTED[mod.__name__]:
                    self.assertEqual(
                        dec(mod, [0xF3, 0x49, 0x0F, 0x1E, 0xC9]).a, ("r", 9))
                if "wrssq" in EXPECTED[mod.__name__]:
                    # Register destination is #UD, not shadow memory.
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, [0x48, 0x0F, 0x38, 0xF6, 0xC3])
                    row = dec(mod, [0x4C, 0x0F, 0x38, 0xF6, 0x18])
                    self.assertEqual((row.op, row.b), ("wrssq", ("r", 11)))
                if "clrssbsy" in EXPECTED[mod.__name__]:
                    # mod=11 F3 0F AE /6 is umonitor, never clrssbsy.
                    try:
                        self.assertNotEqual(
                            dec(mod, [0xF3, 0x0F, 0xAE, 0xF1]).op, "clrssbsy")
                    except mod.EvidenceError:
                        pass
                if "setssbsy" in EXPECTED[mod.__name__]:
                    # Plain 0F 01 E8 is serialize, never setssbsy.
                    try:
                        self.assertNotEqual(
                            dec(mod, [0x0F, 0x01, 0xE8]).op, "setssbsy")
                    except mod.EvidenceError:
                        pass

    def test_execute(self):
        for mod in MODS:
            for op in EXPECTED[mod.__name__]:
                with self.subTest(mod=mod.__name__, op=op):
                    if op == "endbr32":
                        m = run(mod, CASES[op], {1: 0x1234},
                                {0: 0xAA, 1: 0xBB, 3: 0x1000},
                                {0x1000: 0xDEAD})
                        self.assertEqual(m.regs[0], 0xAA)
                        self.assertEqual(m.regs[1], 0xBB)
                        self.assertEqual(m.xmm[1], 0x1234)
                        self.assertFalse(m.cf or m.zf or m.sf or m.of)
                        self.assertEqual(m.memory.read(0x1000, 2), 0xDEAD)
                    else:
                        with self.assertRaises(mod.Halt):
                            run(mod, CASES[op], {}, {3: 0x1000})


if __name__ == "__main__":
    unittest.main()

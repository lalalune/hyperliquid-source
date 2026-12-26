import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import oi_cap_predicate_115  # noqa: E402
import prune_user_states_115  # noqa: E402

MODULES = (oi_cap_predicate_115, prune_user_states_115)
WORDS = (0x1111, 0x2222, 0x3333, 0x4444, 0x5555, 0x6666, 0x7777, 0x8888)
DATA = b"".join(word.to_bytes(2, "little") for word in WORDS)


def decode(module, hex_bytes):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    return module.decode(lambda va, count: data[:count], 0)


def run(module, hex_bytes):
    row = decode(module, hex_bytes)
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0xDEADBEEFCAFEBABE] * 16
    machine.xmm = [0] * 16
    machine.xmm[2] = int.from_bytes(DATA, "little")
    machine.memory = None
    machine.cf = machine.zf = machine.sf = True
    machine.of = machine.pf = False
    machine.step(row)
    return machine


class PextrwTests(unittest.TestCase):
    def test_decode_and_reject_invalid_forms(self):
        for module in MODULES:
            for hex_bytes, size, dest, target in (
                    ("660fc5ca03", 5, ("r", 1), 3),
                    ("66440fc5ca03", 6, ("r", 9), 3),
                    ("66480fc5ca07", 6, ("r", 1), 7)):
                row = decode(module, hex_bytes)
                self.assertEqual((row.op, row.size, row.a, row.b, row.target),
                                 ("pextrw", size, dest, ("x", 2), target))
            # Bare 0F C5 is the unmodelled MMX form; a memory source
            # is not a valid SSE2 PEXTRW encoding.
            for hex_bytes in ("0fc5ca03", "660fc50a03", "f30fc5ca03"):
                with self.assertRaises(module.EvidenceError):
                    decode(module, hex_bytes)
            # Sibling PINSRW still decodes.
            self.assertEqual(decode(module, "660fc4ca03").op, "pinsrw")

    def test_execute_extracts_word_and_zero_extends(self):
        for module in MODULES:
            # Word 3 is 0x4444; the upper destination bits are cleared.
            machine = run(module, "660fc5ca03")
            self.assertEqual(machine.regs[1], 0x4444)
            # REX.W form extracts word 7 into the full 64-bit register.
            machine = run(module, "66480fc5ca07")
            self.assertEqual(machine.regs[1], 0x8888)
            self.assertTrue(machine.cf and machine.zf and machine.sf)
            self.assertFalse(machine.of or machine.pf)


if __name__ == "__main__":
    unittest.main()

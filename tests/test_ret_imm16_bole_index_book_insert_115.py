import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bole_index_writer_115 as bole  # noqa: E402
import book_insert_ring_115 as book  # noqa: E402

VA = 0x1000
MODULES = (bole, book)
RSP = 4


def reader(code):
    blob = bytes.fromhex(code).ljust(64, b"\x90")
    return lambda va, n: blob[va - VA:va - VA + n]


class RetImm16Tests(unittest.TestCase):
    def test_decode_forms(self):
        # Encodings confirmed with gcc/objdump: ret $8=c20800,
        # ret $0=c20000, ret $0x1234=c23412, ret=c3 (sibling).
        for mod in MODULES:
            for code, size, target in (("c20800", 3, 8), ("c20000", 3, 0),
                                       ("c23412", 3, 0x1234),
                                       ("c2ffff", 3, 0xFFFF),
                                       ("48c20800", 4, 8), ("c3", 1, None)):
                row = mod.decode(reader(code), VA)
                self.assertEqual((row.op, row.size, row.target),
                                 ("ret", size, target), code)
            with self.assertRaises(mod.EvidenceError):
                mod.decode(reader("66c20800"), VA)  # 66h form unmodelled

    def test_execute_releases_stack(self):
        for mod in MODULES:
            for code, extra in (("c20800", 8), ("c20000", 0),
                                ("c23412", 0x1234), ("c3", 0)):
                machine = mod.Machine(None)
                top = mod.STACK_TOP - 0x100
                machine.regs[RSP] = top
                machine.memory.write(top, 8, 0xDEAD0000)
                row = mod.decode(reader(code), VA)
                self.assertEqual(machine.step(row), 0xDEAD0000, code)
                self.assertEqual(machine.regs[RSP], top + 8 + extra, code)


if __name__ == "__main__":
    unittest.main()

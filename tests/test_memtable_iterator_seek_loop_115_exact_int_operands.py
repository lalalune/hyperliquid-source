import sys
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
for _name, _attr in (("elf_index", "sections"),
                     ("fde_extents", "eh_frame_records")):
    if _name not in sys.modules:
        _mod = types.ModuleType(_name)
        setattr(_mod, _attr, lambda *a, **k: None)
        sys.modules[_name] = _mod

import memtable_iterator_seek_loop_115 as m


class _I(int):
    def __and__(self, other):
        return 0
    def __or__(self, other):
        return 0
    def __rshift__(self, other):
        return 0


class _B(bytes):
    pass


class ExactIntOperands(unittest.TestCase):
    def test_malformed_refused(self):
        for value in (True, _I(5), "5", 5.0, None):
            with self.assertRaises(ValueError, msg=repr(value)):
                m._i32(value)
            loop = m.MemtableIteratorSeekLoop([], b"target00")
            loop.code = value
            with self.assertRaises(ValueError, msg=repr(value)):
                loop._code_clear()
            with self.assertRaises(ValueError, msg=repr(value)):
                m._le_qword(b"12345678", value)
        for value in ([5], "ab", _B(b"ab"), 5, None):
            with self.assertRaises(ValueError, msg=repr(value)):
                m.parse_length_prefix(value)
            with self.assertRaises(ValueError, msg=repr(value)):
                m._le_qword(value, 0)

    def test_well_formed_preserved(self):
        self.assertEqual(m._i32(0xFFFFFFFF), -1)
        self.assertEqual(m._i32(5), 5)
        self.assertEqual(m.parse_length_prefix(b"\x05abcde"), (5, 1))
        self.assertEqual(m.parse_length_prefix(bytearray(b"\x81\x01")),
                         (129, 2))
        self.assertEqual(m._le_qword(b"\x01\x00\x00\x00\x00\x00\x00\x00", 0), 1)
        loop = m.MemtableIteratorSeekLoop([], b"target00")
        loop.code = 0x100
        self.assertTrue(loop._code_clear())
        loop.code = 1
        self.assertFalse(loop._code_clear())


if __name__ == "__main__":
    unittest.main()

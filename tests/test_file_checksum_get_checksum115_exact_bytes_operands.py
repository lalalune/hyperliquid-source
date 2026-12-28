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

import file_checksum_get_checksum115 as m


class _B(bytes):
    pass


class ExactBytesOperands(unittest.TestCase):
    def test_malformed_refused(self):
        for value in (bytearray(b"ab"), memoryview(b"ab"), _B(b"ab"),
                      [97, 98], "ab", 5, None):
            with self.assertRaises(ValueError, msg=repr(value)):
                m.authenticate(value)
            with self.assertRaises(ValueError, msg=repr(value)):
                m.copy_string(value)
            with self.assertRaises(ValueError, msg=repr(value)):
                m.copy_string_reference(value)
        for value in (True, "3", 3.0, None):
            with self.assertRaises(ValueError, msg=repr(value)):
                m.generate_cases(count=value)
            with self.assertRaises(ValueError, msg=repr(value)):
                m.generate_cases(seed=value)
        with self.assertRaises(ValueError):
            m.run_cases(b"ab")
        with self.assertRaises(ValueError):
            m.case_aggregate([(b"a", "a")])

    def test_well_formed_preserved(self):
        self.assertEqual(m.copy_string(b""), b"")
        self.assertEqual(m.copy_string(b"a"), b"a")
        self.assertEqual(m.copy_string(bytes(range(20))),
                         bytes(range(20)))
        self.assertEqual(m.copy_string_reference(b"ab"), b"ab")
        self.assertEqual(len(m.generate_cases(count=3, seed=1)), 3)
        self.assertEqual(m.run_cases([b"a"]), [(b"a", b"a")])
        self.assertEqual(len(m.case_aggregate([(b"a", b"a")])), 64)


if __name__ == "__main__":
    unittest.main()

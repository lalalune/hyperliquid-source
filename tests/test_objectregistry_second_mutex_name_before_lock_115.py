"""AddLibrary 0x61f8dc0 pushes the name before taking library_mutex_.

The names vector end (+0x20) advances at 0x61f8e44, or inside the grow
call at 0x61f904a; pthread_mutex_lock(+0x98) is called at 0x61f8f09,
and only the libraries push (+0x08) happens before the unlock at
0x61f8f4f.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import objectregistry_second_mutex_115 as m


class NameBeforeLockTests(unittest.TestCase):
    def _registry(self):
        mem = m.Memory()
        reg = m.Registry(mem, 0x1000000)
        reg.ctor()
        return mem, reg

    def test_operation_order(self):
        mem, reg = self._registry()
        start = len(mem.ops)
        reg.add_library("AddLibrary", "encryption", "enc-library")
        self.assertEqual(mem.ops[start:], [
            ("names-append", reg.addr, "encryption"),
            ("lock", reg.addr, m.LIBRARY_MUTEX, "AddLibrary"),
            ("libraries-append", reg.addr, "encryption"),
            ("unlock", reg.addr, m.LIBRARY_MUTEX, "AddLibrary"),
        ])
        self.assertEqual(reg.names, ["encryption"])
        self.assertEqual(reg.libraries, ["enc-library"])

    def test_name_is_already_pushed_when_lock_is_not_acquired(self):
        _mem, reg = self._registry()
        reg.library_mutex.lock("TTL")
        with self.assertRaises(m.MutexError):
            reg.add_library("AddLibrary", "encryption", "enc-library")
        self.assertEqual(reg.names, ["encryption"])
        self.assertEqual(reg.libraries, [])
        self.assertEqual(reg.library_mutex.holder, "TTL")

    def test_empty_name_still_touches_nothing(self):
        mem, reg = self._registry()
        before = list(mem.ops)
        reg.add_library("AddLibrary", "", "unused")
        self.assertEqual(mem.ops, before)
        self.assertEqual(reg.names, [])


if __name__ == "__main__":
    unittest.main()

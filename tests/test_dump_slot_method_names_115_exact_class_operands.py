import sys
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import dump_slot_method_names_115 as m


class _S(str):
    pass


class ExactClassOperands(unittest.TestCase):
    def test_malformed_refused(self):
        for value in ("Nope", _S("LRUCache"), True, None):
            with self.assertRaises(ValueError, msg=repr(value)):
                m.vtable_slot(value, 0)
            with self.assertRaises(ValueError, msg=repr(value)):
                m.get_printable_options(value)
            with self.assertRaises(ValueError, msg=repr(value)):
                m.cache_name(value)
            with self.assertRaises(ValueError, msg=repr(value)):
                m.collector_to_string_for_class(value)

    def test_well_formed_preserved(self):
        self.assertEqual(m.vtable_slot("EnvLogger", 0),
                         m.SLOTS["EnvLogger"][0])
        fn, result = m.get_printable_options("LRUCache")
        self.assertEqual(result, "formatted")
        self.assertEqual(m.cache_name("LRUCache"), "LRUCache")
        self.assertEqual(
            m.collector_to_string_for_class(
                "CompactOnDeletionCollectorFactory")[0],
            "call_slot20")


if __name__ == "__main__":
    unittest.main()

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import tombstone_cache_destruction_115 as m


class _S(str):
    pass


class FlushInfoShape(unittest.TestCase):
    def test_malformed_info_refused(self):
        for info in (None, [], "x",
                     {"strings": "ab"}, {"maps": "xy"},
                     {"strings": ("a",)}, {"maps": {"a": 1}},
                     {"strings": [1]}, {"maps": [_S("a")]},
                     {_S("strings"): ["a"]},
                     {_S("vector_len"): 1}):
            with self.assertRaises(ValueError, msg=repr(info)):
                m.destroy_flush_job_info(info)

    def test_well_formed_preserved(self):
        self.assertEqual(
            m.destroy_flush_job_info(
                {"strings": ["s0"], "maps": ["+0x2d0"],
                 "vector_len": 2, "extra": object()}),
            ["dispose_string:s0", "erase_map:+0x2d0",
             "destroy_vector_element:0", "destroy_vector_element:1",
             "delete_0x340"])
        # Missing-field defaults and qword masking preserved.
        self.assertEqual(m.destroy_flush_job_info({}),
                         ["delete_0x340"])
        self.assertEqual(
            m.destroy_flush_job_info({"vector_len": (1 << 64) + 2}),
            ["destroy_vector_element:0", "destroy_vector_element:1",
             "delete_0x340"])


if __name__ == "__main__":
    unittest.main()

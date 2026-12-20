"""Duplicate-record guards for the object-teardown model."""
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import object_teardown_56f50_115 as subject


def empty():
    return {
        "ptr_1f0": None, "flag_148": False,
        "buf_198": {"begin": False, "end_differs": False, "size": 0},
        "records": [],
        "record_array": {"begin": False, "size": 0},
        "flag_c8": False,
        "buf_118": {"begin": False, "end_differs": False, "size": 0},
        "buf_98": {"begin": False, "size": 0},
        "buf_80": {"begin": False, "size": 0},
        "strvec_68": [],
        "buf_68": {"begin": False, "size": 0},
        "buf_50": {"begin": False, "size": 0},
        "elems_38": [],
        "buf_38": {"begin": False, "size": 0},
        "elems_08": [],
        "buf_08": {"begin": False, "size": 0},
    }


def record():
    return {
        "elem_210": "e", "count_strings": [], "strvec": [],
        "strvec_buf": {"begin": True, "size": 0x30}, "flag_00": False,
        "buf_50": {"begin": False, "end_differs": False, "size": 0},
    }


class DuplicateRecordTests(unittest.TestCase):
    def test_same_record_twice_refused(self):
        obj = empty()
        rec = record()
        obj["records"] = [rec, rec]
        with self.assertRaisesRegex(ValueError, "same record twice"):
            subject.teardown(obj)

    def test_distinct_equal_records_still_tear_down(self):
        obj = empty()
        obj["records"] = [record(), record()]
        ops = subject.teardown(obj)
        frees = [op for op in ops
                 if op[0] == "free" and op[1].endswith("+0x210")]
        self.assertEqual(len(frees), 2)


if __name__ == "__main__":
    unittest.main()

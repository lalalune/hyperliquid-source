"""Tests for the strict-from-bytes-width consolidation in tools/node115_lu_bintableinit_caller_walk_10rsp_locksub_4sites.py.

Slicing never raises: raw[offset:offset + width] on a short buffer
silently yields fewer than width bytes, and int.from_bytes then
returns a plausible smaller value instead of failing on the truncated
field. The tool now routes every width-derivable slice read through
_int_from_bytes_strict with the expected width. The helper is loaded
by AST extraction so the test does not execute the tool's
module-level verifier setup.
"""
import ast
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/node115_lu_bintableinit_caller_walk_10rsp_locksub_4sites.py'


def load_helper():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "_int_from_bytes_strict":
            namespace = {}
            exec(compile(ast.Module(body=[node], type_ignores=[]), str(TOOL), "exec"), namespace)
            return namespace["_int_from_bytes_strict"]
    raise AssertionError("_int_from_bytes_strict helper not found in " + str(TOOL))


class IntFromBytesStrictTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.read = staticmethod(load_helper())

    def test_positive_controls_unchanged(self):
        self.assertEqual(self.read(b"\x01\x02", "big", _expected_width=2), 0x0102)
        self.assertEqual(self.read(b"\x01\x02", "little", _expected_width=2), 0x0201)
        self.assertEqual(self.read(b"\xff", "big", signed=True, _expected_width=1), -1)
        self.assertEqual(self.read(b"\x00\x00", "big", _expected_width=2), 0)
        # A legitimately zero-width field still reads as 0.
        self.assertEqual(self.read(b"", "big", _expected_width=0), 0)
        self.assertEqual(self.read(bytearray(b"\x07"), "big", _expected_width=1), 7)

    def test_truncated_slice_refused(self):
        raw = b"\x01\x02"
        # raw[0:4] is only 2 bytes; int.from_bytes would return 0x0102.
        with self.assertRaises(ValueError):
            self.read(raw[0:4], "big", _expected_width=4)
        with self.assertRaises(ValueError):
            self.read(b"", "little", _expected_width=8)

    def test_overlong_refused(self):
        with self.assertRaises(ValueError):
            self.read(b"\x01\x02\x03", "big", _expected_width=2)

    def test_no_width_delegates(self):
        self.assertEqual(self.read(b"\x01\x02", "big"), 0x0102)

    def test_all_eligible_sites_wrapped(self):
        source = TOOL.read_text(encoding="utf-8")
        self.assertEqual(source.count("_int_from_bytes_strict("), 2)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
import importlib.util
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location(
    "writebatch_ops_115", os.path.join(ROOT, "tools", "writebatch_ops_115.py"))
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)


class ResolveErrorTest(unittest.TestCase):
    def test_resolve_error_copies_subcode(self):
        out, batch, record, path = mod.run_operation(
            "put", mod.Status(),
            mod.CfResolve(code=4, subcode=7, message="bad"),
            b"k", b"v")
        self.assertEqual((out.code, out.subcode, out.message),
                         (4, 7, "bad"))
        self.assertIsNone(batch)

    def test_resolve_message_truncates_at_nul(self):
        out, _, _, _ = mod.run_operation(
            "put", mod.Status(),
            mod.CfResolve(code=4, message="bad\x00tail"),
            b"k", b"v")
        self.assertEqual(out.message, "bad")

    def test_guard_error_unchanged(self):
        out, _, _, _ = mod.run_operation(
            "put", mod.Status(code=4, subcode=3, message="g"),
            mod.CfResolve(), b"k", b"v")
        self.assertEqual((out.code, out.subcode), (4, 3))


class DispatchStatusTest(unittest.TestCase):
    def test_status_dispatch_returned(self):
        out, batch, record, path = mod.run_operation(
            "put", mod.Status(), mod.CfResolve(), b"k", b"v",
            dispatch=lambda *a: mod.Status(code=4, message="no"))
        self.assertEqual(out.code, 4)

    def test_non_status_dispatch_refused(self):
        with self.assertRaises(ValueError):
            mod.run_operation(
                "put", mod.Status(), mod.CfResolve(), b"k", b"v",
                dispatch=lambda *a: 123)


if __name__ == "__main__":
    unittest.main()

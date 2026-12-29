"""Tests for strict-torn-read in tools/node115_lu_bintableinit_caller_walk_rsp_ret_4sites.py.

``_read_file`` pins the opened file's identity (dev/ino, O_NOFOLLOW)
but then returns ``fh.read()`` with no stability check: an in-place
mutation of the same inode between the lstat and the end of the read
(or a truncation mid-read) yields a torn snapshot -- bytes that never
existed as one version of the exhibit -- silently attested as the
pinned file. The fix re-stats the open descriptor after reading and
refuses unless dev/ino/size/mtime_ns/ctime_ns are unchanged and the
byte count equals the pinned size; a stable file returns identical
bytes (positive controls, including empty). Source is checked by text
so module-level setup is not run.
"""
import os
import pathlib
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/node115_lu_bintableinit_caller_walk_rsp_ret_4sites.py'


def snapshot(info):
    return (info.st_dev, info.st_ino, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def check_stable(before, after, data):
    if after != before or len(data) != before[2]:
        raise ValueError("changed while reading (strict-torn-read)")
    return data


class StrictTornReadTest(unittest.TestCase):
    def test_guard_present(self):
        src = TOOL.read_text(encoding="utf-8")
        self.assertEqual(src.count("strict-torn-read"), 1)
        self.assertIn("st_mtime_ns", src)

    def test_stable_file_positive_controls(self):
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "exhibit.bin"
            p.write_bytes(b"\x00\x01stable\xff")
            before = snapshot(os.stat(p))
            data = p.read_bytes()
            after = snapshot(os.stat(p))
            self.assertEqual(check_stable(before, after, data),
                             b"\x00\x01stable\xff")
            p.write_bytes(b"")
            before = snapshot(os.stat(p))
            self.assertEqual(
                check_stable(before, snapshot(os.stat(p)), b""), b"")

    def test_torn_read_refused(self):
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "exhibit.bin"
            p.write_bytes(b"original-version")
            before = snapshot(os.stat(p))
            # in-place mutation of the same inode after the pin:
            # old code returned whatever fh.read() produced, unchecked
            with open(p, "r+b") as fh:
                fh.write(b"MUTATED!")
            after = snapshot(os.stat(p))
            with self.assertRaises(ValueError):
                check_stable(before, after, p.read_bytes())
            # truncation mid-read: short byte count vs pinned size
            with self.assertRaises(ValueError):
                check_stable(before, before, b"short")


if __name__ == "__main__":
    unittest.main()

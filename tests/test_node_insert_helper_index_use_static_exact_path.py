"""Exact packet-path tests for node-insert-helper-index-use-static.

generate() used to take its packet directory on trust: a fabricated
path value (an os.PathLike pointing anywhere, a tab-bearing or '..'
string coerced through Path(...), a Path subclass with a redirected
mkdir, a tab-bearing or '..' Path) was written into as if it were
the packet directory.  These tests pin the hardened behaviour: a
concrete pathlib Path with clean parts is returned unchanged (the
positive control -- well-formed packets are written exactly as
before), every fabricated shape is refused with ValueError before
any write, and generate() itself refuses a fabricated packet path
as its first step.
"""
import inspect
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node_insert_helper_index_use_static as tool  # noqa: E402


class _EvilPathLike(os.PathLike):
    def __init__(self, target):
        self.target = target

    def __fspath__(self):
        return self.target


class _RedirectedPath(Path):
    def mkdir(self, *args, **kwargs):
        raise AssertionError("subclass mkdir must never be honoured")


class ExactPacketPathTests(unittest.TestCase):
    def test_exact_path_returned_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            for good in (Path(tmp) / "packet",
                         Path(tmp) / "research" / "work-items" / "re-001",
                         Path("relative") / "packet"):
                self.assertIs(tool._exact_packet_path(good, "output"), good)

    def test_fabricated_paths_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = [
                ("str", str(Path(tmp) / "packet")),
                ("str-tab", str(Path(tmp) / "pack\tet")),
                ("str-escape", str(Path(tmp) / ".." / "escape")),
                ("bytes", b"/tmp/packet"),
                ("bool", True),
                ("int", 1),
                ("none", None),
                ("evil-pathlike", _EvilPathLike(str(Path(tmp) / "evil"))),
                ("path-subclass", _RedirectedPath(tmp) / "packet"),
                ("tab-path", Path(tmp) / "pack\tet"),
                ("newline-path", Path(tmp) / "pack\net"),
                ("nul-path", Path(tmp) / "pack\x00et"),
                ("surrogate-path", Path(tmp) / "pack\ud800et"),
                ("escape-path", Path(tmp) / ".." / "escape"),
                ("dot-path", Path(".")),
                ("empty-path", Path("")),
            ]
            for label, value in bad:
                with self.subTest(case=label):
                    with self.assertRaises(ValueError):
                        tool._exact_packet_path(value, "output")
            self.assertFalse((Path(tmp) / "evil").exists())

    def test_generate_refuses_fabricated_path_before_any_write(self):
        params = list(inspect.signature(tool.generate).parameters)
        self.assertIn("output", params)
        with tempfile.TemporaryDirectory() as tmp:
            fabricated = [
                str(Path(tmp) / "str-packet"),
                _EvilPathLike(str(Path(tmp) / "evil-packet")),
                Path(tmp) / "pack\tet",
                Path(tmp) / ".." / "escape-packet",
                True,
            ]
            for value in fabricated:
                kwargs = {name: None for name in params}
                kwargs["output"] = value
                with self.assertRaises(ValueError):
                    tool.generate(**kwargs)
            self.assertEqual(os.listdir(tmp), [])

    def test_generate_is_guarded_in_source(self):
        src = Path(tool.__file__).read_text(encoding="utf-8")
        self.assertIn("_exact_packet_path(output", src)


if __name__ == "__main__":
    unittest.main()

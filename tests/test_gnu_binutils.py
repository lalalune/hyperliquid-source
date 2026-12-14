from __future__ import annotations

import importlib.util
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_MODULE_PATH = Path(__file__).resolve().parents[1] / "tools" / "gnu_binutils.py"
_SPEC = importlib.util.spec_from_file_location("gnu_binutils", _MODULE_PATH)
assert _SPEC is not None and _SPEC.loader is not None
_MODULE = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_MODULE)
gnu_tool = _MODULE.gnu_tool


class GnuToolVersionDecodingTests(unittest.TestCase):
    def _tool_with_version_bytes(self, directory: str, version_bytes: bytes) -> Path:
        tool = Path(directory) / "objdump"
        escaped = "".join(f"\\{byte:03o}" for byte in version_bytes)
        tool.write_text(f"#!/bin/sh\nprintf '{escaped}'\n", encoding="ascii")
        tool.chmod(0o755)
        return tool

    def test_non_utf8_version_output_is_not_gnu_binutils(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            self._tool_with_version_bytes(directory, b"\xff\xfe")
            with mock.patch.dict(os.environ, {"PATH": directory}):
                path, reason = gnu_tool("objdump")
        self.assertIsNone(path)
        self.assertIn("GNU binutils", reason)

    def test_gnu_version_with_non_utf8_bytes_is_still_detected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            tool = self._tool_with_version_bytes(
                directory, b"GNU objdump (GNU Binutils) 2.44 \xff\n"
            )
            with mock.patch.dict(os.environ, {"PATH": directory}):
                path, reason = gnu_tool("objdump")
        self.assertEqual(path, str(tool))
        self.assertIn("GNU objdump (GNU Binutils) 2.44", reason)


class GnuToolExactShapeTests(unittest.TestCase):
    def test_inexact_tool_names_refused(self) -> None:
        for name in (True, b"objdump", "", "a/objdump", "./objdump"):
            with self.assertRaises(ValueError):
                gnu_tool(name)
        with self.assertRaises(ValueError):
            _MODULE.requires_gnu()
        with self.assertRaises(ValueError):
            _MODULE.requires_gnu("objdump", True)
        with self.assertRaises(ValueError):
            _MODULE.requires_gnu("objdump", "objdump")

    def test_gnu_substring_alone_is_not_gnu_binutils(self) -> None:
        proc = mock.Mock(returncode=0, stdout="notGNUfake objdump 1.0\n",
                         stderr="")
        with mock.patch.object(_MODULE.shutil, "which",
                               return_value="/usr/bin/objdump"), \
                mock.patch.object(_MODULE.subprocess, "run",
                                  return_value=proc):
            path, reason = gnu_tool("objdump")
        self.assertIsNone(path)
        self.assertIn("not GNU binutils", reason)


if __name__ == "__main__":
    unittest.main()

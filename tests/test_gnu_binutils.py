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


if __name__ == "__main__":
    unittest.main()

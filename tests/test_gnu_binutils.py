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
validated_banner = _MODULE.validated_banner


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


class ValidatedBannerExactTextTests(unittest.TestCase):
    def test_str_subclass_cannot_spell_a_gnu_banner(self) -> None:
        class LyingStr(str):
            def splitlines(self, *args, **kwargs):  # type: ignore[override]
                return ["GNU objdump (GNU Binutils) 2.44"]

        self.assertIsNone(validated_banner("objdump", LyingStr("LLVM objdump 99")))
        self.assertEqual(
            validated_banner("objdump", "GNU objdump (GNU Binutils) 2.44\n"),
            "GNU objdump (GNU Binutils) 2.44",
        )
        self.assertIsNone(validated_banner("objdump", "LLVM objdump 99"))


class ValidatedBannerLineBoundaryTests(unittest.TestCase):
    def test_unicode_separators_cannot_hide_trailing_garbage(self) -> None:
        # splitlines() breaks on these, so garbage glued to the
        # version after one landed on a phantom second line and
        # the banner attested anyway; only \n ends a banner line.
        for separator in ("\x0b", "\x0c", "\x1c", "\x85", "\u2028", "\u2029"):
            self.assertIsNone(
                validated_banner(
                    "objdump",
                    f"GNU objdump (GNU Binutils) 2.44{separator}evil\n",
                ),
                repr(separator),
            )
        # Unicode space padding is not banner padding either.
        self.assertIsNone(
            validated_banner("objdump", "\u00a0GNU objdump (GNU Binutils) 2.44\n")
        )
        self.assertIsNone(
            validated_banner("objdump", "GNU objdump (GNU Binutils) 2.44\u2003\n")
        )

    def test_canonical_banners_still_attest(self) -> None:
        for text in (
            "GNU objdump (GNU Binutils) 2.44\n",
            "\n\nGNU objdump (GNU Binutils for Ubuntu) 2.44\r\nrest\n",
            "\ufffdGNU objdump 2.44.1 \ufffd\n",
            "GNU objdump (GNU Binutils) 2.44\nevil second line\n",
        ):
            self.assertIsNotNone(validated_banner("objdump", text), repr(text))


if __name__ == "__main__":
    unittest.main()

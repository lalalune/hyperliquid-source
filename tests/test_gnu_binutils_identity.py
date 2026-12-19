"""Identity controls for the gnu_binutils reader.

The banner used to be read as a prefix, so garbage glued to the version
("2.44evil", "2.44 extra words") or fused into the parenthetical
("(GNU BinutilsXYZ)") still attested a tool as GNU binutils; a caller
could also pass a path (or bytes) as the tool name and have that exact
file executed and attested under its spelling, a relative PATH entry
returned a cwd-relative path that stopped naming the probed tool after
a chdir, and requires_gnu() with no names degraded into the identity
decorator -- a silent pass where the module promises a skip is never a
pass. Canonical banners are the positive controls throughout.
"""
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
requires_gnu = _MODULE.requires_gnu


def stage(directory: str, name: str, body: str) -> Path:
    tool = Path(directory) / name
    tool.parent.mkdir(parents=True, exist_ok=True)
    tool.write_text(body, encoding="utf-8")
    tool.chmod(0o755)
    return tool


def banner_tool(directory: str, name: str, *lines: str) -> Path:
    body = "#!/bin/sh\n" + "".join(
        "printf '%s\\n' '" + line.replace("'", "'\\''") + "'\n" for line in lines
    )
    return stage(directory, name, body)


class GnuBannerIdentityTests(unittest.TestCase):
    def check(self, line: str, available: bool, name: str = "objdump") -> None:
        with tempfile.TemporaryDirectory() as directory:
            tool = banner_tool(directory, name, line)
            with mock.patch.dict(os.environ, {"PATH": directory}):
                path, reason = gnu_tool(name)
        self.assertEqual(path is not None, available, line)
        if available:
            self.assertEqual(path, str(tool), line)
            self.assertEqual(reason, line)
        else:
            self.assertIn("not GNU binutils", reason, line)

    def test_canonical_banners_are_gnu(self) -> None:
        for name, line in [
            ("objdump", "GNU objdump (GNU Binutils) 2.44"),
            ("readelf", "GNU readelf (GNU Binutils) 2.44"),
            ("objdump", "GNU objdump (GNU Binutils for Ubuntu) 2.42"),
            ("objdump", "GNU objdump (GNU Binutils; openSUSE Leap) 2.41.0"),
            ("objdump", "GNU objdump 2.44"),
            ("objdump", "GNU objdump (GNU Binutils) 2.41.0"),
            ("objdump", "\ufffdGNU objdump (GNU Binutils) 2.44"),
            ("objdump", "GNU objdump (GNU Binutils) 2.44 \ufffd"),
        ]:
            with self.subTest(line=line):
                self.check(line, True, name)

    def test_glued_or_fused_garbage_is_not_gnu(self) -> None:
        for line in [
            "GNU objdump (GNU Binutils) 2.44evil",
            "GNU objdump (GNU Binutils) 2.44.5.6",
            "GNU objdump (GNU Binutils) 2.44 extra words",
            "GNU objdump (GNU Binutils) 2.44 (LLVM)",
            "GNU objdump (GNU BinutilsXYZ) 2.44",
            "GNU objdump (GNU Binutils) 02.044",
            "GNU objdump (GNU Binutils) 2.44-1",
            "GNU readelf (GNU Binutils) 2.44",
            "Not GNU objdump (GNU Binutils) 2.44",
            "GNU objdump (GNU Binutils) banana",
        ]:
            with self.subTest(line=line):
                self.check(line, False)

    def test_blank_first_line_does_not_hide_the_banner(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            banner_tool(directory, "objdump", "", "GNU objdump (GNU Binutils) 2.44")
            with mock.patch.dict(os.environ, {"PATH": directory}):
                path, line = gnu_tool("objdump")
        self.assertIsNotNone(path)
        self.assertEqual(line, "GNU objdump (GNU Binutils) 2.44")


class GnuToolNameIdentityTests(unittest.TestCase):
    def test_only_plain_names_are_looked_up(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            banner_tool(directory, "objdump", "GNU objdump (GNU Binutils) 2.44")
            with mock.patch.dict(os.environ, {"PATH": directory}):
                for bad in ["", "objdump --version", "objdump;id", "../objdump",
                            "./objdump", "objdump\n", "Objdump", b"objdump",
                            None, 123]:
                    with self.subTest(name=bad):
                        path, reason = gnu_tool(bad)
                        self.assertIsNone(path)
                        self.assertIn("not a plain GNU binutils tool name", reason)

    def test_a_path_name_is_never_executed_or_attested(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "ran"
            evil = stage(
                directory, "evil",
                "#!/bin/sh\n"
                f"touch '{marker}'\n"
                f"echo 'GNU {directory}/evil (GNU Binutils) 2.44'\n",
            )
            path, _reason = gnu_tool(str(evil))
            self.assertIsNone(path)
            self.assertFalse(marker.exists())

    def test_relative_path_entry_returns_the_probed_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            tool = banner_tool(directory, "objdump",
                               "GNU objdump (GNU Binutils) 2.44")
            cwd = os.getcwd()
            os.chdir(directory)
            try:
                with mock.patch.dict(os.environ, {"PATH": "."}):
                    path, _line = gnu_tool("objdump")
            finally:
                os.chdir(cwd)
        self.assertEqual(path, str(tool))


class RequiresGnuIdentityTests(unittest.TestCase):
    def test_empty_requirement_skips_never_passes(self) -> None:
        decorator = requires_gnu()
        target = object()
        self.assertIsNot(decorator(target), target)
        self.assertTrue(getattr(decorator(target), "__unittest_skip__", False))

    def test_named_requirement_still_gates_on_the_banner(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            banner_tool(directory, "objdump", "GNU objdump (GNU Binutils) 2.44")
            banner_tool(directory, "readelf", "Apple LLVM version 21.0.0")
            with mock.patch.dict(os.environ, {"PATH": directory}):
                target = object()
                self.assertIs(requires_gnu("objdump")(target), target)
                gated = requires_gnu("objdump", "readelf")(target)
                self.assertTrue(getattr(gated, "__unittest_skip__", False))
                self.assertIn("readelf", getattr(gated, "__unittest_skip_why__", ""))


if __name__ == "__main__":
    unittest.main()

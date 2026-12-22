"""Detect GNU binutils objdump/readelf for optional test cross-checks.

Same approach as RE-014's gnu_objdump(): read `<tool> --version` and require
the canonical ``GNU <tool> (GNU Binutils...) <version>`` banner as its first
non-empty line. LLVM's objdump/readelf (the macOS default) reject the
GNU-only flags these cross-checks use (-M intel, --no-show-raw-insn, -wf,
--debug-dump=frames, -rW). A non-GNU or missing tool makes the cross-check
SKIP with an explicit reason; a skip is never a pass, and the pure-Python
pinned-output, tamper and mutation tests run regardless.
"""
import os
import re
import shutil
import subprocess
import unittest


# One validated identity reader for the whole family: the tool name, the
# banner spelling and the requirement set are read through the same table,
# so a name can never smuggle a path to execute, a banner can never attest
# with trailing garbage glued to the version, and an empty requirement can
# never silently pass. Canonical spellings are the positive controls:
# "GNU objdump (GNU Binutils) 2.44", the distro parenthetical
# "(GNU Binutils for Ubuntu)", the bare "GNU objdump 2.44", a three-part
# version, and leading/trailing U+FFFD from non-UTF-8 localized bytes.
_TOOL_NAME = re.compile(r"[a-z][a-z0-9_-]*")
_VERSION = r"(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*))?"


def _banner_pattern(name):
    # ASCII space/tab only around the banner: \s also matches the
    # Unicode line/space separators (U+2028, U+0085, U+00A0, ...)
    # that no --version line carries as banner padding.
    return (
        rf"\ufffd*[ \t]*GNU {re.escape(name)}"
        rf"(?: \(GNU Binutils(?:[ ;][^)]*)?\))? {_VERSION}"
        rf"(?:[ \t]|\ufffd)*"
    )


def _first_nonempty_line(text):
    # Split on \n only (tolerating a trailing \r): str.splitlines()
    # also breaks on \x0b, \x0c, \x1c-\x1e, U+0085 and U+2028/U+2029,
    # so garbage glued to the version after one of those separators
    # ("2.44\x0bevil") was hidden on a phantom second line and the
    # banner attested anyway.
    for candidate in text.split("\n"):
        line = candidate[:-1] if candidate.endswith("\r") else candidate
        if line.strip(" \t"):
            return line
    return None


def validated_banner(name, text):
    """The canonical GNU banner line for `name` in `--version` output, or None.

    The one banner reader: callers that already hold version output (a
    caller-chosen objdump path, say) validate identity through the same
    grammar instead of trusting its first line.
    """
    # Exact str only, like the tool name: a str subclass can override
    # splitlines() to spell a canonical GNU banner over non-GNU output,
    # attesting a tool whose --version text never said so.
    if _validated_name(name) is None or type(text) is not str:
        return None
    line = _first_nonempty_line(text)
    if line is None or re.fullmatch(_banner_pattern(name), line) is None:
        return None
    return line


def _validated_name(name):
    """The plain tool name to look up, or None if `name` is not one.

    Only an exact str naming a plain program (objdump, readelf, ...) is a
    lookup: a path, a bytes spelling, or a name with separators/spaces
    would make shutil.which execute a caller-chosen file and then attest
    it under that spelling.
    """
    if type(name) is not str or _TOOL_NAME.fullmatch(name) is None:
        return None
    return name


def gnu_tool(name):
    """Return (path, version_line) for GNU `name`, or (None, reason)."""
    if _validated_name(name) is None:
        return None, f"{name!r} is not a plain GNU binutils tool name"
    path = shutil.which(name)
    if not path:
        return None, f"{name} not found on PATH"
    # A relative PATH entry ("." or "") makes which() return a cwd-relative
    # spelling; pin it to the file actually probed so the returned path
    # still names that tool after the caller changes directory.
    path = os.path.abspath(path)
    try:
        proc = subprocess.run([path, "--version"], capture_output=True, text=True, errors="replace",
                              env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"}, timeout=30)
    except (OSError, subprocess.SubprocessError) as exc:
        return None, f"{name} --version failed: {exc}"
    text = (proc.stdout or "") + (proc.stderr or "")
    line = _first_nonempty_line(text) or "(empty --version)"
    # The canonical banner of the named GNU program, read whole: not any
    # line mentioning "GNU" (LLVM's banner, a negation, or the sibling
    # tool answering), and not a banner with garbage glued to the version
    # ("2.44evil", "2.44 extra words") or fused into the parenthetical
    # ("(GNU BinutilsXYZ)"). Leading U+FFFD is a non-UTF-8 localized
    # prefix after decoding; trailing U+FFFD is the same at line end.
    if proc.returncode != 0 or validated_banner(name, text) is None:
        return None, f"{name} is not GNU binutils (got {line!r})"
    return path, line


def gnu_objdump():
    return gnu_tool("objdump")


def gnu_readelf():
    return gnu_tool("readelf")


def requires_gnu(*names):
    """unittest decorator: skip (never pass) unless every named tool is GNU binutils."""
    if not names:
        # An empty requirement attests nothing; a skip is never a pass, so
        # it must not degrade into the identity decorator.
        return unittest.skip(
            "SKIPPED (not a PASS): requires_gnu() named no GNU binutils tool")
    for name in names:
        path, why = gnu_tool(name)
        if path is None:
            return unittest.skip(f"SKIPPED (not a PASS): {why}; this cross-check needs GNU binutils")
    return lambda obj: obj

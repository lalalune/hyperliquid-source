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
def _strip_strict(text, side="both"):
    """strip()/lstrip()/rstrip() refusing exotic whitespace padding.

    Built-in str.strip() with no argument also strips exotic Unicode
    whitespace -- \\v, \\f, \\x1c-\\x1f, \\x85, \\xa0, \\u1680,
    \\u2000-\\u200a, \\u2028, \\u2029, \\u202f, \\u205f and \\u3000
    (bytes.strip() also strips \\v and \\f) -- not only canonical
    space/tab/CR/LF. The evidence/manifest text trimmed in this tool
    is canonical ASCII text, so exotic padding around a record is
    silently eaten and the record is accepted as canonical instead
    of failing. Reject exotic whitespace in the padding being
    stripped; canonical text (and exotic characters in the interior,
    which strip() never touched) behaves exactly as strip() did.
    """
    if isinstance(text, str):
        exotic = ("\v\f\x1c\x1d\x1e\x1f\x85\xa0\u1680"
                  "\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007"
                  "\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000")
        lead = text[:len(text) - len(text.lstrip())]
        tail = text[len(text.rstrip()):]
        padding = (lead if side in ("both", "left") else "") + \
            (tail if side in ("both", "right") else "")
        bad = [ch for ch in padding if ch in exotic]
        if bad:
            raise ValueError(
                "text is padded with exotic whitespace %r; only "
                "canonical space/tab/CR/LF padding is accepted" % bad[0])
        if side == "left":
            return text.lstrip(" \t\r\n")
        if side == "right":
            return text.rstrip(" \t\r\n")
        return text.strip(" \t\r\n")
    if isinstance(text, (bytes, bytearray)):
        raw = bytes(text)
        lead = raw[:len(raw) - len(raw.lstrip())]
        tail = raw[len(raw.rstrip()):]
        padding = (lead if side in ("both", "left") else b"") + \
            (tail if side in ("both", "right") else b"")
        bad = [b for b in padding if b in (0x0B, 0x0C)]
        if bad:
            raise ValueError(
                "bytes are padded with exotic whitespace 0x%02x; only "
                "canonical space/tab/CR/LF padding is accepted" % bad[0])
        if side == "left":
            return raw.lstrip(b" \t\r\n")
        if side == "right":
            return raw.rstrip(b" \t\r\n")
        return raw.strip(b" \t\r\n")
    if side == "left":
        return text.lstrip()
    if side == "right":
        return text.rstrip()
    return text.strip()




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
    return (
        rf"\ufffd*\s*GNU {re.escape(name)}"
        rf"(?: \(GNU Binutils(?:[ ;][^)]*)?\))? {_VERSION}"
        rf"(?:\s|\ufffd)*"
    )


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
    lines = [candidate for candidate in text.splitlines() if _strip_strict(candidate)]
    if not lines or re.fullmatch(_banner_pattern(name), lines[0]) is None:
        return None
    return lines[0]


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
    lines = [candidate for candidate in text.splitlines() if _strip_strict(candidate)]
    line = lines[0] if lines else "(empty --version)"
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

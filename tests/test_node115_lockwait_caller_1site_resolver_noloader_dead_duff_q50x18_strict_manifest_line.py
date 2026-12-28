"""Tests for strict-manifest-line in tools/node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py.

The MANIFEST.sha256 parser split each line on arbitrary
whitespace and stripped every leading ``*`` from the name, so
malformed entries -- a doubled binary marker (``**name``), a
tab or single-space or many-space separator, trailing spaces,
or leading spaces hidden by stripping the whole manifest --
still passed the hash, entry-count and names checks, while a
blank interior line crashed the verifier with a traceback
instead of failing a check. Entries must now be canonical
sha256sum lines (64 lowercase hex, two spaces or space-star,
exact name, no blank lines). Canonical entries parse exactly
as before (positive controls); only malformed lines change.
Source is checked by text so module-level setup is not run.
"""
import hashlib
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py'
FILES = {"README.md": b"readme", "records.json": b"{}"}

def _line(name, sep="  ", prefix="", suffix=""):
    return (prefix + hashlib.sha256(FILES[name]).hexdigest()
            + sep + name + suffix)

def old_ok(man):
    ok = True
    for line in man.strip().splitlines():
        h, name = line.split(None, 1)
        name = name.strip().lstrip("*")
        if hashlib.sha256(FILES[name]).hexdigest() != h:
            ok = False
            break
    names = {l.split(None, 1)[1].strip().lstrip("*")
             for l in man.strip().splitlines()}
    return (ok and names == set(FILES)
            and len(man.strip().splitlines()) == 2)

def _entry(line):
    m = re.fullmatch(r"([0-9a-f]{64}) (?: |\*)(\S(?:.*\S)?)", line)
    if m is None or m.group(2).startswith("*"):
        return None
    return m.group(1), m.group(2)

def new_ok(man):
    ok = True
    for line in man.splitlines():
        entry = _entry(line)
        if entry is None:
            ok = False
            break
        h, name = entry
        if hashlib.sha256(FILES[name]).hexdigest() != h:
            ok = False
            break
    names = {(_entry(l) or (None, l))[1] for l in man.splitlines()}
    return ok and names == set(FILES) and len(man.splitlines()) == 2

class StrictManifestLineTest(unittest.TestCase):
    def test_strict_parser_present(self):
        src = TOOL.read_text(encoding="utf-8")
        self.assertEqual(
            src.count(r"([0-9a-f]{64}) (?: |\*)(\S(?:.*\S)?)"), 1)
        self.assertNotIn('lstrip("*")', src)
        self.assertNotIn("man.strip().splitlines()", src)

    def test_canonical_positive_controls(self):
        good = _line("README.md") + "\n" + _line("records.json", " *") + "\n"
        self.assertTrue(old_ok(good))
        self.assertTrue(new_ok(good))

    def test_malformed_lines_no_longer_pass(self):
        for sep, prefix, suffix in [(" **", "", ""), ("\t", "", ""),
                                    (" ", "", ""), ("     ", "", ""),
                                    ("  ", "  ", ""), ("  ", "", "   ")]:
            man = (_line("README.md", sep, prefix, suffix) + "\n"
                   + _line("records.json") + "\n")
            self.assertTrue(old_ok(man), (sep, prefix, suffix))
            self.assertFalse(new_ok(man), (sep, prefix, suffix))

    def test_blank_line_fails_instead_of_crashing(self):
        man = _line("README.md") + "\n\n" + _line("records.json") + "\n"
        with self.assertRaises(ValueError):
            old_ok(man)
        self.assertFalse(new_ok(man))

if __name__ == "__main__":
    unittest.main()

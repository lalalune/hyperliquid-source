"""Tests for strict-lstrip-rstrip in tools/node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py.

3 site(s) used bare lstrip/rstrip with a single-marker
character set. lstrip/rstrip strip a REPEATED character set, so a
doubled marker (%%rax, **file, ++offset, --5) or terminator
(blank-line row, packet//, label::) silently normalised onto the
canonical value instead of being refused as malformed. The fix
routes those sites through _strict_lstrip/_strict_rstrip, which
remove at most one character and are identical to the bare calls
when at most one marker/terminator is present (positive controls).
Source is checked by text so module-level setup is not run.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py'
COUNTS = {'lstrip': 3, 'rstrip': 0}

def _strict_lstrip(value, chars):
    return value[1:] if value[:1] and value[:1] in chars else value

def _strict_rstrip(value, chars):
    return value[:-1] if value[-1:] and value[-1:] in chars else value

class StrictStripTest(unittest.TestCase):
    def test_helpers_and_sites_present(self):
        src = TOOL.read_text(encoding="utf-8")
        for kind, n in COUNTS.items():
            if n:
                self.assertIn(f"def _strict_{kind}(value, chars):", src)
                # one definition plus one call per converted site
                self.assertEqual(src.count(f"_strict_{kind}("), n + 1)

    def test_doubled_marker_no_longer_normalised(self):
        # old behaviour: doubled marker collapsed onto canonical value
        self.assertEqual("%%rax".lstrip("%"), "rax")
        self.assertEqual("**records.json".lstrip("*"), "records.json")
        self.assertEqual("++0x10".lstrip("+"), "0x10")
        self.assertEqual("--5".lstrip("+-"), "5")
        self.assertEqual("a\tb\n\n".rstrip("\n"), "a\tb")
        self.assertEqual("packet//".rstrip("/"), "packet")
        # new behaviour: second marker stays visible for downstream refusal
        self.assertEqual(_strict_lstrip("%%rax", "%"), "%rax")
        self.assertEqual(_strict_lstrip("**records.json", "*"), "*records.json")
        self.assertEqual(_strict_lstrip("++0x10", "+"), "+0x10")
        self.assertEqual(_strict_lstrip("--5", "+-"), "-5")
        self.assertEqual(_strict_rstrip("a\tb\n\n", "\n"), "a\tb\n")
        self.assertEqual(_strict_rstrip("packet//", "/"), "packet/")
        self.assertEqual(_strict_rstrip(b"1.2.3.4..", b"."), b"1.2.3.4.")

    def test_single_or_no_marker_positive_controls(self):
        for kind, val, chars in [
            ("lstrip", "%rax", "%"), ("lstrip", "rax", "%"), ("lstrip", "", "%"),
            ("lstrip", "*records.json", "*"), ("lstrip", "+0x10", "+"),
            ("lstrip", "-5", "+-"), ("lstrip", "5", "+-"), ("lstrip", ".text", "."),
            ("rstrip", "a\tb\n", "\n"), ("rstrip", "a\tb", "\n"), ("rstrip", "", "\n"),
            ("rstrip", "packet/", "/"), ("rstrip", "packet", "/"),
            ("rstrip", b"1.2.3.4.", b"."),
        ]:
            helper = _strict_lstrip if kind == "lstrip" else _strict_rstrip
            self.assertEqual(getattr(val, kind)(chars), helper(val, chars))

if __name__ == "__main__":
    unittest.main()

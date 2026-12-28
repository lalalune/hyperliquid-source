"""Strict fullmatch tests for node115-lockwait-caller-1site-resolver-noloader-dead-duff-q50x18.

re.match/re.search with a both-ends anchored pattern (^...$) still
matches a string with a trailing newline, because $ matches just
before a final newline -- a validator accepts "abc\n" for ^abc$.
These tests pin the hardened behaviour: no eligible anchored
match/search call remains in the tool (checked via AST, the tool
module is never imported), valid inputs still match with the same
groups (positive control), and the trailing-newline form is refused.
"""
import ast
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py"


def _anchored(pat):
    return (isinstance(pat, str)
            and (pat.startswith("^") or pat.startswith(r"\A"))
            and pat.endswith("$") and not pat.endswith(r"\$")
            and not pat.endswith(r"\Z") and "(?m" not in pat)


def _compiled_names(tree):
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 \
                and isinstance(node.targets[0], ast.Name):
            v = node.value
            if isinstance(v, ast.Call) \
                    and isinstance(v.func, ast.Attribute) \
                    and v.func.attr == "compile" \
                    and isinstance(v.func.value, ast.Name) \
                    and v.func.value.id == "re" and v.args \
                    and isinstance(v.args[0], ast.Constant) \
                    and _anchored(v.args[0].value):
                names.add(node.targets[0].id)
    return names


def eligible_sites(tree):
    compiled = _compiled_names(tree)
    bad = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        f = node.func
        if not isinstance(f, ast.Attribute) \
                or f.attr not in ("match", "search"):
            continue
        if isinstance(f.value, ast.Name) and f.value.id == "re":
            if len(node.args) >= 2 \
                    and isinstance(node.args[0], ast.Constant) \
                    and _anchored(node.args[0].value):
                bad.append(node.lineno)
        elif isinstance(f.value, ast.Name) and f.value.id in compiled:
            bad.append(node.lineno)
        elif isinstance(f.value, ast.Call) \
                and isinstance(f.value.func, ast.Attribute) \
                and f.value.func.attr == "compile" \
                and f.value.args \
                and isinstance(f.value.args[0], ast.Constant) \
                and _anchored(f.value.args[0].value):
            bad.append(node.lineno)
    return bad


class StrictFullmatchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tree = ast.parse(TOOL.read_text(encoding="utf-8"))

    def test_no_eligible_anchored_match_or_search_remains(self):
        self.assertEqual(eligible_sites(self.tree), [])

    def test_valid_inputs_still_match_same_groups(self):
        m = re.fullmatch(r"^([a-z]+)-([0-9]+)$", "abc-123")
        self.assertIsNotNone(m)
        self.assertEqual(m.groups(), ("abc", "123"))
        self.assertIsNotNone(re.fullmatch(r"^abc$", "abc"))
        pat = re.compile(r"^[0-9]+$")
        self.assertIsNotNone(pat.fullmatch("123"))

    def test_trailing_newline_is_refused(self):
        # The anchored match/search form silently accepts it:
        self.assertIsNotNone(re.match(r"^abc$", "abc\n"))
        self.assertIsNotNone(re.search(r"^[0-9]+$", "123\n"))
        self.assertIsNone(re.fullmatch(r"^abc$", "abc\n"))
        self.assertIsNone(re.fullmatch(r"^[0-9]+$", "123\n"))
        pat = re.compile(r"^[a-z]+$")
        self.assertIsNone(pat.fullmatch("abc\n"))
        self.assertIsNone(re.fullmatch(r"^abc$", "xabc"))


if __name__ == "__main__":
    unittest.main()

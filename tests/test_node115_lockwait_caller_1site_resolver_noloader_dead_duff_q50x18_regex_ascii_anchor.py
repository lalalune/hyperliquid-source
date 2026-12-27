"""Regex ASCII/anchor strictness tests for node115-lockwait-caller-1site-resolver-noloader-dead-duff-q50x18.

Str validation regexes for ASCII evidence were compiled without
re.ASCII and anchored with `$`: `$` also matches just before a
trailing newline (so "0x123\\n" passed `^0x[0-9a-f]+$`), `\\d`
matches Arabic-Indic digits, `\\w` matches Unicode letters, and
IGNORECASE `[a-z]` matches the Kelvin sign U+212A. The tool now
anchors with `\\Z` and ORs `re.ASCII` into the flags of every
eligible site. Positive controls: ordinary ASCII evidence behaves
exactly as before.
"""
import ast, re, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py"
FUNCS = {"compile", "match", "fullmatch", "search", "finditer",
          "findall", "sub", "subn", "split"}

def const_str(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = const_str(node.left), const_str(node.right)
        if left is not None and right is not None:
            return left + right
    return None

def scan(pat):
    dollars, has_dw, i, in_class = [], False, 0, False
    while i < len(pat):
        c = pat[i]
        if c == "\\" and i + 1 < len(pat):
            if pat[i + 1] in "dw":
                has_dw = True
            i += 2
            continue
        if c == "[" and not in_class:
            in_class = True
            i += 1
            if i < len(pat) and pat[i] == "^":
                i += 1
            if i < len(pat) and pat[i] == "]":
                i += 1
            continue
        if c == "]" and in_class:
            in_class = False
        elif c == "$" and not in_class:
            dollars.append(i)
        i += 1
    return dollars, has_dw

def re_sites(source):
    tree = ast.parse(source)
    names = {a.asname or "re" for n in ast.walk(tree)
              if isinstance(n, ast.Import) for a in n.names if a.name == "re"}
    sites = []
    for n in ast.walk(tree):
        if not (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)):
            continue
        if n.func.attr not in FUNCS or not n.args:
            continue
        if not (isinstance(n.func.value, ast.Name)
                and n.func.value.id in names):
            continue
        pat = const_str(n.args[0])
        if pat is None:
            continue
        seg = ast.get_source_segment(source, n) or ""
        sites.append((n.func.attr, pat, seg))
    return sites

class RegexAsciiAnchorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = TOOL.read_text(encoding="utf-8")
        cls.sites = re_sites(cls.source)

    def test_no_eligible_bare_sites_remain(self):
        bad = []
        for func, pat, seg in self.sites:
            if "(?#" in pat:
                continue
            inline = set()
            for m in re.finditer(r"\(\?([aiLmsux]+)(?:-[aiLmsux]+)?[:)]", pat):
                inline.update(m.group(1))
            if inline & {"u", "L", "m"}:
                continue
            if re.search(r"\b(MULTILINE|LOCALE|UNICODE)\b", seg):
                continue
            dollars, has_dw = scan(pat)
            has_ascii = "ASCII" in seg or "a" in inline
            ignorecase = "IGNORECASE" in seg or "i" in inline
            anchored = (pat.startswith("^") or pat.startswith("\\A")) and \
                (pat.endswith("$") or pat.endswith("\\Z")
                 or pat.endswith("$)") or pat.endswith("\\Z)"))
            if func in {"search", "finditer", "findall", "sub", "subn",
                         "split"} and not anchored:
                continue
            if dollars and (pat.startswith("^") or pat.startswith("\\A")):
                bad.append((func, pat))
            elif has_dw and not has_ascii:
                bad.append((func, pat))
            elif ignorecase and not has_ascii and re.search(r"[A-Za-z]", pat):
                bad.append((func, pat))
        self.assertEqual(bad, [])

    def test_fixed_patterns_compile_under_ascii(self):
        fixed = [pat for func, pat, seg in self.sites if "ASCII" in seg]
        self.assertTrue(fixed, "expected at least one re.ASCII site")
        for pat in fixed:
            re.compile(pat, re.ASCII)

    def test_trailing_newline_no_longer_passes(self):
        self.assertIsNotNone(re.match(r"^0x[0-9a-f]+$", "0x123\n"))
        self.assertIsNone(re.match(r"^0x[0-9a-f]+\Z", "0x123\n"))
        self.assertIsNotNone(re.match(r"^0x[0-9a-f]+\Z", "0x123"))

    def test_unicode_digit_and_letter_rejected(self):
        arabic_three = "\u0663"
        self.assertIsNotNone(re.fullmatch(r"r\d+", "r" + arabic_three))
        self.assertIsNone(re.fullmatch(r"r\d+", "r" + arabic_three,
                                       flags=re.ASCII))
        self.assertIsNotNone(re.fullmatch(r"\w+", "caf\u00e9"))
        self.assertIsNone(re.fullmatch(r"\w+", "caf\u00e9",
                                       flags=re.ASCII))
        kelvin = "\u212a"
        self.assertIsNotNone(re.fullmatch(r"[a-z]+", "p" + kelvin + "ru",
                                          flags=re.IGNORECASE))
        self.assertIsNone(re.fullmatch(r"[a-z]+", "p" + kelvin + "ru",
                                       flags=re.IGNORECASE | re.ASCII))

    def test_ascii_positive_controls_unchanged(self):
        for pat, text in ((r"^0x[0-9a-f]+\Z", "0x123"),
                          (r"r\d+", "r8"),
                          (r"\w+", "pkru_1"),
                          (r"^\s*([0-9a-f]+):\t(.*)\Z", " 1a:\tmov %rax")):
            self.assertIsNotNone(re.match(pat, text, flags=re.ASCII),
                                 (pat, text))

if __name__ == "__main__":
    unittest.main()

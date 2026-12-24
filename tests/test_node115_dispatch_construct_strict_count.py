import hashlib
import importlib.util
import json
import pathlib
import re
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "node115_dispatch_construct.py"
PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-dispatch-construct")
STRICT_RE = re.compile(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t\S")


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "dispatch_construct", TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class StrictCountTest(unittest.TestCase):
    def setUp(self):
        self.tool = load_tool()
        self.records = json.loads((PACKET / "records.json").read_text())
        self.exhibits = self.records["exhibits"]

    def text(self, name):
        return (PACKET / (name + ".objdump.txt")).read_text()

    def count_text(self, text):
        with tempfile.NamedTemporaryFile(
                "w", suffix=".objdump.txt", delete=False) as f:
            f.write(text)
            path = f.name
        try:
            return self.tool.strict_count(path)
        finally:
            pathlib.Path(path).unlink()

    def test_exhibits_order_and_totals(self):
        self.assertEqual(
            [e["name"] for e in self.exhibits],
            ["resolver_entry", "resolver_append",
             "resolver_numeric_return", "sibling_gate",
             "fde6_sibl_setup", "fde6_loop", "wrapper_resolve_root",
             "helper_gate_invoke", "walk_invoke_gate",
             "helper_resolve_root"])
        self.assertEqual(
            [(name, s, e, n)
             for name, s, e, n in self.tool.EXHIBITS],
            [(e["name"], int(e["range"][0], 16),
              int(e["range"][1], 16), e["strict"])
             for e in self.exhibits])
        total_bytes = 0
        for e in self.exhibits:
            start, end = (int(x, 16) for x in e["range"])
            self.assertEqual(
                len((PACKET / (e["name"] + ".hex")).read_bytes()),
                end - start)
            total_bytes += end - start
        self.assertEqual(total_bytes, 1042)
        census = self.records["census"]
        self.assertEqual(len(census["dispatcher_e8_sites"]), 54)
        self.assertEqual(len(census["sibling_e8_sites"]), 19)
        self.assertEqual(len(census["resolver_e8_sites"]), 3)
        self.assertEqual(len(census["helper_gate_sites"]), 110)
        self.assertEqual(len(census["helper_resolve_sites"]), 55)
        self.assertEqual([c["name"] for c in census["root_children"]],
                         self.tool.ROOT_CHILDREN)

    def test_strict_counts_and_call_census(self):
        expected = [19, 27, 45, 20, 9, 26, 34, 49, 21, 39]
        expected_calls = [1, 1, 2, 1, 1, 4, 1, 2, 0, 2]
        total = 0
        for e, want, want_calls in zip(
                self.exhibits, expected, expected_calls):
            self.assertEqual(e["strict"], want)
            self.assertEqual(
                self.tool.strict_count(
                    str(PACKET / (e["name"] + ".objdump.txt"))),
                want, e["name"])
            calls = [line for line in self.text(e["name"]).splitlines()
                     if STRICT_RE.match(line)
                     and re.search(r"\tcall\b", line)]
            self.assertEqual(len(calls), want_calls, e["name"])
            total += want
        self.assertEqual(total, 289)

    def test_manifest_entries_and_digests(self):
        lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        self.assertEqual(len(lines), 25)
        for line in lines:
            digest, rel = line.split()
            path = (PACKET / rel).resolve() if rel.startswith("../") \
                else PACKET / rel
            self.assertTrue(path.exists(), rel)
            self.assertEqual(
                hashlib.sha256(path.read_bytes()).hexdigest(), digest,
                rel)

    def test_banner_and_continuation_lines_allowed(self):
        text = self.text("helper_gate_invoke")
        self.assertIn("file format elf64-x86-64", text)
        self.assertIn("Disassembly of section .text:", text)
        self.assertIn(" 635df15:\t00 ", text)
        self.assertEqual(self.count_text(text), 49)
        self.assertEqual(self.count_text(""), 0)
        self.assertEqual(
            self.count_text("\n\nDisassembly of section .text:\n"), 0)

    def test_first_exhibit_first_and_last_lines(self):
        lines = [line for line in self.text("resolver_entry").splitlines()
                 if STRICT_RE.match(line)]
        self.assertEqual(len(lines), 19)
        self.assertTrue(lines[0].startswith(" 636e340:\t41 57"))
        self.assertIn("push", lines[0])
        self.assertTrue(lines[-1].startswith(" 636e37a:\t0f 84"))
        self.assertIn("je", lines[-1])

    def test_malformed_call_lines_refused(self):
        text = self.text("resolver_entry")
        bad_lines = [
            " 636e341:\tE8 00 00 00 00\tcall   63f1aa0",
            " 636e341:\tzz zz\tcall   63f1aa0",
            " 636E341:\te8 00 00 00 00\tcall   63f1aa0",
            " 636e341:\t\tcall   63f1aa0",
            " 636e341: e8 00 00 00 00 call   63f1aa0",
        ]
        for bad in bad_lines:
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(
                        ValueError, "malformed objdump exhibit line"):
                    self.count_text(text + bad + "\n")

    def test_duplicate_and_shuffled_lines_refused(self):
        text = self.text("resolver_entry")
        lines = text.splitlines()
        strict = [line for line in lines if STRICT_RE.match(line)]
        with self.assertRaisesRegex(
                ValueError, "not strictly increasing"):
            self.count_text(text + strict[0] + "\n")
        swapped = list(lines)
        idx = [i for i, line in enumerate(lines)
               if STRICT_RE.match(line)]
        swapped[idx[0]], swapped[idx[1]] = swapped[idx[1]], swapped[idx[0]]
        with self.assertRaisesRegex(
                ValueError, "not strictly increasing"):
            self.count_text("\n".join(swapped) + "\n")


if __name__ == "__main__":
    unittest.main()

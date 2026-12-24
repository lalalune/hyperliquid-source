import hashlib
import importlib.util
import json
import pathlib
import re
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "node115_leaf_write_next.py"
PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-leaf-write-next")
STRICT_RE = re.compile(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t\S")


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "leaf_write_next", TOOL)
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
            ["arenas_create_head", "tcache_enabled", "prof_name_core",
             "hooks_backtrace_head", "hooks_profdump_head",
             "hooks_safety", "prof_active", "prof_gdump",
             "prof_interval_head", "tls_helper_core", "fn_eec10",
             "fn_ed870", "opt_prof_dispatch", "opt_prof_true",
             "opt_leak_name", "opt_leak_value", "opt_leak_true"])
        total_bytes = 0
        for e in self.exhibits:
            start, end = (int(x, 16) for x in e["range"])
            self.assertEqual(e["bytes"], end - start)
            self.assertEqual(
                len((PACKET / (e["name"] + ".hex")).read_bytes()),
                end - start)
            total_bytes += end - start
        self.assertEqual(total_bytes, 2283)
        self.assertEqual(self.records["exhibit_totals"],
                         {"bytes": 2283, "strict": 582})
        census = self.records["census"]
        self.assertEqual(len(census["leaves_classified_here"]), 9)
        self.assertEqual(len(census["leaves_classified_before"]), 14)
        self.assertEqual(census["leaves_remaining_unclassified"], 181)
        self.assertTrue(all(
            not v["E8"] and not v["E9"]
            for v in census["leaf_handler_direct_entries"].values()))
        self.assertEqual(len(census["tls_helper_callers"]["E8"]), 5)
        self.assertEqual(census["tls_helper_callers"]["E9"], [])
        self.assertEqual(len(census["fn_eec10_callers"]["E8"]), 4)
        self.assertEqual(len(census["fn_eec10_callers"]["E9"]), 5)
        self.assertEqual(len(census["fn_ed870_callers"]["E8"]), 1)

    def test_strict_counts_and_call_census(self):
        expected = [44, 69, 56, 37, 44, 20, 63, 57, 19, 83, 19, 17,
                    18, 6, 6, 14, 10]
        expected_calls = [2, 4, 1, 2, 2, 1, 3, 3, 0, 4, 0, 2, 2, 1, 1,
                          1, 1]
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
        self.assertEqual(total, 582)

    def test_manifest_entries_and_digests(self):
        lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        self.assertEqual(len(lines), 39)
        for line in lines:
            digest, rel = line.split()
            path = (PACKET / rel).resolve() if rel.startswith("../") \
                else PACKET / rel
            self.assertTrue(path.exists(), rel)
            self.assertEqual(
                hashlib.sha256(path.read_bytes()).hexdigest(), digest,
                rel)

    def test_banner_and_continuation_lines_allowed(self):
        text = self.text("arenas_create_head")
        self.assertIn("file format elf64-x86-64", text)
        self.assertIn("Disassembly of section .text:", text)
        self.assertIn("00000000063a56b0 <", text)
        self.assertIn(" 63a56d6:\t64 48 8b 04 25 28 00 \tmov", text)
        self.assertIn(" 63a56dd:\t00 00 ", text)
        self.assertEqual(self.count_text(text), 44)
        self.assertEqual(self.count_text(""), 0)
        self.assertEqual(
            self.count_text("\n\nDisassembly of section .text:\n"), 0)

    def test_first_exhibit_first_and_last_lines(self):
        lines = [line
                 for line in self.text("arenas_create_head").splitlines()
                 if STRICT_RE.match(line)]
        self.assertEqual(len(lines), 44)
        self.assertTrue(lines[0].startswith(" 63a56b0:\tf3 0f 1e fa"))
        self.assertIn("endbr64", lines[0])
        self.assertTrue(lines[-1].startswith(" 63a5760:\t83 f8 ff"))
        self.assertIn("cmp", lines[-1])

    def test_malformed_and_reordered_lines_refused(self):
        text = self.text("opt_prof_true")
        bad_lines = [
            " 634d08c:\tE8 00 00 00 00\tcall   63f1aa0",
            " 634d08c:\tzz zz\tcall   63f1aa0",
            " 634D08C:\te8 00 00 00 00\tcall   63f1aa0",
            " 634d08c:\t\tcall   63f1aa0",
            " 634d08c: e8 00 00 00 00 call   63f1aa0",
        ]
        for bad in bad_lines:
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(
                        ValueError, "malformed objdump exhibit line"):
                    self.count_text(text + bad + "\n")
        lines = text.splitlines()
        strict = [line for line in lines if STRICT_RE.match(line)]
        with self.assertRaisesRegex(
                ValueError, "not strictly increasing"):
            self.count_text(text + strict[0] + "\n")
        swapped = list(lines)
        idx = [i for i, line in enumerate(lines)
               if STRICT_RE.match(line)]
        swapped[idx[1]], swapped[idx[2]] = swapped[idx[2]], swapped[idx[1]]
        with self.assertRaisesRegex(
                ValueError, "not strictly increasing"):
            self.count_text("\n".join(swapped) + "\n")

    def test_appended_allowance_lines_refused(self):
        text = self.text("tcache_enabled")
        self.assertTrue(text.rstrip().endswith(
            "call   63f0d70 <__stack_chk_fail@plt>"))
        appended = [
            " 636e32e:\te8 00 00 00 00 ",
            "Disassembly of section .text:",
            "000000000636e240 <_ZNKSt5ctypeIcE8do_widenEc@@Base"
            "+0x625e10>:",
            "hl-node:     file format elf64-x86-64",
            "",
        ]
        for bad in appended:
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(
                        ValueError, "malformed objdump exhibit line"):
                    self.count_text(text + bad + "\n")
        lines = self.text("arenas_create_head").splitlines()
        cont_at = next(i for i, line in enumerate(lines)
                       if line.startswith(" 63a56dd:"))
        wrong_addr = list(lines)
        wrong_addr[cont_at] = " 63a56de:\t00 00 "
        with self.assertRaisesRegex(
                ValueError, "malformed objdump exhibit line"):
            self.count_text("\n".join(wrong_addr) + "\n")
        detached = list(lines)
        detached.insert(cont_at + 2, lines[cont_at])
        with self.assertRaisesRegex(
                ValueError, "malformed objdump exhibit line"):
            self.count_text("\n".join(detached) + "\n")


if __name__ == "__main__":
    unittest.main()

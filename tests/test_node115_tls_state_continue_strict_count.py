import hashlib
import importlib.util
import json
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "node115_tls_state_continue.py"
PACKET = ROOT / "research" / "work-items" / "RE-001-node115-lu-tls-state-continue"


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "tls_state_continue", TOOL)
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

    def test_exhibits_order_and_totals(self):
        self.assertEqual(
            [e["name"] for e in self.exhibits],
            ["tls_state_refresh", "list_insert", "list_reset",
             "disable_slow", "enable_slow_head", "interval_read",
             "teardown_gate_head", "destructor_reg", "opt_abort",
             "config_debug", "util_query", "tcache_flush",
             "prof_thread_active_init",
             "thread_active_init_setter_head"])
        self.assertEqual(
            [leaf["leaf"]
             for leaf in self.records["leaves_classified_here"]],
            ["opt/abort", "config/debug",
             "experimental/utilization/query", "tcache/flush",
             "prof/thread_active_init"])
        self.assertEqual(
            self.records["exhibit_totals"],
            {"bytes": 1470, "count": 14, "strict": 367})
        self.assertEqual(
            self.records["leaves_classified_before"]
            + len(self.records["leaves_classified_here"])
            + self.records["leaves_remaining_unclassified"], 204)
        self.assertEqual(
            (self.records["leaves_classified_before"],
             len(self.records["leaves_classified_here"]),
             self.records["leaves_remaining_unclassified"]),
            (23, 5, 176))
        for e in self.exhibits:
            start, end = (int(x, 16)
                          for x in e["range"].split(".."))
            self.assertEqual(e["bytes"], end - start)

    def test_strict_counts_and_call_census(self):
        expected = [24, 43, 14, 7, 43, 25, 8, 3, 36, 34, 36, 20,
                    57, 17]
        expected_calls = [0, 2, 1, 0, 0, 0, 0, 1, 1, 1, 1, 1, 3, 1]
        total = 0
        for e, want, want_calls in zip(
                self.exhibits, expected, expected_calls):
            text = self.text(e["name"])
            self.assertEqual(e["strict"], want)
            self.assertEqual(self.tool.strict_count(text), want)
            calls = [line for line in text.splitlines()
                     if self.tool.STRICT_RE.match(line)
                     and re.search(r"\tcall\b", line)]
            self.assertEqual(len(calls), want_calls, e["name"])
            total += want
        self.assertEqual(total, 367)

    def test_manifest_entries_and_digests(self):
        lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        self.assertEqual(len(lines), 33)
        for line in lines:
            digest, rel = line.split()
            path = (PACKET / rel).resolve() if rel.startswith("../") \
                else PACKET / rel
            if rel == "../../../tests/test_node115_tls_state_continue.py" \
                    and not path.exists():
                continue
            self.assertTrue(path.exists(), rel)
            self.assertEqual(
                hashlib.sha256(path.read_bytes()).hexdigest(), digest,
                rel)

    def test_banner_and_continuation_lines_allowed(self):
        text = self.text("list_insert")
        self.assertIn("file format elf64-x86-64", text)
        self.assertIn("Disassembly of section .text:", text)
        self.assertIn(" 63ef447:\t01 ", text)
        self.assertEqual(self.tool.strict_count(text), 43)
        self.assertEqual(self.tool.strict_count(""), 0)
        self.assertEqual(
            self.tool.strict_count("\n\nDisassembly of section .text:\n"),
            0)

    def test_first_exhibit_first_and_last_lines(self):
        lines = [line for line in self.text("tls_state_refresh").splitlines()
                 if self.tool.STRICT_RE.match(line)]
        self.assertEqual(len(lines), 24)
        self.assertTrue(lines[0].startswith(" 63ef5e0:\tf3 0f 1e fa"))
        self.assertIn("endbr64", lines[0])
        self.assertTrue(lines[-1].startswith(" 63ef63e:\teb d8"))
        self.assertIn("jmp", lines[-1])

    def test_malformed_call_lines_refused(self):
        text = self.text("tls_state_refresh")
        bad_lines = [
            " 63ef5e1:\tE8 00 00 00 00\tcall   63f0d70",
            " 63ef5e1:\tzz zz\tcall   63f0d70",
            " 63ef5e1:\te8 00 00 00 00\tCall   63f0d70",
            "63ef5e1:\te8 00 00 00 00\tcall   63f0d70",
            " 63ef5e1:\tcall   63f0d70",
        ]
        for bad in bad_lines:
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(
                        ValueError, "malformed objdump exhibit line"):
                    self.tool.strict_count(text + bad + "\n")

    def test_duplicate_and_shuffled_lines_refused(self):
        text = self.text("tls_state_refresh")
        lines = text.splitlines()
        strict = [line for line in lines
                  if self.tool.STRICT_RE.match(line)]
        with self.assertRaisesRegex(
                ValueError, "not strictly increasing"):
            self.tool.strict_count(text + strict[0] + "\n")
        swapped = list(lines)
        idx = [i for i, line in enumerate(lines)
               if self.tool.STRICT_RE.match(line)]
        swapped[idx[0]], swapped[idx[1]] = swapped[idx[1]], swapped[idx[0]]
        with self.assertRaisesRegex(
                ValueError, "not strictly increasing"):
            self.tool.strict_count("\n".join(swapped) + "\n")


if __name__ == "__main__":
    unittest.main()

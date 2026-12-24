import hashlib
import importlib.util
import json
import pathlib
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "node115_value_leaves_bin.py"
PACKET = ROOT / "research" / "work-items" / "RE-001-node115-lu-value-leaves-bin"


def load_tool():
    spec = importlib.util.spec_from_file_location("lu_value_leaves_bin", TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class StrictLinesTest(unittest.TestCase):
    def setUp(self):
        self.tool = load_tool()
        self.records = json.loads((PACKET / "records.json").read_text())

    def strict(self, name, text=None):
        if text is None:
            return self.tool.strict_lines(
                str(PACKET / (name + ".objdump.txt")))
        with tempfile.NamedTemporaryFile(
                "w", suffix=".txt", delete=False) as f:
            f.write(text)
            path = f.name
        try:
            return self.tool.strict_lines(path)
        finally:
            pathlib.Path(path).unlink()

    def test_exhibits_order_matches_records(self):
        self.assertEqual(
            [e["name"] for e in self.records["exhibits"]],
            ["opt_prof", "opt_tcache", "config_stats",
             "thread_allocated", "stats_allocated", "bin_init",
             "bin_getcreate", "interval_consume", "gate_ctx68",
             "teardown_slot88", "teardown_slot90", "teardown_stub"])
        self.assertEqual(
            [x["leaf"] for x in self.records["leaves_classified_here"]],
            ["opt/prof", "opt/tcache", "config/stats",
             "thread/allocated", "stats/allocated"])
        self.assertEqual(self.records["exhibit_totals"],
                         {"bytes": 2498, "strict": 652, "windows": 12})
        self.assertEqual(
            (self.records["leaves_classified_before"],
             len(self.records["leaves_classified_here"]),
             self.records["leaves_remaining_unclassified"]),
            (28, 5, 171))
        for e in self.records["exhibits"]:
            start, end = (int(x, 16) for x in e["range"].split(".."))
            self.assertEqual(e["bytes"], end - start)

    def test_strict_counts_calls_and_order(self):
        want_calls = {
            "opt_prof": ["63f0d70"], "opt_tcache": ["63f0d70"],
            "config_stats": ["63f0d70"],
            "thread_allocated": ["63f0d70"],
            "stats_allocated": ["63f17b0", "63f0b70", "63bf680",
                                "63f0d70"],
            "bin_init": ["63f17b0", "63bf680"],
            "bin_getcreate": ["63f17b0", "63f0b70", "63f0b70",
                              "6367450", "6368e40", "63bf5b6",
                              "63f0bf0", "63bf680", "6364430"],
            "interval_consume": ["63ce240", "63ccd30", "63c4bf0"],
            "gate_ctx68": [], "teardown_slot88": ["6364420"],
            "teardown_slot90": ["6364420"], "teardown_stub": [],
        }
        total = 0
        for e in self.records["exhibits"]:
            count = self.strict(e["name"])
            self.assertEqual(count, e["strict"])
            text = (PACKET / (e["name"] + ".objdump.txt")).read_text()
            calls = [l.split()[-2] for l in text.splitlines()
                     if l.split("\t")[-1].split()
                     and l.split("\t")[-1].split()[0] == "call"]
            self.assertEqual(calls, want_calls[e["name"]], e["name"])
            total += count
        self.assertEqual(total, 652)
        self.assertEqual(
            sum(e["bytes"] for e in self.records["exhibits"]), 2498)

    def test_first_exhibit_first_and_last_lines(self):
        lines = (PACKET / "opt_prof.objdump.txt").read_text().splitlines()
        strict = [l for l in lines if self.tool.STRICT_RE.match(l)]
        self.assertEqual(len(strict), 36)
        self.assertEqual(
            strict[0], " 63737c0:\tf3 0f 1e fa          \tendbr64")
        self.assertEqual(
            strict[-1],
            " 6373841:\te8 2a d5 07 00       \tcall   63f0d70 "
            "<__stack_chk_fail@plt>")

    def test_manifest_entries_match(self):
        entries = []
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            entries.append((digest, rel.strip()))
        self.assertEqual(len(entries), 29)
        for digest, rel in entries:
            path = (PACKET / rel).resolve()
            self.assertTrue(path.is_file(), rel)
            self.assertEqual(
                hashlib.sha256(path.read_bytes()).hexdigest(), digest, rel)

    def test_banner_and_continuation_lines_allowed(self):
        text = (PACKET / "opt_prof.objdump.txt").read_text()
        self.assertIn("Disassembly of section .text:", text)
        self.assertIn(" 63737cf:\t00 00 ", text)
        self.assertEqual(self.strict("opt_prof", text), 36)
        extra = "\nartifacts/node/115/hl-node:     file format elf64-x86-64\n"
        self.assertEqual(self.strict("opt_prof", extra + text), 36)

    def test_malformed_lines_refused(self):
        text = (PACKET / "opt_prof.objdump.txt").read_text()
        bogus = [
            " 6373846:\tE8 00 00 00 00\tcall   63f0d70 "
            "<__stack_chk_fail@plt>",
            " 6373846: call 63f0d70",
            " 6373846:\tzz zz\tcall   63f0d70",
            " 6373846:\te8 00 00 00 00\tCall   63f0d70",
            "6373846:\te8 00 00 00 00\tcall   63f0d70",
        ]
        for line in bogus:
            with self.subTest(line=line):
                with self.assertRaises(ValueError):
                    self.strict(
                        "opt_prof",
                        text.rstrip("\n") + "\n" + line + "\n")

    def test_duplicate_and_shuffled_lines_refused(self):
        text = (PACKET / "opt_prof.objdump.txt").read_text()
        lines = [l for l in text.splitlines()
                 if self.tool.STRICT_RE.match(l)]
        with self.assertRaises(ValueError):
            self.strict(
                "opt_prof",
                text.rstrip("\n") + "\n" + lines[-1] + "\n")
        raw = text.splitlines()
        strict_idx = [i for i, l in enumerate(raw) if l in lines]
        raw[strict_idx[0]], raw[strict_idx[1]] = (
            raw[strict_idx[1]], raw[strict_idx[0]])
        with self.assertRaises(ValueError):
            self.strict("opt_prof", "\n".join(raw) + "\n")


if __name__ == "__main__":
    unittest.main()

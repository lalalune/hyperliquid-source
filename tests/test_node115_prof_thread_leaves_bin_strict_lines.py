import hashlib
import importlib.util
import json
import pathlib
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "node115_prof_thread_leaves_bin.py"
PACKET = ROOT / "research" / "work-items" / "RE-001-node115-lu-prof-thread-leaves-bin"


def load_tool():
    spec = importlib.util.spec_from_file_location("prof_thread_leaves_bin", TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class StrictLinesTest(unittest.TestCase):
    def setUp(self):
        self.tool = load_tool()
        self.records = json.loads((PACKET / "records.json").read_text())
        self.exhibits = {e["name"]: e for e in self.records["exhibits"]}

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

    def test_leaves_order_matches_records(self):
        self.assertEqual(
            [e["name"] for e in self.records["exhibits"]],
            ["prof_prefix", "prof_active", "lg_prof_sample",
             "allocatedp", "deallocated", "bin_table_init",
             "bin_remove_head", "bin_remove_tail", "record_init"])
        self.assertEqual(
            [leaf["name"] for leaf in self.records["leaves"]],
            ["opt/prof_prefix", "opt/prof_active", "opt/lg_prof_sample",
             "thread/allocatedp", "thread/deallocated"])
        self.assertEqual(
            self.records["exhibit_totals"],
            {"bytes": 3240, "strict": 801, "windows": 9})
        self.assertEqual(
            self.records["census"]["leaf_arithmetic"], "33 + 5 + 166 = 204")
        for e in self.records["exhibits"]:
            start, end = (int(x, 16) for x in e["range"])
            self.assertEqual(e["bytes"], end - start)

    def test_strict_counts_calls_and_order(self):
        total = 0
        expected_calls = [1, 1, 1, 1, 1, 0, 3, 0, 8]
        for e, want_calls in zip(self.records["exhibits"], expected_calls):
            count = self.strict(e["name"])
            self.assertEqual(count, e["strict"])
            text = (PACKET / (e["name"] + ".objdump.txt")).read_text()
            calls = [l for l in text.splitlines()
                     if l.split("\t")[-1].split()
                     and l.split("\t")[-1].split()[0] == "call"]
            self.assertEqual(len(calls), want_calls, e["name"])
            total += count
        self.assertEqual(total, 801)
        self.assertEqual(
            sum(e["bytes"] for e in self.records["exhibits"]), 3240)

    def test_first_exhibit_first_and_last_lines(self):
        lines = (PACKET / "prof_prefix.objdump.txt").read_text().splitlines()
        strict = [l for l in lines if self.tool.STRICT.match(l)]
        self.assertEqual(len(strict), 146)
        self.assertEqual(
            strict[0], " 6373850:\tf3 0f 1e fa          \tendbr64")
        self.assertEqual(
            strict[-1],
            " 6373a55:\te8 16 d3 07 00       \tcall   63f0d70 "
            "<__stack_chk_fail@plt>")

    def test_manifest_entries_match(self):
        entries = []
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            entries.append((digest, rel.strip()))
        self.assertEqual(len(entries), 23)
        for digest, rel in entries:
            path = (PACKET / rel).resolve()
            self.assertTrue(path.is_file(), rel)
            self.assertEqual(
                hashlib.sha256(path.read_bytes()).hexdigest(), digest, rel)

    def test_banner_and_continuation_lines_allowed(self):
        text = (PACKET / "prof_active.objdump.txt").read_text()
        self.assertIn("Disassembly of section .text:", text)
        self.assertIn(" 6373a6f:\t00 00 ", text)
        self.assertEqual(self.strict("prof_active", text), 36)
        extra = "\nartifacts/node/115/hl-node:     file format elf64-x86-64\n"
        self.assertEqual(self.strict("prof_active", extra + text), 36)

    def test_malformed_lines_refused(self):
        text = (PACKET / "prof_active.objdump.txt").read_text()
        bogus = [
            " 6373ae6:\tE8 00 00 00 00\tcall   63f0d70 "
            "<__stack_chk_fail@plt>",
            " 6373ae6: call 63f0d70",
            " 6373ae6:\tzz zz\tcall   63f0d70",
            " 6373ae6:\te8 00 00 00 00\tCall   63f0d70",
            " 6373ae6:\te8 00 00 00 00 call 63f0d70",
        ]
        for line in bogus:
            with self.subTest(line=line):
                with self.assertRaises(ValueError):
                    self.strict(
                        "prof_active",
                        text.rstrip("\n") + "\n" + line + "\n")

    def test_duplicate_and_shuffled_lines_refused(self):
        text = (PACKET / "prof_active.objdump.txt").read_text()
        lines = [l for l in text.splitlines()
                 if self.tool.STRICT.match(l)]
        with self.assertRaises(ValueError):
            self.strict(
                "prof_active",
                text.rstrip("\n") + "\n" + lines[-1] + "\n")
        raw = text.splitlines()
        strict_idx = [i for i, l in enumerate(raw) if l in lines]
        raw[strict_idx[0]], raw[strict_idx[1]] = (
            raw[strict_idx[1]], raw[strict_idx[0]])
        with self.assertRaises(ValueError):
            self.strict("prof_active", "\n".join(raw) + "\n")


if __name__ == "__main__":
    unittest.main()

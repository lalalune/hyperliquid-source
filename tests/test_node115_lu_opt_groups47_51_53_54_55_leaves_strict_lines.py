import hashlib
import importlib.util
import json
import pathlib
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "node115_lu_opt_groups47_51_53_54_55_leaves.py"
PACKET = ROOT / "research" / "work-items" / "RE-001-node115-lu-opt-groups47-51-53-54-55-leaves"


def load_tool():
    spec = importlib.util.spec_from_file_location("lu_opt_groups47_51_53_54_55", TOOL)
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
                str(PACKET / self.exhibits[name]["objdump"]))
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
            ["lg_extent_max_active_fit", "prof_thread_active_init",
             "lg_prof_interval", "prof_gdump", "prof_final"])
        self.assertEqual(
            [leaf["leaf"] for leaf in self.records["leaves"]],
            ["opt/lg_extent_max_active_fit", "opt/prof_thread_active_init",
             "opt/lg_prof_interval", "opt/prof_gdump", "opt/prof_final"])
        self.assertEqual(
            [leaf["shape"] for leaf in self.records["leaves"]],
            ["u64", "byte", "u64", "byte", "byte"])
        self.assertEqual(
            [c["group"] for c in
             self.records["cited"]["skipped_already_claimed"]],
            [48, 49, 50, 52])
        for e in self.records["exhibits"]:
            start, end = (int(x, 16) for x in e["range"].split(".."))
            self.assertEqual((e["start"], e["end"]), (start, end))
            self.assertEqual(e["size"], end - start)

    def test_strict_counts_calls_and_order(self):
        total = 0
        for e in self.records["exhibits"]:
            count = self.strict(e["name"])
            self.assertEqual(count, e["strict_instructions"])
            text = (PACKET / e["objdump"]).read_text()
            calls = [l for l in text.splitlines()
                     if l.split("\t")[-1].split()
                     and l.split("\t")[-1].split()[0] == "call"]
            self.assertEqual(len(calls), 1)
            self.assertIn("63f0d70", calls[0])
            total += count
        self.assertEqual(total, 402)
        self.assertEqual(
            sum(e["size"] for e in self.records["exhibits"]), 1472)

    def test_first_exhibit_first_and_last_lines(self):
        lines = (PACKET / "lg_extent_max_active_fit.objdump.txt").read_text().splitlines()
        strict = [l for l in lines if self.tool.STRICT_RE.match(l)]
        self.assertEqual(len(strict), 147)
        self.assertEqual(
            strict[0], " 63735a0:\tf3 0f 1e fa          \tendbr64")
        self.assertEqual(
            strict[-1],
            " 63737b2:\te8 b9 d5 07 00       \tcall   63f0d70 "
            "<__stack_chk_fail@plt>")

    def test_manifest_entries_match(self):
        entries = []
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            entries.append((digest, rel.strip()))
        self.assertEqual(len(entries), 15)
        for digest, rel in entries:
            path = (PACKET / rel).resolve()
            self.assertTrue(path.is_file(), rel)
            self.assertEqual(
                hashlib.sha256(path.read_bytes()).hexdigest(), digest, rel)

    def test_banner_and_continuation_lines_allowed(self):
        text = (PACKET / "lg_extent_max_active_fit.objdump.txt").read_text()
        self.assertIn("Disassembly of section .text:", text)
        self.assertIn(" 63735af:\t00 00 ", text)
        self.assertEqual(self.strict("lg_extent_max_active_fit", text), 147)
        extra = "\nartifacts/node/115/hl-node:     file format elf64-x86-64\n"
        self.assertEqual(
            self.strict("lg_extent_max_active_fit", extra + text), 147)

    def test_malformed_lines_refused(self):
        text = (PACKET / "lg_extent_max_active_fit.objdump.txt").read_text()
        bogus = [
            " 63737b7:\tE8 00 00 00 00\tcall   63f0d70 "
            "<__stack_chk_fail@plt>",
            " 63737b7: call 63f0d70",
            " 63737b7:\tzz zz\tcall   63f0d70",
            " 63737b7:\te8 00 00 00 00\tCall   63f0d70",
            " 63737b7:\te8 00 00 00 00 call 63f0d70",
        ]
        for line in bogus:
            with self.subTest(line=line):
                with self.assertRaises(ValueError):
                    self.strict(
                        "lg_extent_max_active_fit",
                        text.rstrip("\n") + "\n" + line + "\n")

    def test_duplicate_and_shuffled_lines_refused(self):
        text = (PACKET / "lg_extent_max_active_fit.objdump.txt").read_text()
        lines = [l for l in text.splitlines()
                 if self.tool.STRICT_RE.match(l)]
        with self.assertRaises(ValueError):
            self.strict(
                "lg_extent_max_active_fit",
                text.rstrip("\n") + "\n" + lines[-1] + "\n")
        raw = text.splitlines()
        strict_idx = [i for i, l in enumerate(raw) if l in lines]
        raw[strict_idx[0]], raw[strict_idx[1]] = (
            raw[strict_idx[1]], raw[strict_idx[0]])
        with self.assertRaises(ValueError):
            self.strict("lg_extent_max_active_fit", "\n".join(raw) + "\n")


if __name__ == "__main__":
    unittest.main()

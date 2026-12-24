import hashlib
import importlib.util
import json
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "node115_lu_opt_hpa_leaves_bin_tails.py"
PACKET = ROOT / "research" / "work-items" / "RE-001-node115-lu-opt-hpa-leaves-bin-tails"


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "lu_opt_hpa_leaves_bin_tails", TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class StrictCountTest(unittest.TestCase):
    def setUp(self):
        self.tool = load_tool()
        self.records = json.loads((PACKET / "records.json").read_text())
        self.exhibits = {e["name"]: e for e in self.records["exhibits"]}

    def strict(self, name, text=None):
        if text is None:
            text = (PACKET / self.exhibits[name]["objdump"]).read_text()
        return self.tool.strict_count(text.splitlines())

    def test_leaves_order_matches_records(self):
        self.assertEqual(
            [e["name"] for e in self.records["exhibits"]],
            ["opt_hpa_slab_max_alloc", "opt_hpa_hugification_threshold",
             "opt_hpa_hugify_delay_ms", "opt_hpa_min_purge_interval_ms",
             "opt_hpa_dirty_mult", "bin_setup_52fc0_tail",
             "bin_setup_e91c0_tail", "bin_alloc_65150_remainder"])
        self.assertEqual(
            [leaf["leaf"] for leaf in self.records["leaves"]],
            ["opt/hpa_slab_max_alloc", "opt/hpa_hugification_threshold",
             "opt/hpa_hugify_delay_ms", "opt/hpa_min_purge_interval_ms",
             "opt/hpa_dirty_mult"])
        self.assertEqual(
            [leaf["opt_children_group"]
             for leaf in self.records["leaves"]],
            [6, 7, 8, 9, 10])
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
                     and l.split("\t")[-1].split()[0] == "call"
                     and "63f0d70" in l]
            self.assertEqual(len(calls), 1)
            total += count
        self.assertEqual(total, 1384)
        self.assertEqual(
            sum(e["size"] for e in self.records["exhibits"]), 5460)

    def test_first_exhibit_first_and_last_lines(self):
        lines = (PACKET / "opt_hpa_slab_max_alloc.objdump.txt") \
            .read_text().splitlines()
        strict = [l for l in lines if self.tool.STRICT_RE.match(l)]
        self.assertEqual(len(strict), 147)
        self.assertEqual(
            strict[0], " 636f7c0:\tf3 0f 1e fa          \tendbr64")
        self.assertEqual(
            strict[-1],
            " 636f9d2:\te8 99 13 08 00       \tcall   63f0d70 "
            "<__stack_chk_fail@plt>")

    def test_manifest_entries_match(self):
        entries = []
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            entries.append((digest, rel.strip()))
        self.assertEqual(len(entries), 21)
        for digest, rel in entries:
            path = (PACKET / rel).resolve()
            self.assertTrue(path.is_file(), rel)
            self.assertEqual(
                hashlib.sha256(path.read_bytes()).hexdigest(), digest, rel)

    def test_banner_and_continuation_lines_allowed(self):
        text = (PACKET / "opt_hpa_slab_max_alloc.objdump.txt").read_text()
        self.assertIn("Disassembly of section .text:", text)
        self.assertIn(" 636f7cf:\t00 00 ", text)
        self.assertEqual(self.strict("opt_hpa_slab_max_alloc", text), 147)
        extra = "\nartifacts/node/115/hl-node:     file format elf64-x86-64\n"
        self.assertEqual(
            self.strict("opt_hpa_slab_max_alloc", extra + text), 147)

    def test_malformed_lines_refused(self):
        text = (PACKET / "opt_hpa_slab_max_alloc.objdump.txt").read_text()
        bogus = [
            " 636f9d7:\tE8 00 00 00 00\tcall   63f0d70 "
            "<__stack_chk_fail@plt>",
            " 636f9d7: call 63f0d70",
            " 636f9d7:\tzz zz\tcall   63f0d70",
            " 636f9d7:\te8 00 00 00 00\tCall   63f0d70",
            " 636f9d7:\te8 00 00 00 00 call 63f0d70",
        ]
        for line in bogus:
            with self.subTest(line=line):
                with self.assertRaises(ValueError):
                    self.strict(
                        "opt_hpa_slab_max_alloc",
                        text.rstrip("\n") + "\n" + line + "\n")

    def test_duplicate_and_shuffled_lines_refused(self):
        text = (PACKET / "opt_hpa_slab_max_alloc.objdump.txt").read_text()
        lines = [l for l in text.splitlines()
                 if self.tool.STRICT_RE.match(l)]
        with self.assertRaises(ValueError):
            self.strict(
                "opt_hpa_slab_max_alloc",
                text.rstrip("\n") + "\n" + lines[-1] + "\n")
        raw = text.splitlines()
        strict_idx = [i for i, l in enumerate(raw) if l in lines]
        raw[strict_idx[0]], raw[strict_idx[1]] = (
            raw[strict_idx[1]], raw[strict_idx[0]])
        with self.assertRaises(ValueError):
            self.strict("opt_hpa_slab_max_alloc", "\n".join(raw) + "\n")


if __name__ == "__main__":
    unittest.main()

import hashlib
import importlib.util
import json
import pathlib
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "node115_lu_opt_groups21_25_leaves.py"
PACKET = ROOT / "research" / "work-items" / "RE-001-node115-lu-opt-groups21-25-leaves"


def load_tool():
    spec = importlib.util.spec_from_file_location("lu_opt_groups21_25", TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class StrictLinesTest(unittest.TestCase):
    def setUp(self):
        self.tool = load_tool()
        self.records = json.loads((PACKET / "records.json").read_text())
        self.exhibits = {e["name"]: e for e in self.records["exhibits"]}

    def strict(self, name, text=None):
        leaf = [x for x in self.tool.LEAVES if x[0] == name][0]
        if text is None:
            text = (PACKET / self.exhibits[name]["objdump"]).read_text()
        self.tool.run = lambda cmd: types.SimpleNamespace(
            returncode=0, stdout=text)
        return self.tool.strict_lines(leaf[3], leaf[4])

    def test_leaves_order_matches_records(self):
        self.assertEqual(
            [x[0] for x in self.tool.LEAVES],
            ["oversize_threshold", "mutex_max_spin", "background_thread",
             "max_background_threads", "dirty_decay_ms"])
        self.assertEqual([x[2] for x in self.tool.LEAVES], [21, 22, 23, 24, 25])
        self.assertEqual(
            [e["name"] for e in self.records["exhibits"]],
            [x[0] for x in self.tool.LEAVES])
        for leaf in self.tool.LEAVES:
            ex = self.exhibits[leaf[0]]
            self.assertEqual((ex["start"], ex["end"]), (leaf[3], leaf[4]))
            self.assertEqual(ex["size"], leaf[4] - leaf[3])

    def test_strict_counts_calls_and_order(self):
        total = 0
        for leaf in self.tool.LEAVES:
            lines = self.strict(leaf[0])
            ex = self.exhibits[leaf[0]]
            self.assertEqual(len(lines), ex["strict_instructions"])
            addrs = [int(l.split(":", 1)[0], 16) for l in lines]
            self.assertEqual(addrs, sorted(set(addrs)))
            self.assertEqual(addrs[0], leaf[3])
            self.assertTrue(all(leaf[3] <= a < leaf[4] for a in addrs))
            calls = [l for l in lines
                     if l.split("\t")[-1].split()[0] == "call"]
            self.assertEqual(len(calls), 1)
            self.assertIn("63f0d70", calls[0])
            total += len(lines)
        self.assertEqual(total, 624)
        self.assertEqual(total, self.records["total_strict_instructions"])
        self.assertEqual(self.records["total_claimed_bytes"], 2274)
        self.assertEqual(
            sum(e["size"] for e in self.records["exhibits"]), 2274)

    def test_background_thread_first_and_last_lines(self):
        lines = self.strict("background_thread")
        self.assertEqual(len(lines), 36)
        self.assertEqual(
            lines[0], " 6371150:\tf3 0f 1e fa          \tendbr64")
        self.assertEqual(
            lines[-1],
            " 63711d1:\te8 9a fb 07 00       \tcall   63f0d70 "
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
        text = (PACKET / "background_thread.objdump.txt").read_text()
        self.assertIn("file format elf64-x86-64", text)
        self.assertIn("Disassembly of section .text:", text)
        self.assertIn(" 637115f:\t00 00 ", text)
        self.assertEqual(len(self.strict("background_thread", text)), 36)
        extra = "\nartifacts/node/115/hl-node:     file format elf64-x86-64\n"
        self.assertEqual(
            len(self.strict("background_thread", extra + text)), 36)

    def test_malformed_lines_refused(self):
        text = (PACKET / "background_thread.objdump.txt").read_text()
        bogus = [
            " 63711d6:\tE8 00 00 00 00\tcall   63f0d70 "
            "<__stack_chk_fail@plt>",
            " 63711d6: call 63f0d70",
            " 63711d6:\tzz zz\tcall   63f0d70",
            " 63711d6:\te8 00 00 00 00\tcall   63f0d70",
            " 63711d6:\te8 00 00 00 00\tCall   63f0d70",
        ]
        for line in bogus:
            with self.subTest(line=line):
                with self.assertRaises(ValueError):
                    self.strict(
                        "background_thread",
                        text.rstrip("\n") + "\n" + line + "\n")

    def test_duplicate_and_shuffled_lines_refused(self):
        text = (PACKET / "background_thread.objdump.txt").read_text()
        lines = self.strict("background_thread")
        with self.assertRaises(ValueError):
            self.strict(
                "background_thread",
                text.rstrip("\n") + "\n" + lines[-1] + "\n")
        raw = text.splitlines()
        strict_idx = [i for i, l in enumerate(raw) if l in lines]
        raw[strict_idx[0]], raw[strict_idx[1]] = (
            raw[strict_idx[1]], raw[strict_idx[0]])
        with self.assertRaises(ValueError):
            self.strict("background_thread", "\n".join(raw) + "\n")


if __name__ == "__main__":
    unittest.main()

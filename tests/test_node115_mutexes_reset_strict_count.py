import hashlib
import importlib.util
import json
import pathlib
import re
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "node115_mutexes_reset.py"
PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-mutexes-reset")
STRICT_PAT = re.compile(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t\S")


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "mutexes_reset", TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class StrictCountTest(unittest.TestCase):
    def setUp(self):
        self.tool = load_tool()
        self.records = json.loads((PACKET / "records.json").read_text())
        self.text = (PACKET / "dispatcher.objdump.txt").read_text()

    def count_text(self, text):
        with tempfile.NamedTemporaryFile(
                "w", suffix=".txt", delete=False) as f:
            f.write(text)
            path = f.name
        try:
            return self.tool.strict_count(path)
        finally:
            pathlib.Path(path).unlink()

    def test_dispatcher_count_first_last_and_calls(self):
        self.assertEqual(self.tool.EXPECT_STRICT, 232)
        self.assertEqual(
            self.tool.strict_count(
                str(PACKET / "dispatcher.objdump.txt")), 232)
        self.assertEqual(self.records["dispatcher"]
                         ["strict_instructions"], 232)
        self.assertEqual(self.records["exhibits"]["dispatcher"],
                         {"bytes": 970,
                          "range": ["0x63a8ff0", "0x63a93ba"],
                          "shows": self.records["exhibits"]
                          ["dispatcher"]["shows"], "strict": 232})
        strict = [line for line in self.text.splitlines()
                  if STRICT_PAT.match(line)]
        self.assertEqual(len(strict), 232)
        self.assertEqual(
            strict[0], " 63a8ff0:\tf3 0f 1e fa          \tendbr64")
        self.assertEqual(
            strict[-1],
            " 63a93b5:\te8 b6 79 04 00       \tcall   "
            "63f0d70 <__stack_chk_fail@plt>")
        calls = [line for line in strict
                 if line.split("\t")[-1].split()[0] == "call"]
        self.assertEqual(len(calls), 10)
        cont = [line for line in self.text.splitlines()
                if re.match(r"^\s*[0-9a-f]+:\t(?:[0-9a-f]{2} )+\s*$",
                            line)]
        self.assertEqual(len(cont), 8)
        self.assertEqual(
            len((PACKET / "dispatcher.hex").read_bytes()), 970)

    def test_exhibits_nodes_and_tree_path(self):
        exhibits = self.records["exhibits"]
        self.assertEqual(
            sorted(exhibits),
            ["dispatcher", "node_mutexes", "node_reset",
             "node_root", "node_stats"])
        for name in ("node_root", "node_stats", "node_mutexes",
                     "node_reset"):
            self.assertEqual(exhibits[name]["bytes"], 40, name)
            self.assertEqual(
                len((PACKET / (name + ".hex")).read_bytes()), 40, name)
            start, end = (int(x, 16) for x in exhibits[name]["range"])
            self.assertEqual(end - start, 40, name)
        nodes = self.records["tree_nodes"]
        self.assertEqual(
            {name: nodes[name]["fields_runtime"] for name in nodes},
            {"root": [1, "0x4376fd", 13, "0x64da500", 0],
             "stats": [1, "0x44869a", 11, "0x64daaa0", 0],
             "mutexes": [1, "0x4385fa", 10, "0x64dac60", 0],
             "reset": [1, "0x440c22", 0, 0, "0x63a5bf0"]})
        self.assertEqual(self.records["tree_path"]["dotted"],
                         "stats.mutexes.reset")
        self.assertEqual(self.records["tree_path"]["indices"],
                         [11, 8, 9])
        self.assertEqual(0x64DA500 + 11 * 0x28, 0x64DA6B8)
        self.assertEqual(0x64DAAA0 + 8 * 0x28, 0x64DABE0)
        self.assertEqual(0x64DAC60 + 9 * 0x28, 0x64DADC8)

    def test_records_census(self):
        census = self.records["census"]
        self.assertEqual(census["dispatcher_e8_sites"], 54)
        self.assertEqual(len(census["dispatcher_e8_sites_list"]), 54)
        self.assertEqual(len(self.tool.EXPECT_E8), 54)
        self.assertEqual(
            {int(x, 16) for x in census["dispatcher_e8_sites_list"]},
            self.tool.EXPECT_E8)
        self.assertEqual(
            (census["dispatcher_e9_sites"],
             census["dispatcher_lea_sites"],
             census["dispatcher_rela_dyn_slots"],
             census["dispatcher_rela_plt_slots"]), (0, 0, 0, 0))
        self.assertEqual(
            (census["sweep_e8_sites"], census["sweep_e9_sites"],
             census["sweep_lea_sites"],
             census["sweep_rela_dyn_slots"],
             census["sweep_rela_plt_slots"]), (0, 0, 0, 1, 0))
        self.assertEqual(census["sweep_rela_dyn_slot"], "0x64dade8")
        self.assertEqual(
            (census["root_children_surveyed"],
             census["stats_children_surveyed"],
             census["mutexes_children_surveyed"]), (13, 11, 10))
        self.assertEqual(
            sum(census["dispatcher_caller_fdes"].values()), 54)
        self.assertEqual(self.records["binary_bytes"], 105896032)
        self.assertEqual(self.tool.EXPECT_SIZE, 105896032)

    def test_manifest_entries_and_digests(self):
        entries = []
        for line in (PACKET / "MANIFEST.sha256").read_text(
                ).splitlines():
            digest, rel = line.split(None, 1)
            entries.append((digest, rel.strip()))
        self.assertEqual(len(entries), 15)
        self.assertIn("../../../tools/node115_mutexes_reset.py",
                      [rel for _, rel in entries])
        self.assertIn("../../../tests/test_node115_mutexes_reset.py",
                      [rel for _, rel in entries])
        for digest, rel in entries:
            path = (PACKET / rel).resolve()
            self.assertEqual(
                hashlib.sha256(path.read_bytes()).hexdigest(), digest,
                rel)

    def test_banner_and_continuation_lines_allowed(self):
        text = ("\nartifacts/node/115/hl-node:     file format "
                "elf64-x86-64\n\n\nDisassembly of section .text:\n\n"
                "00000000063a8ff0 <symbol>:\n"
                " 63a8ff0:\tf3 0f 1e fa          \tendbr64\n"
                " 63a8ff4:\t48 b8 00 00 00 00 00 \tmovabs $0x0,%rax\n"
                " 63a8ffb:\t00 00 \n"
                " 63a8ffd:\t41 56                \tpush   %r14\n")
        self.assertEqual(self.count_text(text), 3)
        self.assertEqual(self.count_text(self.text), 232)

    def test_malformed_and_reordered_lines_refused(self):
        self.assertEqual(self.count_text(self.text), 232)
        malformed = [
            " 63a93ba:\tE8 00 00 00 00\tcall   63f0d70",
            " 63a93ba:\tzz zz\tcall   63f0d70",
            " 63a93ba: e8 00 00 00 00 call 63f0d70",
            " 63a93ba:\tcall   63f0d70",
            " 63A93BA:\te8 00 00 00 00\tcall   63f0d70",
        ]
        for line in malformed:
            with self.assertRaises(ValueError, msg=line):
                self.count_text(self.text + line + "\n")
        lines = self.text.splitlines()
        strict_idx = [i for i, line in enumerate(lines)
                      if STRICT_PAT.match(line)]
        duplicated = lines[:]
        duplicated.insert(strict_idx[0] + 1, lines[strict_idx[0]])
        with self.assertRaises(ValueError):
            self.count_text("\n".join(duplicated) + "\n")
        shuffled = lines[:]
        i, j = strict_idx[0], strict_idx[1]
        shuffled[i], shuffled[j] = shuffled[j], shuffled[i]
        with self.assertRaises(ValueError):
            self.count_text("\n".join(shuffled) + "\n")

    def test_allowances_do_not_drop_appended_lines(self):
        appended = [
            " 63a93ba:\te8 00 00 00 00 \n",
            "Disassembly of section .text:\n",
            "00000000063a8ff0 <symbol>:\n",
            "artifacts/node/115/hl-node:     file format "
            "elf64-x86-64\n",
        ]
        for line in appended:
            with self.assertRaises(ValueError, msg=line):
                self.count_text(self.text + line)
        repeated = self.text.replace(
            "Disassembly of section .text:\n",
            "Disassembly of section .text:\n"
            "Disassembly of section .text:\n", 1)
        with self.assertRaises(ValueError):
            self.count_text(repeated)
        wrong_cont = self.text.replace(
            " 63a9018:\t00 \n", " 63a9019:\t00 \n", 1)
        self.assertNotEqual(wrong_cont, self.text)
        with self.assertRaises(ValueError):
            self.count_text(wrong_cont)


if __name__ == "__main__":
    unittest.main()

import hashlib
import importlib.util
import json
import pathlib
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "node115_lu_opt_groups61_64_leaves.py"
PACKET = ROOT / "research" / "work-items" / "RE-001-node115-lu-opt-groups61-64-leaves"


def load_tool():
    spec = importlib.util.spec_from_file_location("lu_opt_groups61_64", TOOL)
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
            ["prof_sys_thread_name", "prof_time_resolution",
             "lg_san_uaf_align", "zero_realloc"])
        self.assertEqual(
            [e["value_kind"] for e in self.records["exhibits"]],
            ["byte", "u64-indirect-table", "const-return-stub",
             "u64-indirect-table"])
        self.assertEqual(self.records["totals"],
                         {"bytes": 1194, "strict": 337})
        self.assertEqual(len(self.records["cited"]), 10)
        for e in self.records["exhibits"]:
            start, end = (int(x, 16) for x in e["range"])
            self.assertEqual(e["bytes"], end - start)
            self.assertEqual(
                (e["start_dec"], e["end_dec"]), (start, end))

    def test_strict_counts_calls_and_order(self):
        total = 0
        for e in self.records["exhibits"]:
            count = self.strict(e["name"])
            self.assertEqual(count, e["strict"])
            text = (PACKET / (e["name"] + ".objdump.txt")).read_text()
            calls = [l for l in text.splitlines()
                     if l.split("\t")[-1].split()
                     and l.split("\t")[-1].split()[0] == "call"]
            if e["name"] == "lg_san_uaf_align":
                self.assertEqual(calls, [])
            else:
                self.assertEqual(len(calls), 1)
                self.assertIn("63f0d70", calls[0])
            total += count
        self.assertEqual(total, 337)
        self.assertEqual(
            sum(e["bytes"] for e in self.records["exhibits"]), 1194)

    def test_first_exhibit_first_and_last_lines(self):
        lines = (PACKET / "prof_sys_thread_name.objdump.txt").read_text().splitlines()
        strict = [l for l in lines if self.tool.STRICT_RE.match(l)]
        self.assertEqual(len(strict), 36)
        self.assertEqual(
            strict[0], " 6374540:\tf3 0f 1e fa          \tendbr64")
        self.assertEqual(
            strict[-1],
            " 63745c1:\te8 aa c7 07 00       \tcall   63f0d70 "
            "<__stack_chk_fail@plt>")

    def test_manifest_entries_match(self):
        entries = []
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            entries.append((digest, rel.strip()))
        self.assertEqual(len(entries), 13)
        for digest, rel in entries:
            path = (PACKET / rel).resolve()
            self.assertTrue(path.is_file(), rel)
            self.assertEqual(
                hashlib.sha256(path.read_bytes()).hexdigest(), digest, rel)

    def test_banner_and_continuation_lines_allowed(self):
        text = (PACKET / "prof_sys_thread_name.objdump.txt").read_text()
        self.assertIn("Disassembly of section .text:", text)
        self.assertIn(" 637454f:\t00 00 ", text)
        self.assertEqual(self.strict("prof_sys_thread_name", text), 36)
        extra = "\nartifacts/node/115/hl-node:     file format elf64-x86-64\n"
        self.assertEqual(
            self.strict("prof_sys_thread_name", extra + text), 36)

    def test_malformed_lines_refused(self):
        text = (PACKET / "prof_sys_thread_name.objdump.txt").read_text()
        bogus = [
            " 63745c6:\tE8 00 00 00 00\tcall   63f0d70 "
            "<__stack_chk_fail@plt>",
            " 63745c6: call 63f0d70",
            " 63745c6:\tzz zz\tcall   63f0d70",
            " 63745c6:\te8 00 00 00 00\tCall   63f0d70",
            " 63745c6:\te8 00 00 00 00 call 63f0d70",
        ]
        for line in bogus:
            with self.subTest(line=line):
                with self.assertRaises(ValueError):
                    self.strict(
                        "prof_sys_thread_name",
                        text.rstrip("\n") + "\n" + line + "\n")

    def test_duplicate_and_shuffled_lines_refused(self):
        text = (PACKET / "prof_sys_thread_name.objdump.txt").read_text()
        lines = [l for l in text.splitlines()
                 if self.tool.STRICT_RE.match(l)]
        with self.assertRaises(ValueError):
            self.strict(
                "prof_sys_thread_name",
                text.rstrip("\n") + "\n" + lines[-1] + "\n")
        raw = text.splitlines()
        strict_idx = [i for i, l in enumerate(raw) if l in lines]
        raw[strict_idx[0]], raw[strict_idx[1]] = (
            raw[strict_idx[1]], raw[strict_idx[0]])
        with self.assertRaises(ValueError):
            self.strict("prof_sys_thread_name", "\n".join(raw) + "\n")


if __name__ == "__main__":
    unittest.main()

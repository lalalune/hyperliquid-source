import hashlib
import json
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-001-node115-lu-workers"
sys.path.insert(0, str(ROOT / "tools"))
import node115_lu_workers as tool


class StrictLinesTest(unittest.TestCase):
    def setUp(self):
        self.records = json.loads((PACKET / "records.json").read_text())
        self.exhibits = self.records["exhibits"]

    def strict(self, name, text=None):
        if text is None:
            return tool.strict_lines(str(PACKET / (name + ".objdump.txt")))
        with tempfile.NamedTemporaryFile(
                "w", suffix=".txt", delete=False) as f:
            f.write(text)
            path = f.name
        try:
            return tool.strict_lines(path)
        finally:
            pathlib.Path(path).unlink()

    def test_exhibits_order_matches_records(self):
        self.assertEqual(
            [e["name"] for e in self.exhibits],
            ["wB_head", "wA_gate", "wA_mode", "wA_call", "callee_gate"])
        self.assertEqual(
            [(name, start, end, strict)
             for name, start, end, strict in tool.EXCERPTS],
            [(e["name"], int(e["start"], 16), int(e["end"], 16),
              e["strict_instrs"]) for e in self.exhibits])
        self.assertEqual(self.records["total_exhibit_bytes"], 196)
        self.assertEqual(self.records["total_strict_instrs"], 63)
        self.assertEqual(self.records["census"]["workerA_e8_count"], 4)
        self.assertEqual(self.records["census"]["workerB_e8_count"], 2)
        for e in self.exhibits:
            self.assertEqual(
                e["bytes"], int(e["end"], 16) - int(e["start"], 16))

    def test_strict_counts_calls_and_order(self):
        total = 0
        expected_calls = [1, 1, 0, 1, 0]
        for e, want_calls in zip(self.exhibits, expected_calls):
            count = self.strict(e["name"])
            self.assertEqual(count, e["strict_instrs"], e["name"])
            text = (PACKET / (e["name"] + ".objdump.txt")).read_text()
            calls = [l for l in text.splitlines()
                     if l.split("\t")[-1].split()
                     and l.split("\t")[-1].split()[0] == "call"]
            self.assertEqual(len(calls), want_calls, e["name"])
            total += count
        self.assertEqual(total, 63)
        self.assertEqual(sum(e["bytes"] for e in self.exhibits), 196)

    def test_first_exhibit_first_and_last_lines(self):
        lines = (PACKET / "wB_head.objdump.txt").read_text().splitlines()
        strict = [l for l in lines if tool.STRICT_RE.match(l)]
        self.assertEqual(len(strict), 16)
        self.assertEqual(
            strict[0], " 63c1930:\tf3 0f 1e fa          \tendbr64")
        self.assertEqual(
            strict[-1],
            " 63c195a:\te8 b1 eb fe ff       \tcall   63b0510 "
            "<_ZNKSt5ctypeIcE8do_widenEc@@Base+0x6680e0>")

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
        text = (PACKET / "callee_gate.objdump.txt").read_text()
        self.assertIn(" 63c1050:\t00 00 ", text)
        self.assertEqual(self.strict("callee_gate", text), 22)
        extra = ("\nartifacts/node/115/hl-node:     file format "
                 "elf64-x86-64\n\nDisassembly of section .text:\n\n"
                 "00000000063c1030 <callee>:\n")
        self.assertEqual(self.strict("callee_gate", extra + text), 22)

    def test_malformed_lines_refused(self):
        text = (PACKET / "wB_head.objdump.txt").read_text()
        bogus = [
            " 63c195f:\tE8 00 00 00 00\tcall   63c1030",
            " 63c195f: call 63c1030",
            " 63c195f:\tzz zz\tcall   63c1030",
            " 63c195f:\te8 00 00 00 00 call 63c1030",
            " 63c195f:\t\tcall   63c1030",
        ]
        for line in bogus:
            with self.subTest(line=line):
                with self.assertRaises(ValueError):
                    self.strict(
                        "wB_head",
                        text.rstrip("\n") + "\n" + line + "\n")

    def test_duplicate_and_shuffled_lines_refused(self):
        text = (PACKET / "wB_head.objdump.txt").read_text()
        lines = [l for l in text.splitlines()
                 if tool.STRICT_RE.match(l)]
        with self.assertRaises(ValueError):
            self.strict(
                "wB_head",
                text.rstrip("\n") + "\n" + lines[-1] + "\n")
        raw = text.splitlines()
        raw[0], raw[1] = raw[1], raw[0]
        with self.assertRaises(ValueError):
            self.strict("wB_head", "\n".join(raw) + "\n")


if __name__ == "__main__":
    unittest.main()

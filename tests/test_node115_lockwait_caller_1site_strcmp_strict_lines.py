import ast
import collections
import hashlib
import json
import re
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_lockwait_caller_1site_strcmp as walk  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lockwait-caller-1site-strcmp")
NAME = "lockwait_caller_1site_strcmp"
GOOD = " 6386540:\tf3 0f 1e fa          \tendbr64"
NEXT = " 6386544:\t41 57                \tpush   %r15"


def packet_text():
    return (PACKET / (NAME + ".objdump.txt")).read_text(encoding="utf-8")


def expect_addrs():
    tree = ast.parse(Path(walk.__file__).read_text(encoding="utf-8"))
    expect = [ast.literal_eval(node.value) for node in ast.walk(tree)
              if isinstance(node, ast.Assign)
              and any(isinstance(target, ast.Name)
                      and target.id == "EXPECT"
                      for target in node.targets)][0]
    return [addr for addr, _mn, _op in expect]


class StrictLinesTest(unittest.TestCase):
    def test_real_packet_positive_control(self):
        lines = walk.strict_lines(packet_text())
        self.assertEqual(len(lines), 256)
        self.assertEqual([walk.addr_of(line) for line in lines],
                         expect_addrs())
        self.assertEqual(walk.addr_of(lines[0]), 0x6386540)
        self.assertEqual(walk.addr_of(lines[-1]), 0x6386935)
        self.assertEqual(
            sum(1 for line in lines
                if walk.mnemonic_of(line) == "call"), 11)
        self.assertEqual(
            collections.Counter(
                re.search(r"\tcall\s+([0-9a-f]+)", line).group(1)
                for line in lines
                if walk.mnemonic_of(line) == "call"
                and re.search(r"\tcall\s+([0-9a-f]+)", line)),
            {"6364350": 1, "6364360": 1, "63b5b40": 1,
             "63b5b50": 1, "63bf680": 1, "63f0b70": 1,
             "63f0d70": 1, "63f0f20": 3, "63f17b0": 1})
        self.assertEqual(
            [walk.addr_of(line) for line in lines
             if walk.mnemonic_of(line) == "call"
             and "63bf680" in line], [0x6386664])
        self.assertEqual(
            sorted(walk.addr_of(line) for line in lines
                   if "63f0f20" in line),
            [0x63865F1, 0x6386605, 0x6386615])

    def test_banner_and_continuation_lines_allowed(self):
        wide = (" 6386540:\t64 48 8b 04 25 28 00 "
                "\tmov    %fs:0x28,%rax")
        after = " 6386549:\t41 57                \tpush   %r15"
        text = ("\n/path/hl-node:     file format elf64-x86-64\n\n"
                "Disassembly of section .text:\n\n"
                "0000000006386540 <sym+0x1>:\n"
                + wide + "\n 6386547:\t00 00 \n" + after + "\n")
        self.assertEqual(walk.strict_lines(text), [wide, after])
        cont = [line for line in packet_text().splitlines()
                if re.match(r"^\s*[0-9a-f]+:\t(?:[0-9a-f]{2} )+\s*$",
                            line)]
        self.assertEqual(len(cont), 6)
        self.assertEqual(len(walk.strict_lines(packet_text())), 256)

    def test_allowances_do_not_drop_appended_lines(self):
        text = packet_text()
        appended = [
            "Disassembly of section .text:\n",
            "/path/hl-node:     file format elf64-x86-64\n",
            "000000000638693a <bogus>:\n",
            "\n",
            " 638693a:\te8 00 00 00 00 \n",
        ]
        for line in appended:
            with self.subTest(line=line):
                with self.assertRaises(ValueError):
                    walk.strict_lines(text + line)
        repeated = text.replace(
            "Disassembly of section .text:\n",
            "Disassembly of section .text:\n"
            "Disassembly of section .text:\n", 1)
        with self.assertRaises(ValueError):
            walk.strict_lines(repeated)
        misplaced = text.replace(
            " 6386544:", "0000000006386544 <bogus>:\n 6386544:", 1)
        self.assertNotEqual(misplaced, text)
        with self.assertRaises(ValueError):
            walk.strict_lines(misplaced)
        wrong_label = text.replace(
            "0000000006386540 <", "0000000006386541 <", 1)
        self.assertNotEqual(wrong_label, text)
        with self.assertRaisesRegex(
                ValueError, "label address .* does not match"):
            walk.strict_lines(wrong_label)
        wrong_cont = text.replace(
            " 6386572:\t00 00 \n", " 6386573:\t00 00 \n", 1)
        self.assertNotEqual(wrong_cont, text)
        with self.assertRaises(ValueError):
            walk.strict_lines(wrong_cont)
        blank_break = text.replace(
            " 6386572:\t00 00 \n", "\n 6386572:\t00 00 \n", 1)
        self.assertNotEqual(blank_break, text)
        with self.assertRaises(ValueError):
            walk.strict_lines(blank_break)
        with self.assertRaises(ValueError):
            walk.strict_lines(" 6386540:\t00 \n" + text)
        with self.assertRaises(ValueError):
            walk.strict_lines(GOOD + "\n 6386541:\t00 \n"
                              + NEXT + "\n")

    def test_overlapping_address_refused(self):
        with self.assertRaisesRegex(
                ValueError, "inside preceding instruction"):
            walk.strict_lines(packet_text()
                              + " 6386938:\t90\tnop\n")

    def test_malformed_extra_instruction_refused(self):
        # Regression: the old filter silently dropped each of these, so
        # the exhibit still passed strict/call/EXPECT checks.
        for bogus in (
                " 638693a:\tE8 00 00 00 00\tcall   63bf680 <lock-wait>",
                " 638693a: call 63bf680",
                " 638693a:\tzz zz\tcall   63bf680",
                "638693a call 63bf680",
                " 638693a:\te8 00\tCALL   63bf680"):
            with self.subTest(bogus=bogus):
                with self.assertRaisesRegex(
                        ValueError, "malformed objdump exhibit line"):
                    walk.strict_lines(packet_text().rstrip("\n")
                                      + "\n" + bogus + "\n")

    def test_duplicate_and_shuffled_addresses_refused(self):
        for text in (GOOD + "\n" + GOOD + "\n",
                     NEXT + "\n" + GOOD + "\n"):
            with self.assertRaisesRegex(
                    ValueError, "not strictly increasing"):
                walk.strict_lines(text)

    def test_non_str_text_refused(self):
        for bad in (b"", None, 256, [GOOD]):
            with self.assertRaisesRegex(
                    ValueError, "strict_lines requires exact str"):
                walk.strict_lines(bad)

    def test_packet_manifest_and_records_positive_controls(self):
        man = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8")
        entries = [line.split(None, 1)
                   for line in man.strip().splitlines()]
        self.assertEqual(len(entries), 5)
        self.assertEqual(
            {name.strip().lstrip("*") for _h, name in entries},
            {"README.md", "EVIDENCE.md", "records.json",
             NAME + ".hex", NAME + ".objdump.txt"})
        for digest, name in entries:
            data = (PACKET / name.strip().lstrip("*")).read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), digest)
        rec = json.loads(
            (PACKET / "records.json").read_text(encoding="utf-8"))
        self.assertIs(type(rec["census"]["strict"]), int)
        self.assertEqual(rec["census"]["strict"], 256)
        self.assertEqual(rec["window"]["range"],
                         "0x6386540..0x638693a")
        self.assertEqual(len((PACKET / (NAME + ".hex")).read_bytes()),
                         1018)

    def test_merged_check_guard_and_toff_preserved(self):
        before = (walk.PASS, walk.FAIL)
        walk.check("strict-lines positive control", True)
        self.assertEqual(walk.PASS, before[0] + 1)
        for call in (lambda: walk.check(123, True),
                     lambda: walk.check("x", 1)):
            with self.assertRaises(TypeError):
                call()
        self.assertEqual(walk.toff(0x6386540), 0x6386540 - 0x1000)


if __name__ == "__main__":
    unittest.main()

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

import node115_lockwait_caller_1site_indirect as walk  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lockwait-caller-1site-indirect")
NAME = "lockwait_caller_1site_indirect"
GOOD = " 636a140:\t41 57                \tpush   %r15"
NEXT = " 636a142:\t49 bf 00 00 20 00 00 \tmovabs $0x7000000000200000,%r15"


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
        self.assertEqual(len(lines), 315)
        self.assertEqual([walk.addr_of(line) for line in lines],
                         expect_addrs())
        self.assertEqual(walk.addr_of(lines[0]), 0x636A140)
        self.assertEqual(walk.addr_of(lines[-1]), 0x636A670)
        self.assertEqual(
            sum(1 for line in lines
                if walk.mnemonic_of(line) == "call"), 17)
        self.assertEqual(
            collections.Counter(
                re.search(r"\tcall\s+([0-9a-f]+)", line).group(1)
                for line in lines
                if walk.mnemonic_of(line) == "call"
                and re.search(r"\tcall\s+([0-9a-f]+)", line)),
            {"63ad870": 1, "63b6050": 1, "63bf680": 1,
             "63c27b0": 3, "63c27f0": 1, "63ef5e0": 3,
             "63ef8e0": 2, "63f0b70": 1, "63f0d70": 1,
             "63f17b0": 1})
        self.assertEqual(
            [walk.addr_of(line) for line in lines
             if walk.mnemonic_of(line) == "call"
             and "63bf680" in line], [0x636A61E])
        self.assertEqual(
            sorted(walk.addr_of(line) for line in lines
                   if re.search(r"\tcall\s+\*", line)),
            [0x636A27D, 0x636A474])

    def test_banner_and_continuation_lines_allowed(self):
        wide = (" 636a140:\t48 b8 00 00 00 00 00 "
                "\tmovabs $0x0,%rax")
        after = " 636a149:\t41 57                \tpush   %r15"
        text = ("\n/path/hl-node:     file format elf64-x86-64\n\n"
                "Disassembly of section .text:\n\n"
                "000000000636a140 <sym+0x1>:\n"
                + wide + "\n 636a147:\t00 00 \n" + after + "\n")
        self.assertEqual(walk.strict_lines(text), [wide, after])
        cont = [line for line in packet_text().splitlines()
                if re.match(r"^\s*[0-9a-f]+:\t(?:[0-9a-f]{2} )+\s*$",
                            line)]
        self.assertEqual(len(cont), 17)
        self.assertEqual(len(walk.strict_lines(packet_text())), 315)

    def test_allowances_do_not_drop_appended_lines(self):
        text = packet_text()
        appended = [
            "Disassembly of section .text:\n",
            "/path/hl-node:     file format elf64-x86-64\n",
            "000000000636a675 <bogus>:\n",
            "\n",
            " 636a675:\te8 00 00 00 00 \n",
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
            " 636a142:", "000000000636a142 <bogus>:\n 636a142:", 1)
        self.assertNotEqual(misplaced, text)
        with self.assertRaises(ValueError):
            walk.strict_lines(misplaced)
        wrong_label = text.replace(
            "000000000636a140 <", "000000000636a141 <", 1)
        self.assertNotEqual(wrong_label, text)
        with self.assertRaisesRegex(
                ValueError, "label address .* does not match"):
            walk.strict_lines(wrong_label)
        wrong_cont = text.replace(
            " 636a149:\t00 00 70 \n", " 636a14a:\t00 00 70 \n", 1)
        self.assertNotEqual(wrong_cont, text)
        with self.assertRaises(ValueError):
            walk.strict_lines(wrong_cont)
        blank_break = text.replace(
            " 636a149:\t00 00 70 \n", "\n 636a149:\t00 00 70 \n", 1)
        self.assertNotEqual(blank_break, text)
        with self.assertRaises(ValueError):
            walk.strict_lines(blank_break)
        with self.assertRaises(ValueError):
            walk.strict_lines(" 636a140:\t00 \n" + text)
        with self.assertRaises(ValueError):
            walk.strict_lines(GOOD + "\n 636a141:\t00 \n"
                              + NEXT + "\n")

    def test_overlapping_address_refused(self):
        with self.assertRaisesRegex(
                ValueError, "inside preceding instruction"):
            walk.strict_lines(packet_text()
                              + " 636a672:\t90\tnop\n")

    def test_malformed_extra_instruction_refused(self):
        # Regression: the old filter silently dropped each of these, so
        # the exhibit still passed strict/call/EXPECT checks.
        for bogus in (
                " 636a675:\tE8 00 00 00 00\tcall   63bf680 <lock-wait>",
                " 636a675: call 63bf680",
                " 636a675:\tzz zz\tcall   63bf680",
                "636a675 call 63bf680",
                " 636a675:\te8 00\tCALL   63bf680"):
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
        for bad in (b"", None, 315, [GOOD]):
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
        self.assertEqual(rec["census"]["strict"], 315)
        self.assertEqual(rec["window"]["range"],
                         "0x636a140..0x636a675")
        self.assertEqual(len((PACKET / (NAME + ".hex")).read_bytes()),
                         1333)

    def test_merged_check_guard_and_toff_preserved(self):
        before = (walk.PASS, walk.FAIL)
        walk.check("strict-lines positive control", True)
        self.assertEqual(walk.PASS, before[0] + 1)
        for call in (lambda: walk.check(123, True),
                     lambda: walk.check("x", 1)):
            with self.assertRaises(TypeError):
                call()
        self.assertEqual(walk.toff(0x636A140), 0x636A140 - 0x1000)


if __name__ == "__main__":
    unittest.main()

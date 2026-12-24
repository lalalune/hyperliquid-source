import collections
import hashlib
import json
import re
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_lockwait_caller_1site_resolver_noloader_duff as walk  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lockwait-caller-1site-resolver-noloader-duff")
NAME = "lockwait_caller_1site_resolver_noloader_duff"
GOOD = " 63a0480:\tf3 0f 1e fa          \tendbr64"
NEXT = " 63a0484:\t41 57                \tpush   %r15"


def packet_text():
    return (PACKET / (NAME + ".objdump.txt")).read_text(encoding="utf-8")


class StrictLinesTest(unittest.TestCase):
    def test_real_packet_positive_control(self):
        lines = walk.strict_lines(packet_text())
        self.assertEqual(len(lines), 154)
        self.assertEqual([walk.addr_of(line) for line in lines],
                         [addr for addr, _mn, _op in walk.EXPECT])
        self.assertEqual(walk.addr_of(lines[0]), 0x63A0480)
        self.assertEqual(walk.addr_of(lines[-1]), 0x63A06CE)
        self.assertEqual(
            sum(1 for line in lines
                if walk.mnemonic_of(line) == "call"), 5)
        self.assertEqual(
            collections.Counter(
                re.search(r"\tcall\s+([0-9a-f]+)", line).group(1)
                for line in lines
                if walk.mnemonic_of(line) == "call"
                and re.search(r"\tcall\s+([0-9a-f]+)", line)),
            {"6388310": 1, "63bf680": 1, "63f0b70": 1,
             "63f0d70": 1, "63f17b0": 1})
        self.assertEqual(
            [walk.addr_of(line) for line in lines
             if walk.mnemonic_of(line) == "call"
             and "63bf680" in line], [0x63A0564])
        self.assertEqual(
            [walk.addr_of(line) for line in lines
             if walk.mnemonic_of(line) == "call"
             and "6388310" in line], [0x63A0534])

    def test_banner_and_continuation_lines_allowed(self):
        wide = (" 63a0486:\t4c 8d 3d 13 1d 37 00 "
                "\tlea    0x371d13(%rip),%r15")
        after = " 63a048f:\t49 89 f6             \tmov    %rsi,%r14"
        text = ("\n/path/hl-node:     file format elf64-x86-64\n\n"
                "Disassembly of section .text:\n\n"
                "00000000063a0486 <sym+0x1>:\n"
                + wide + "\n 63a048d:\t00 00 \n" + after + "\n")
        self.assertEqual(walk.strict_lines(text), [wide, after])
        cont = [line for line in packet_text().splitlines()
                if re.match(r"^\s*[0-9a-f]+:\t(?:[0-9a-f]{2} )+\s*$",
                            line)]
        self.assertEqual(len(cont), 5)
        self.assertEqual(len(walk.strict_lines(packet_text())), 154)

    def test_allowances_do_not_drop_appended_lines(self):
        text = packet_text()
        appended = [
            "Disassembly of section .text:\n",
            "/path/hl-node:     file format elf64-x86-64\n",
            "00000000063a06d3 <bogus>:\n",
            "\n",
            " 63a06d3:\te8 00 00 00 00 \n",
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
            " 63a0484:", "00000000063a0484 <bogus>:\n 63a0484:", 1)
        self.assertNotEqual(misplaced, text)
        with self.assertRaises(ValueError):
            walk.strict_lines(misplaced)
        wrong_label = text.replace(
            "00000000063a0480 <", "00000000063a0481 <", 1)
        self.assertNotEqual(wrong_label, text)
        with self.assertRaisesRegex(
                ValueError, "label address .* does not match"):
            walk.strict_lines(wrong_label)
        wrong_cont = text.replace(
            " 63a04b2:\t00 00 \n", " 63a04b3:\t00 00 \n", 1)
        self.assertNotEqual(wrong_cont, text)
        with self.assertRaises(ValueError):
            walk.strict_lines(wrong_cont)
        blank_break = text.replace(
            " 63a04b2:\t00 00 \n", "\n 63a04b2:\t00 00 \n", 1)
        self.assertNotEqual(blank_break, text)
        with self.assertRaises(ValueError):
            walk.strict_lines(blank_break)
        with self.assertRaises(ValueError):
            walk.strict_lines(" 63a0480:\t00 \n" + text)
        with self.assertRaises(ValueError):
            walk.strict_lines(GOOD + "\n 63a0484:\t00 \n"
                              + NEXT + "\n")

    def test_overlapping_address_refused(self):
        with self.assertRaisesRegex(
                ValueError, "inside preceding instruction"):
            walk.strict_lines(packet_text()
                              + " 63a06d1:\t90\tnop\n")

    def test_malformed_extra_instruction_refused(self):
        # Regression: the old filter silently dropped each of these, so
        # the exhibit still passed strict/call/EXPECT checks.
        for bogus in (
                " 63a06d3:\tE8 00 00 00 00\tcall   63bf680 <lock-wait>",
                " 63a06d3: call 63bf680",
                " 63a06d3:\tzz zz\tcall   63bf680",
                "63a06d3 call 63bf680",
                " 63a06d3:\te8 00\tCALL   63bf680"):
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
        for bad in (b"", None, 154, [GOOD]):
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
        self.assertEqual(rec["census"]["strict"], 154)
        self.assertEqual(rec["window"]["range"],
                         "0x63a0480..0x63a06d3")
        self.assertEqual(len((PACKET / (NAME + ".hex")).read_bytes()),
                         595)

    def test_merged_check_and_toff_guards_preserved(self):
        before = (walk.PASS, walk.FAIL)
        walk.check("strict-lines positive control", True)
        self.assertEqual(walk.PASS, before[0] + 1)
        for call in (lambda: walk.check(123, True),
                     lambda: walk.check("x", 1),
                     lambda: walk.toff(True),
                     lambda: walk.toff(4096.0)):
            with self.assertRaises(TypeError):
                call()
        self.assertEqual(walk.toff(0x63A0480), 0x63A0480 - 0x1000)


if __name__ == "__main__":
    unittest.main()

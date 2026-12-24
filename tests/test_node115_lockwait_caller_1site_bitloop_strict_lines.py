import collections
import hashlib
import json
import re
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_lockwait_caller_1site_bitloop as walk  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lockwait-caller-1site-bitloop")
NAME = "lockwait_caller_1site_bitloop"
GOOD = " 6362190:\tf3 0f 1e fa          \tendbr64"
NEXT = " 6362194:\t41 57                \tpush   %r15"


def packet_text():
    return (PACKET / (NAME + ".objdump.txt")).read_text(encoding="utf-8")


class StrictLinesTest(unittest.TestCase):
    def test_real_packet_positive_control(self):
        lines = walk.strict_lines(packet_text())
        self.assertEqual(len(lines), 446)
        self.assertEqual(walk.addr_of(lines[0]), 0x6362190)
        self.assertIn("endbr64", lines[0])
        self.assertEqual(walk.addr_of(lines[-1]), 0x63628FC)
        self.assertIn("63f0d70", lines[-1])
        calls = [line for line in lines
                 if walk.mnemonic_of(line) == "call"]
        self.assertEqual(len(calls), 13)
        self.assertEqual(
            collections.Counter(
                re.search(r"\tcall\s+([0-9a-f]+)", line).group(1)
                for line in calls),
            {"63f17b0": 2, "63ac480": 1, "63f0960": 1,
             "63f0b70": 2, "63c0340": 1, "63606d0": 1,
             "63bf680": 1, "63f0a70": 1, "6360610": 1,
             "635f340": 1, "63f0d70": 1})
        self.assertEqual(
            [walk.addr_of(line) for line in calls
             if "63bf680" in line], [0x636286F])
        self.assertEqual(
            [walk.addr_of(line) for line in lines
             if walk.mnemonic_of(line) == "ret"], [0x636282D])

    def test_banner_and_continuation_lines_allowed(self):
        wide = (" 63621ce:\t64 48 8b 04 25 28 00 "
                "\tmov    %fs:0x28,%rax")
        after = (" 63621d7:\t48 89 84 24 98 00 00 "
                 "\tmov    %rax,0x98(%rsp)")
        text = ("\n/path/hl-node:     file format elf64-x86-64\n\n"
                "Disassembly of section .text:\n\n"
                "00000000063621ce <sym+0x1>:\n"
                + wide + "\n 63621d5:\t00 00 \n" + after + "\n")
        self.assertEqual(walk.strict_lines(text), [wide, after])
        cont = [line for line in packet_text().splitlines()
                if re.match(r"^\s*[0-9a-f]+:\t(?:[0-9a-f]{2} )+\s*$",
                            line)]
        self.assertEqual(len(cont), 32)
        self.assertEqual(len(walk.strict_lines(packet_text())), 446)

    def test_allowances_do_not_drop_appended_lines(self):
        text = packet_text()
        appended = [
            " 6362901:\te8 00 00 00 00 \n",
            "Disassembly of section .text:\n",
            "0000000006362901 <bogus>:\n",
            "/path/hl-node:     file format elf64-x86-64\n",
            "\n",
        ]
        for line in appended:
            with self.subTest(line=line):
                with self.assertRaises(ValueError):
                    walk.strict_lines(text + line)
        repeated = text.replace(
            "Disassembly of section .text:\n",
            "Disassembly of section .text:\n"
            "Disassembly of section .text:\n", 1)
        self.assertNotEqual(repeated, text)
        with self.assertRaises(ValueError):
            walk.strict_lines(repeated)
        wrong_label = text.replace(
            "0000000006362190 <", "0000000006362191 <", 1)
        self.assertNotEqual(wrong_label, text)
        with self.assertRaises(ValueError):
            walk.strict_lines(wrong_label)
        mid_label = text.replace(
            " 6362194:", "0000000006362194 <bogus>:\n 6362194:", 1)
        self.assertNotEqual(mid_label, text)
        with self.assertRaises(ValueError):
            walk.strict_lines(mid_label)
        out_of_order = text.replace(
            "Disassembly of section .text:\n\n0000000006362190",
            "0000000006362190", 1).replace(
            " 6362190:", "Disassembly of section .text:\n 6362190:", 1)
        self.assertNotEqual(out_of_order, text)
        with self.assertRaises(ValueError):
            walk.strict_lines(out_of_order)
        wrong_cont = text.replace(
            " 63621d5:\t00 00 \n", " 63621d6:\t00 00 \n", 1)
        self.assertNotEqual(wrong_cont, text)
        with self.assertRaises(ValueError):
            walk.strict_lines(wrong_cont)
        blank_break = text.replace(
            " 63621d5:\t00 00 \n", "\n 63621d5:\t00 00 \n", 1)
        self.assertNotEqual(blank_break, text)
        with self.assertRaises(ValueError):
            walk.strict_lines(blank_break)
        with self.assertRaises(ValueError):
            walk.strict_lines(" 6362180:\t00 \n" + text)
        with self.assertRaises(ValueError):
            walk.strict_lines(
                GOOD + "\n 6362194:\t00 \n"
                " 6362195:\t57                   \tpush   %rdi\n")

    def test_overlapping_address_refused(self):
        with self.assertRaisesRegex(
                ValueError, "addresses are not increasing"):
            walk.strict_lines(packet_text()
                              + " 63628fd:\t90\tnop\n")

    def test_malformed_extra_instruction_refused(self):
        for bogus in (
                " 6362901:\tE8 00 00 00 00\tcall   63bf680 <lock-wait>",
                " 6362901: call 63bf680",
                " 6362901:\tzz zz\tcall   63bf680",
                "6362901 call 63bf680",
                " 6362901:\te8 00\tCALL   63bf680"):
            with self.subTest(bogus=bogus):
                with self.assertRaisesRegex(
                        ValueError,
                        "not a strict objdump instruction line"):
                    walk.strict_lines(packet_text().rstrip("\n")
                                      + "\n" + bogus + "\n")

    def test_duplicate_and_shuffled_addresses_refused(self):
        for text in (GOOD + "\n" + GOOD + "\n",
                     NEXT + "\n" + GOOD + "\n"):
            with self.assertRaisesRegex(
                    ValueError, "addresses are not increasing"):
                walk.strict_lines(text)

    def test_non_str_text_refused(self):
        for bad in (b"", None, 446, [GOOD]):
            with self.assertRaisesRegex(
                    ValueError, "objdump text must be exact"):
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
        self.assertEqual(rec["census"]["strict"], 446)
        self.assertEqual(rec["census"]["calls"], 13)
        self.assertEqual(rec["census"]["jumps"], 49)
        self.assertEqual(rec["window"]["range"],
                         "0x6362190..0x6362901")
        self.assertEqual(len((PACKET / (NAME + ".hex")).read_bytes()),
                         1905)
        self.assertEqual(0x6362901 - 0x6362190, 1905)

    def test_merged_check_and_toff_guards_preserved(self):
        before = (walk.PASS, walk.FAIL)
        walk.check("strict-lines positive control", True)
        self.assertEqual(walk.PASS, before[0] + 1)
        for call in (lambda: walk.check(123, True),
                     lambda: walk.check("x", 1),
                     lambda: walk.toff(True),
                     lambda: walk.toff(0x6362190 + 0.0)):
            with self.assertRaises(ValueError):
                call()
        self.assertEqual(walk.toff(0x6362190), 0x6362190 - 0x1000)


if __name__ == "__main__":
    unittest.main()

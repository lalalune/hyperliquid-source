import collections
import hashlib
import json
import re
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_lu_miss_caller_6site_twowalk as walk  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-miss-caller-6site-twowalk")
NAME = "lu_miss_caller_6site_twowalk"
GOOD = " 63ccd60:\tf3 0f 1e fa          \tendbr64"
NEXT = " 63ccd64:\t41 57                \tpush   %r15"


def packet_text():
    return (PACKET / (NAME + ".objdump.txt")).read_text(encoding="utf-8")


class StrictLinesTest(unittest.TestCase):
    def test_real_packet_positive_control(self):
        lines = walk.strict_lines(packet_text())
        self.assertEqual(len(lines), 613)
        self.assertEqual(walk.addr_of(lines[0]), 0x63CCD60)
        self.assertIn("endbr64", lines[0])
        self.assertEqual(walk.addr_of(lines[-1]), 0x63CD902)
        self.assertIn("63cd30e", lines[-1])
        calls = [line for line in lines
                 if walk.mnemonic_of(line) == "call"]
        self.assertEqual(len(calls), 31)

        def target(line):
            match = re.search(r"\tcall\s+([0-9a-f]+)", line)
            return match.group(1) if match else "indirect"

        self.assertEqual(
            collections.Counter(target(line) for line in calls),
            {"63d9700": 6, "63f0b70": 4, "63f17b0": 3,
             "63bf680": 3, "63c9500": 2, "63d3aa0": 1,
             "63cba10": 1, "6364880": 1, "63d39a0": 1,
             "63c66d0": 1, "63637f0": 1, "6352fc0": 1,
             "63edf10": 1, "634ebb0": 1, "63bd6c0": 1,
             "63ec4c0": 1, "6363260": 1, "63f0d70": 1})
        self.assertEqual(
            [walk.addr_of(line) for line in calls
             if target(line) == "63d9700"],
            [0x63CD70D, 0x63CD7B3, 0x63CD7F1, 0x63CD831,
             0x63CD86A, 0x63CD8FD])
        self.assertEqual(
            [walk.addr_of(line) for line in lines
             if walk.mnemonic_of(line) == "ret"], [0x63CD044])

    def test_banner_and_continuation_lines_allowed(self):
        wide = (" 63ccd7c:\t64 48 8b 04 25 28 00 "
                "\tmov    %fs:0x28,%rax")
        after = (" 63ccd85:\t48 89 44 24 38       "
                 "\tmov    %rax,0x38(%rsp)")
        text = ("\n/path/hl-node:     file format elf64-x86-64\n\n"
                "Disassembly of section .text:\n\n"
                "00000000063ccd7c <sym+0x1>:\n"
                + wide + "\n 63ccd83:\t00 00 \n" + after + "\n")
        self.assertEqual(walk.strict_lines(text), [wide, after])
        cont = [line for line in packet_text().splitlines()
                if re.match(r"^\s*[0-9a-f]+:\t(?:[0-9a-f]{2} )+\s*$",
                            line)]
        self.assertEqual(len(cont), 11)
        self.assertEqual(len(walk.strict_lines(packet_text())), 613)

    def test_allowances_do_not_drop_malformed_lines(self):
        text = packet_text()
        mutations = [
            text + " 63cd907:\te8 00 00 00 00 \n",
            text.replace(
                "Disassembly of section .text:\n",
                "Disassembly of section .text:\n"
                "Disassembly of section .text:\n", 1),
            text.replace(
                "file format elf64-x86-64\n",
                "file format elf64-x86-64\n"
                "/path/hl-node:     file format elf64-x86-64\n", 1),
            text.replace(
                "684930>:\n",
                "684930>:\n00000000063ccd60 <bogus>:\n", 1),
            text.replace(
                "00000000063ccd60 <", "00000000063ccd61 <", 1),
            text.replace(
                "Disassembly of section .text:\n\n00000000063ccd60",
                "00000000063ccd60", 1).replace(
                " 63ccd60:",
                "Disassembly of section .text:\n 63ccd60:", 1),
            text.replace(
                " 63ccd83:\t00 00 \n", " 63ccd84:\t00 00 \n", 1),
            text.replace(
                " 63ccd83:\t00 00 \n",
                " 63ccd83:\t00 00 00 00 00 00 00 00 \n", 1),
            text + "Disassembly of section .text:\n",
            text + "\n",
            " 63ccd50:\t00 \n" + text,
            GOOD + "\n 63ccd64:\t00 \n"
            " 63ccd65:\t57                   \tpush   %rdi\n",
        ]
        for mutated in mutations:
            with self.subTest(mutated=mutated[:60]):
                self.assertNotEqual(mutated, text)
                with self.assertRaises(ValueError):
                    walk.strict_lines(mutated)

    def test_overlapping_and_shown_size_refused(self):
        with self.assertRaisesRegex(
                ValueError, "addresses are not increasing"):
            walk.strict_lines(packet_text()
                              + " 63cd903:\t90\tnop\n")
        with self.assertRaises(ValueError):
            walk.strict_lines(
                packet_text()
                + " 63cd907:\t90 90 90 90 90 90 90 90\tnop\n")

    def test_malformed_extra_instruction_refused(self):
        for bogus in (
                " 63cd907:\tE8 00 00 00 00\tcall   63d9700 <lu-miss>",
                " 63cd907: call 63d9700",
                " 63cd907:\tzz zz\tcall   63d9700",
                "63cd907 call 63d9700",
                " 63cd907:\te8 00\tCALL   63d9700"):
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
        for bad in (b"", None, 613, [GOOD]):
            with self.assertRaisesRegex(
                    ValueError, "objdump exhibit must be exact"):
                walk.strict_lines(bad)

    def test_packet_manifest_and_records_positive_controls(self):
        man = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8")
        entries = [line.split(None, 1)
                   for line in man.strip().splitlines()]
        self.assertEqual(len(entries), 6)
        self.assertEqual(
            {name.strip().lstrip("*") for _h, name in entries},
            {"README.md", "EVIDENCE.md", "records.json",
             NAME + ".hex", NAME + ".objdump.txt",
             "../../../tests/test_node115_lu_miss_caller_"
             "6site_twowalk_identity.py"})
        for digest, name in entries:
            data = (PACKET / name.strip().lstrip("*")).read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), digest)
        rec = json.loads(
            (PACKET / "records.json").read_text(encoding="utf-8"))
        self.assertIs(type(rec["census"]["strict"]), int)
        self.assertEqual(rec["census"]["strict"], 613)
        self.assertEqual(rec["census"]["calls"], 31)
        self.assertEqual(rec["census"]["jumps"], 87)
        self.assertEqual(rec["window"]["range"],
                         "0x63ccd60..0x63cd907")
        self.assertEqual(len((PACKET / (NAME + ".hex")).read_bytes()),
                         2983)
        self.assertEqual(0x63CD907 - 0x63CCD60, 2983)

    def test_merged_check_and_toff_guards_preserved(self):
        before = (walk.PASS, walk.FAIL)
        walk.check("strict-lines positive control", True)
        self.assertEqual(walk.PASS, before[0] + 1)
        for call in (lambda: walk.check(123, True),
                     lambda: walk.check("x", 1),
                     lambda: walk.toff(True),
                     lambda: walk.toff(0x63CCD60 + 0.0)):
            with self.assertRaises(TypeError):
                call()
        self.assertEqual(walk.toff(0x63CCD60), 0x63CCD60 - 0x1000)


if __name__ == "__main__":
    unittest.main()

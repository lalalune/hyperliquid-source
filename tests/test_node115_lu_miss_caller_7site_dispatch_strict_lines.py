import collections
import hashlib
import json
import re
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_lu_miss_caller_7site_dispatch as walk  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-miss-caller-7site-dispatch")
NAME = "lu_miss_caller_7site_dispatch"
GOOD = " 635c6d0:\tf3 0f 1e fa          \tendbr64"
NEXT = " 635c6d4:\t41 57                \tpush   %r15"


def packet_text():
    return (PACKET / (NAME + ".objdump.txt")).read_text(encoding="utf-8")


class StrictLinesTest(unittest.TestCase):
    def test_real_packet_positive_control(self):
        lines = walk.strict_lines(packet_text())
        self.assertEqual(len(lines), 1220)
        self.assertEqual(walk.addr_of(lines[0]), 0x635C6D0)
        self.assertIn("endbr64", lines[0])
        self.assertEqual(walk.addr_of(lines[-1]), 0x635DE20)
        self.assertIn("635d675", lines[-1])
        calls = [line for line in lines
                 if walk.mnemonic_of(line) == "call"]
        self.assertEqual(len(calls), 31)

        def target(line):
            match = re.search(r"\tcall\s+([0-9a-f]+)", line)
            return match.group(1) if match else "indirect"

        self.assertEqual(
            collections.Counter(target(line) for line in calls),
            {"63d9700": 7, "6363260": 3, "63eb870": 2,
             "63be4d0": 2, "63c3330": 2, "63bd6c0": 2,
             "63ead50": 2, "63b73a0": 1, "63ef8e0": 1,
             "63eec80": 1, "63637f0": 1, "63bf5b6": 1,
             "63f0bf0": 1, "indirect": 1, "63ed8b0": 1,
             "63495b0": 1, "6349510": 1, "63f0d70": 1})
        self.assertEqual(
            [walk.addr_of(line) for line in calls
             if target(line) == "indirect"], [0x635CE82])
        self.assertEqual(
            [walk.addr_of(line) for line in lines
             if walk.mnemonic_of(line) == "ret"], [0x635C886])
        self.assertEqual(
            [walk.addr_of(line) for line in calls
             if "63d9700" in line],
            [0x635DB78, 0x635DC13, 0x635DC48, 0x635DCE3,
             0x635DD28, 0x635DDDA, 0x635DE17])

    def test_banner_and_continuation_lines_allowed(self):
        wide = (" 635c6f5:\t64 48 8b 04 25 28 00 "
                "\tmov    %fs:0x28,%rax")
        after = (" 635c6fe:\t48 89 44 24 78       "
                 "\tmov    %rax,0x78(%rsp)")
        text = ("\n/path/hl-node:     file format elf64-x86-64\n\n"
                "Disassembly of section .text:\n\n"
                "000000000635c6f5 <sym+0x1>:\n"
                + wide + "\n 635c6fc:\t00 00 \n" + after + "\n")
        self.assertEqual(walk.strict_lines(text), [wide, after])
        cont = [line for line in packet_text().splitlines()
                if re.match(r"^\s*[0-9a-f]+:\t(?:[0-9a-f]{2} )+\s*$",
                            line)]
        self.assertEqual(len(cont), 30)
        self.assertEqual(len(walk.strict_lines(packet_text())), 1220)

    def test_allowances_do_not_drop_appended_lines(self):
        text = packet_text()
        appended = [
            " 635de25:\te8 00 00 00 00 \n",
            "Disassembly of section .text:\n",
            "000000000635de25 <bogus>:\n",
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
            "000000000635c6d0 <", "000000000635c6d1 <", 1)
        self.assertNotEqual(wrong_label, text)
        with self.assertRaises(ValueError):
            walk.strict_lines(wrong_label)
        mid_label = text.replace(
            " 635c6d4:", "000000000635c6d4 <bogus>:\n 635c6d4:", 1)
        self.assertNotEqual(mid_label, text)
        with self.assertRaises(ValueError):
            walk.strict_lines(mid_label)
        out_of_order = text.replace(
            "Disassembly of section .text:\n\n000000000635c6d0",
            "000000000635c6d0", 1).replace(
            " 635c6d0:", "Disassembly of section .text:\n 635c6d0:", 1)
        self.assertNotEqual(out_of_order, text)
        with self.assertRaises(ValueError):
            walk.strict_lines(out_of_order)
        wrong_cont = text.replace(
            " 635c6fc:\t00 00 \n", " 635c6fd:\t00 00 \n", 1)
        self.assertNotEqual(wrong_cont, text)
        with self.assertRaises(ValueError):
            walk.strict_lines(wrong_cont)
        blank_break = text.replace(
            " 635c6fc:\t00 00 \n", "\n 635c6fc:\t00 00 \n", 1)
        self.assertNotEqual(blank_break, text)
        with self.assertRaises(ValueError):
            walk.strict_lines(blank_break)
        with self.assertRaises(ValueError):
            walk.strict_lines(" 635c6c0:\t00 \n" + text)
        with self.assertRaises(ValueError):
            walk.strict_lines(
                GOOD + "\n 635c6d4:\t00 \n"
                " 635c6d5:\t57                   \tpush   %rdi\n")

    def test_overlapping_address_refused(self):
        with self.assertRaisesRegex(
                ValueError, "addresses are not increasing"):
            walk.strict_lines(packet_text()
                              + " 635de21:\t90\tnop\n")

    def test_malformed_extra_instruction_refused(self):
        for bogus in (
                " 635de25:\tE8 00 00 00 00\tcall   63d9700 <lu-miss>",
                " 635de25: call 63d9700",
                " 635de25:\tzz zz\tcall   63d9700",
                "635de25 call 63d9700",
                " 635de25:\te8 00\tCALL   63d9700"):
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
        for bad in (b"", None, 1220, [GOOD]):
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
        self.assertEqual(rec["census"]["strict"], 1220)
        self.assertEqual(rec["census"]["calls"], 31)
        self.assertEqual(rec["census"]["jumps"], 200)
        self.assertEqual(rec["window"]["range"],
                         "0x635c6d0..0x635de25")
        self.assertEqual(len((PACKET / (NAME + ".hex")).read_bytes()),
                         5973)
        self.assertEqual(0x635DE25 - 0x635C6D0, 5973)

    def test_merged_check_and_toff_guards_preserved(self):
        before = (walk.PASS, walk.FAIL)
        walk.check("strict-lines positive control", True)
        self.assertEqual(walk.PASS, before[0] + 1)
        for call in (lambda: walk.check(123, True),
                     lambda: walk.check("x", 1),
                     lambda: walk.toff(True),
                     lambda: walk.toff(0x635C6D0 + 0.0)):
            with self.assertRaises(ValueError):
                call()
        self.assertEqual(walk.toff(0x635C6D0), 0x635C6D0 - 0x1000)


if __name__ == "__main__":
    unittest.main()

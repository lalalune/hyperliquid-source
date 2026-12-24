import collections
import hashlib
import json
import re
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_lu_miss_caller_4site_dispatch as walk  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-miss-caller-4site-dispatch")
NAME = "lu_miss_caller_4site_dispatch"
GOOD = " 635a7a0:\tf3 0f 1e fa          \tendbr64"
NEXT = " 635a7a4:\t41 57                \tpush   %r15"


def packet_text():
    return (PACKET / (NAME + ".objdump.txt")).read_text(encoding="utf-8")


class StrictLinesTest(unittest.TestCase):
    def test_real_packet_positive_control(self):
        lines = walk.strict_lines(packet_text())
        self.assertEqual(len(lines), 1720)
        self.assertEqual(walk.addr_of(lines[0]), 0x635A7A0)
        self.assertIn("endbr64", lines[0])
        self.assertEqual(walk.addr_of(lines[-1]), 0x635C6C2)
        self.assertIn("635c63e", lines[-1])
        calls = [line for line in lines
                 if walk.mnemonic_of(line) == "call"]
        self.assertEqual(len(calls), 103)

        def target(line):
            match = re.search(r"\tcall\s+([0-9a-f]+)", line)
            return match.group(1) if match else "indirect"

        self.assertEqual(
            collections.Counter(target(line) for line in calls),
            {"6364880": 13, "6353610": 12, "63e9cd0": 12,
             "63bd2c0": 8, "63f0a90": 5, "63e9c40": 4,
             "6365150": 4, "63d9700": 4, "63eec80": 3,
             "63c2e80": 2, "63f0ad0": 2, "63ef8e0": 2,
             "indirect": 2, "63495b0": 2, "63be540": 2,
             "634ebb0": 2, "63c3b00": 2, "63c3780": 2,
             "63c3890": 2, "63c2f00": 2, "6362f90": 2,
             "6363260": 2, "63b73a0": 1, "63d9a80": 1,
             "63b7240": 1, "63be4d0": 1, "63c3330": 1,
             "63637f0": 1, "63ead50": 1, "634f0b0": 1,
             "6349510": 1, "63bd6c0": 1, "63f0d70": 1,
             "63eb870": 1})
        self.assertEqual(
            [walk.addr_of(line) for line in calls
             if target(line) == "63d9700"],
            [0x635BEBB, 0x635C0D2, 0x635C231, 0x635C45F])
        self.assertEqual(
            [walk.addr_of(line) for line in lines
             if walk.mnemonic_of(line) == "ret"], [0x635AB53])

    def test_banner_and_continuation_lines_allowed(self):
        wide = (" 635a7bb:\t64 48 8b 04 25 28 00 "
                "\tmov    %fs:0x28,%rax")
        after = (" 635a7c4:\t48 89 84 24 b8 00 00 "
                 "\tmov    %rax,0xb8(%rsp)")
        text = ("\n/path/hl-node:     file format elf64-x86-64\n\n"
                "Disassembly of section .text:\n\n"
                "000000000635a7bb <sym+0x1>:\n"
                + wide + "\n 635a7c2:\t00 00 \n" + after + "\n")
        self.assertEqual(walk.strict_lines(text), [wide, after])
        cont = [line for line in packet_text().splitlines()
                if re.match(r"^\s*[0-9a-f]+:\t(?:[0-9a-f]{2} )+\s*$",
                            line)]
        self.assertEqual(len(cont), 122)
        self.assertEqual(len(walk.strict_lines(packet_text())), 1720)

    def test_allowances_do_not_drop_malformed_lines(self):
        text = packet_text()
        mutations = [
            text + " 635c6c7:\te8 00 00 00 00 \n",
            text.replace(
                "Disassembly of section .text:\n",
                "Disassembly of section .text:\n"
                "Disassembly of section .text:\n", 1),
            text.replace(
                "file format elf64-x86-64\n",
                "file format elf64-x86-64\n"
                "/path/hl-node:     file format elf64-x86-64\n", 1),
            text.replace(
                "612370>:\n",
                "612370>:\n000000000635a7a0 <bogus>:\n", 1),
            text.replace(
                "000000000635a7a0 <", "000000000635a7a1 <", 1),
            text.replace(
                "Disassembly of section .text:\n\n000000000635a7a0",
                "000000000635a7a0", 1).replace(
                " 635a7a0:",
                "Disassembly of section .text:\n 635a7a0:", 1),
            text.replace(
                " 635a7c2:\t00 00 \n", " 635a7c3:\t00 00 \n", 1),
            text.replace(
                " 635a7c2:\t00 00 \n",
                " 635a7c2:\t00 00 00 00 00 00 00 00 \n", 1),
            text + "Disassembly of section .text:\n",
            text + "000000000635c6c7 <bogus>:\n",
            text + "\n",
            " 635a790:\t00 \n" + text,
            GOOD + "\n 635a7a4:\t00 \n"
            " 635a7a5:\t57                   \tpush   %rdi\n",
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
                              + " 635c6c3:\t90\tnop\n")
        with self.assertRaises(ValueError):
            walk.strict_lines(
                packet_text()
                + " 635c6c7:\t90 90 90 90 90 90 90 90\tnop\n")

    def test_malformed_extra_instruction_refused(self):
        for bogus in (
                " 635c6c7:\tE8 00 00 00 00\tcall   63d9700 <lu-miss>",
                " 635c6c7: call 63d9700",
                " 635c6c7:\tzz zz\tcall   63d9700",
                "635c6c7 call 63d9700",
                " 635c6c7:\te8 00\tCALL   63d9700"):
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
        for bad in (b"", None, 1720, [GOOD]):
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
        self.assertEqual(rec["census"]["strict"], 1720)
        self.assertEqual(rec["census"]["calls"], 103)
        self.assertEqual(rec["census"]["jumps"], 299)
        self.assertEqual(rec["window"]["range"],
                         "0x635a7a0..0x635c6c7")
        self.assertEqual(len((PACKET / (NAME + ".hex")).read_bytes()),
                         7975)
        self.assertEqual(0x635C6C7 - 0x635A7A0, 7975)

    def test_merged_check_and_toff_guards_preserved(self):
        before = (walk.PASS, walk.FAIL)
        walk.check("strict-lines positive control", True)
        self.assertEqual(walk.PASS, before[0] + 1)
        for call in (lambda: walk.check(123, True),
                     lambda: walk.check("x", 1),
                     lambda: walk.toff(True),
                     lambda: walk.toff(0x635A7A0 + 0.0)):
            with self.assertRaises(ValueError):
                call()
        self.assertEqual(walk.toff(0x635A7A0), 0x635A7A0 - 0x1000)


if __name__ == "__main__":
    unittest.main()

import collections
import hashlib
import json
import re
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_lu_miss_caller_3site_prefetch as walk  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-miss-caller-3site-prefetch")
NAME = "lu_miss_caller_3site_prefetch"
GOOD = " 63e94a0:\t48 85 d2             \ttest   %rdx,%rdx"
NEXT = (" 63e94a3:\t0f 84 fd 02 00 00    "
        "\tje     63e97a6 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x6a1376>")


def packet_text():
    return (PACKET / (NAME + ".objdump.txt")).read_text(encoding="utf-8")


class StrictLinesTest(unittest.TestCase):
    def test_real_packet_positive_control(self):
        lines = walk.strict_lines(packet_text())
        self.assertEqual(len(lines), 396)
        self.assertEqual(walk.addr_of(lines[0]), 0x63E94A0)
        self.assertIn("test", lines[0])
        self.assertEqual(walk.addr_of(lines[-1]), 0x63E9BED)
        self.assertIn("63e96f6", lines[-1])
        calls = [line for line in lines
                 if walk.mnemonic_of(line) == "call"]
        self.assertEqual(len(calls), 3)

        def target(line):
            match = re.search(r"\tcall\s+([0-9a-f]+)", line)
            return match.group(1) if match else "indirect"

        self.assertEqual(
            collections.Counter(target(line) for line in calls),
            {"63d9700": 3})
        self.assertEqual(
            [walk.addr_of(line) for line in calls
             if target(line) == "63d9700"],
            [0x63E9B6C, 0x63E9BAC, 0x63E9BE8])
        self.assertEqual(
            [walk.addr_of(line) for line in lines
             if walk.mnemonic_of(line) == "ret"],
            [0x63E96B1, 0x63E97A6])

    def test_banner_and_continuation_lines_allowed(self):
        wide = (" 63e94be:\t4c 8d 24 d5 00 00 00 "
                "\tlea    0x0(,%rdx,8),%r12")
        after = " 63e94c6:\t55                   \tpush   %rbp"
        text = ("\n/path/hl-node:     file format elf64-x86-64\n\n"
                "Disassembly of section .text:\n\n"
                "00000000063e94be <sym+0x1>:\n"
                + wide + "\n 63e94c5:\t00 \n" + after + "\n")
        self.assertEqual(walk.strict_lines(text), [wide, after])
        cont = [line for line in packet_text().splitlines()
                if re.match(r"^\s*[0-9a-f]+:\t(?:[0-9a-f]{2} )+\s*$",
                            line)]
        self.assertEqual(len(cont), 1)
        self.assertEqual(len(walk.strict_lines(packet_text())), 396)

    def test_allowances_do_not_drop_malformed_lines(self):
        text = packet_text()
        mutations = [
            text + " 63e9bf2:\te8 00 00 00 00 \n",
            text.replace(
                "Disassembly of section .text:\n",
                "Disassembly of section .text:\n"
                "Disassembly of section .text:\n", 1),
            text.replace(
                "file format elf64-x86-64\n",
                "file format elf64-x86-64\n"
                "/path/hl-node:     file format elf64-x86-64\n", 1),
            text.replace(
                "6a1070>:\n",
                "6a1070>:\n00000000063e94a0 <bogus>:\n", 1),
            text.replace(
                "00000000063e94a0 <", "00000000063e94a1 <", 1),
            text.replace(
                "Disassembly of section .text:\n\n00000000063e94a0",
                "00000000063e94a0", 1).replace(
                " 63e94a0:",
                "Disassembly of section .text:\n 63e94a0:", 1),
            text.replace(
                " 63e94c5:\t00 \n", " 63e94c4:\t00 \n", 1),
            text.replace(
                " 63e94c5:\t00 \n",
                " 63e94c5:\t00 00 00 00 00 00 00 00 \n", 1),
            text + "Disassembly of section .text:\n",
            text + "00000000063e9bf2 <bogus>:\n",
            text + "\n",
            " 63e9490:\t00 \n" + text,
            GOOD + "\n 63e94a3:\t00 \n"
            " 63e94a4:\t57                   \tpush   %rdi\n",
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
                              + " 63e9bee:\t90\tnop\n")
        with self.assertRaises(ValueError):
            walk.strict_lines(
                packet_text()
                + " 63e9bf2:\t90 90 90 90 90 90 90 90\tnop\n")

    def test_malformed_extra_instruction_refused(self):
        for bogus in (
                " 63e9bf2:\tE8 00 00 00 00\tcall   63d9700 <lu-miss>",
                " 63e9bf2: call 63d9700",
                " 63e9bf2:\tzz zz\tcall   63d9700",
                "63e9bf2 call 63d9700",
                " 63e9bf2:\te8 00\tCALL   63d9700"):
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
        for bad in (b"", None, 396, [GOOD]):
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
        self.assertEqual(rec["census"]["strict"], 396)
        self.assertEqual(rec["census"]["calls"], 3)
        self.assertEqual(rec["census"]["jumps"], 55)
        self.assertEqual(rec["window"]["range"],
                         "0x63e94a0..0x63e9bf2")
        self.assertEqual(len((PACKET / (NAME + ".hex")).read_bytes()),
                         1874)
        self.assertEqual(0x63E9BF2 - 0x63E94A0, 1874)

    def test_merged_check_and_toff_guards_preserved(self):
        before = (walk.PASS, walk.FAIL)
        walk.check("strict-lines positive control", True)
        self.assertEqual(walk.PASS, before[0] + 1)
        for call in (lambda: walk.check(123, True),
                     lambda: walk.check("x", 1),
                     lambda: walk.toff(True),
                     lambda: walk.toff(0x63E94A0 + 0.0)):
            with self.assertRaises(ValueError):
                call()
        self.assertEqual(walk.toff(0x63E94A0), 0x63E94A0 - 0x1000)


if __name__ == "__main__":
    unittest.main()

import collections
import hashlib
import json
import re
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_lu_miss_caller_1site_lookup as walk  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-miss-caller-1site-lookup")
NAME = "lu_miss_caller_1site_lookup"
GOOD = ' 63d3f0e:\t49 89 d0             \tmov    %rdx,%r8'
NEXT = ' 63d3f11:\t48 83 ec 28          \tsub    $0x28,%rsp'
WIDE = ' 63d3f83:\t49 3b bc 32 00 01 00 \tcmp    0x100(%r10,%rsi,1),%rdi'
AFTER = (' 63d3f8b:\t75 57                \tjne    63d3fe4 '
         '<_ZNKSt5ctypeIcE8do_widenEc@@Base+0x68bbb4>')


def packet_text():
    return (PACKET / (NAME + ".objdump.txt")).read_text(encoding="utf-8")


class StrictLinesTest(unittest.TestCase):
    def test_real_packet_positive_control(self):
        lines = walk.strict_lines(packet_text())
        self.assertEqual(len(lines), 75)
        self.assertEqual(walk.addr_of(lines[0]), 0x63d3f0e)
        self.assertEqual(walk.mnemonic_of(lines[0]), "mov")
        self.assertEqual(walk.addr_of(lines[-1]), 0x63d4047)
        self.assertEqual(walk.mnemonic_of(lines[-1]), "ret")
        addrs = [walk.addr_of(line) for line in lines]
        self.assertEqual(addrs, sorted(set(addrs)))
        calls = [line for line in lines
                 if walk.mnemonic_of(line) == "call"]
        self.assertEqual(len(calls), 1)
        self.assertEqual(
            collections.Counter(
                re.search(r"\tcall\s+([0-9a-f]+)", line).group(1)
                for line in calls
                if re.search(r"\tcall\s+[0-9a-f]+", line))['63d9700'], 1)
        self.assertEqual(
            [walk.addr_of(line) for line in calls
             if re.search(r"\tcall\s+63d9700\b", line)],
            [0x63d4003])
        self.assertEqual(
            [walk.addr_of(line) for line in lines
             if walk.mnemonic_of(line) == "ret"],
            [0x63d4047])

    def test_banner_and_continuation_lines_allowed(self):
        text = ("\n/path/hl-node:     file format elf64-x86-64\n\n"
                "Disassembly of section .text:\n\n"
                "00000000063d3f83 <sym+0x1>:\n"
                + WIDE + "\n" + ' 63d3f8a:\t00 ' + "\n" + AFTER + "\n")
        self.assertEqual(walk.strict_lines(text), [WIDE, AFTER])
        cont = [line for line in packet_text().splitlines()
                if re.match(r"^\s*[0-9a-f]+:\t(?:[0-9a-f]{2} )+\s*$",
                            line)]
        self.assertEqual(len(cont), 1)
        self.assertEqual(len(walk.strict_lines(packet_text())), 75)

    def test_allowances_do_not_drop_malformed_lines(self):
        text = packet_text()
        mutations = [
            text + " 63d4048:\te8 00 00 00 00 \n",
            text + "Disassembly of section .text:\n",
            text + "/path/hl-node:     file format elf64-x86-64\n",
            text + "00000000063d4048 <bogus>:\n",
            text + "\n",
            text.replace("Disassembly of section .text:\n", "Disassembly of section .text:\nDisassembly of section .text:\n", 1),
            text.replace("file format elf64-x86-64\n", "file format elf64-x86-64\n/path/hl-node:     file format elf64-x86-64\n", 1),
            text.replace("00000000063d3f0e <", "00000000063d3f0e <bogus>:\n00000000063d3f0e <", 1),
            text.replace("00000000063d3f0e <", "00000000063d3f0f <", 1),
            text.replace("Disassembly of section .text:\n\n00000000063d3f0e", "00000000063d3f0e", 1).replace(" 63d3f0e:\t", "Disassembly of section .text:\n 63d3f0e:\t", 1),
            text.replace(" 63d3f11:", "00000000063d3f11 <bogus>:\n 63d3f11:", 1),
            " 63d3f00:\t00 \n" + text,
            WIDE + "\n" + ' 63d3f8b:\t00 ' + "\n" + ' 63d3f8d:\tff ca                \tdec    %edx' + "\n",
            WIDE + "\n" + ' 63d3f8a:\t00 00 00 00 00 00 00 00 ' + "\n",
            WIDE + "\n\n" + ' 63d3f8a:\t00 ' + "\n" + AFTER + "\n",
            GOOD + "\n" + ' 63d3f11:\t00 ' + "\n" + ' 63d3f12:\t90\tnop' + "\n",
        ]
        for mutated in mutations:
            with self.subTest(mutated=mutated[:60]):
                self.assertNotEqual(mutated, text)
                with self.assertRaises(ValueError):
                    walk.strict_lines(mutated)

    def test_overlapping_and_shown_size_refused(self):
        with self.assertRaisesRegex(
                ValueError, "inside preceding instruction"):
            walk.strict_lines(WIDE + "\n" + " 63d3f89:\t90\tnop\n")
        with self.assertRaises(ValueError):
            walk.strict_lines(
                packet_text()
                + " 63d4048:\t90 90 90 90 90 90 90 90\tnop\n")

    def test_malformed_extra_instruction_refused(self):
        for bogus in (
                " 63d4048:\tE8 00 00 00 00\tcall   63d9700 <bogus>",
                " 63d4048: call 63d9700",
                " 63d4048:\tzz zz\tcall   63d9700",
                "63d4048 call 63d9700",
                " 63d4048:\te8 00\tCALL   63d9700"):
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
        for bad in (b"", None, 75, [GOOD]):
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
        self.assertEqual(rec["census"]["strict"], 75)
        self.assertEqual(rec["census"]["calls"], 1)
        self.assertEqual(rec["census"]["jumps"], 7)
        self.assertEqual(rec["window"]["range"],
                         "0x63d3f0e..0x63d4048")
        self.assertEqual(len((PACKET / (NAME + ".hex")).read_bytes()),
                         314)
        self.assertEqual(0x63d4048 - 0x63d3f0e, 314)

    def test_merged_check_and_toff_guards_preserved(self):
        before = (walk.PASS, walk.FAIL)
        walk.check("strict-lines positive control", True)
        self.assertEqual(walk.PASS, before[0] + 1)
        for call in (lambda: walk.check(123, True),
                     lambda: walk.check("x", 1),
                     lambda: walk.toff(True),
                     lambda: walk.toff(0x63d3f0e + 0.0)):
            with self.assertRaises(ValueError):
                call()
        self.assertEqual(walk.toff(0x63d3f0e), 0x63d3f0e - 0x1000)


if __name__ == "__main__":
    unittest.main()

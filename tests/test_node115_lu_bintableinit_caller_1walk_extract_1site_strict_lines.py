import collections
import hashlib
import json
import re
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_lu_bintableinit_caller_1walk_extract_1site as tool  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-bintableinit-caller-1site-1walk-extract")
NAME = "bintableinit_caller_1walk_extract_1site"
GOOD = ' 63bc490:\tf3 0f 1e fa          \tendbr64'
NEXT = ' 63bc494:\t41 57                \tpush   %r15'


def packet_text():
    return (PACKET / (NAME + ".objdump.txt")).read_text(encoding="utf-8")


class StrictLinesTest(unittest.TestCase):
    def test_real_packet_positive_control(self):
        lines = tool.strict_lines(packet_text())
        self.assertEqual(len(lines), 145)
        self.assertEqual(tool.addr_of(lines[0]), 0x63bc490)
        self.assertEqual(tool.mnemonic_of(lines[0]), "endbr64")
        self.assertEqual(tool.addr_of(lines[-1]), 0x63bc723)
        self.assertEqual(tool.mnemonic_of(lines[-1]), "call")
        addrs = [tool.addr_of(line) for line in lines]
        self.assertEqual(addrs, sorted(set(addrs)))
        calls = [line for line in lines
                 if tool.mnemonic_of(line) == "call"]
        self.assertEqual(len(calls), 3)
        self.assertEqual(
            collections.Counter(
                re.search(r"\tcall\s+([0-9a-f]+)", line).group(1)
                for line in calls),
            {'63d9880': 1, '63d9700': 1, '63f0d70': 1})
        self.assertEqual(
            [tool.addr_of(line) for line in lines
             if tool.mnemonic_of(line) == "ret"],
            [0x63bc59e])
        self.assertEqual(
            sorted(tool.addr_of(line) for line in calls
                   if re.search(r"\tcall\s+63d9880\b", line)),
            [0x63bc5e5])

    def test_banner_and_continuation_lines_allowed(self):
        wide = ' 63bc4b8:\t64 48 8b 04 25 28 00 \tmov    %fs:0x28,%rax'
        after = ' 63bc4c1:\t48 89 84 24 98 01 00 \tmov    %rax,0x198(%rsp)'
        text = ("\n/path/hl-node:     file format elf64-x86-64\n\n"
                "Disassembly of section .text:\n\n"
                "00000000063bc4b8 <sym+0x1>:\n"
                + wide + "\n" + ' 63bc4bf:\t00 00 ' + "\n" + after + "\n"
                + ' 63bc4c8:\t00 ' + "\n")
        self.assertEqual(tool.strict_lines(text), [wide, after])
        cont = [line for line in packet_text().splitlines()
                if re.match(r"^\s*[0-9a-f]+:\t(?:[0-9a-f]{2} )+\s*$",
                            line)]
        self.assertEqual(len(cont), 7)
        self.assertEqual(len(tool.strict_lines(packet_text())), 145)

    def test_allowances_do_not_drop_malformed_lines(self):
        text = packet_text()
        wide = ' 63bc4b8:\t64 48 8b 04 25 28 00 \tmov    %fs:0x28,%rax'
        mutations = [
            text + " 63bc728:\te8 00 00 00 00 \n",
            text + "Disassembly of section .text:\n",
            text + "/path/hl-node:     file format elf64-x86-64\n",
            text + "00000000063bc728 <bogus>:\n",
            text + "\n",
            text.replace(" 63bc494:", "\n 63bc494:", 1),
            text.replace("Disassembly of section .text:\n", "Disassembly of section .text:\nDisassembly of section .text:\n", 1),
            text.replace("file format elf64-x86-64\n", "file format elf64-x86-64\n/path/hl-node:     file format elf64-x86-64\n", 1),
            text.replace("00000000063bc490 <", "00000000063bc490 <bogus>:\n00000000063bc490 <", 1),
            text.replace("00000000063bc490 <", "00000000063bc491 <", 1),
            text.replace("/home/hatch/workspace/hl-wt-calls311-115/artifacts/node/115/hl-node:     file format elf64-x86-64\n", "Disassembly of section .text:\n", 1).replace("Disassembly of section .text:\n\n00000000063bc490", "/home/hatch/workspace/hl-wt-calls311-115/artifacts/node/115/hl-node:     file format elf64-x86-64\n\n00000000063bc490", 1),
            text.replace(" 63bc494:", "00000000063bc494 <bogus>:\n 63bc494:", 1),
            " 63bc400:\t00 \n" + text,
            text.replace(' 63bc4bf:\t00 00 \n', ' 63bc4c0:\t00 00 \n', 1),
            wide + "\n" + ' 63bc4bf:\t00 00 00 00 00 00 00 00 ' + "\n" + ' 63bc4c7:\t41 57                \tpush   %r15' + "\n",
            text.replace(' 63bc4bf:\t00 00 \n', '\n 63bc4bf:\t00 00 \n', 1),
            text.replace(' 63bc4bf:\t00 00 \n', 'Disassembly of section .text:\n 63bc4bf:\t00 00 \n', 1),
            ' 63bc490:\t41 57                \tpush   %r15' + "\n" + ' 63bc492:\t00 ' + "\n" + ' 63bc493:\t41 56                \tpush   %r14' + "\n",
            wide + "\n" + ' 63bc4bf:\t00 00 ' + "\n" + ' 63bc4c1:\t00 ' + "\n" + ' 63bc4c2:\t41 57                \tpush   %r15' + "\n",
            text + " 63bc730:\t90\tnop\n",
            text.replace(" 63bc494:", " 63bc495:", 1),
        ]
        for mutated in mutations:
            with self.subTest(mutated=mutated[:60]):
                self.assertNotEqual(mutated, text)
                with self.assertRaises(ValueError):
                    tool.strict_lines(mutated)

    def test_overlapping_and_shown_size_refused(self):
        with self.assertRaisesRegex(
                ValueError, "instruction addresses do not tile"):
            tool.strict_lines(packet_text()
                              + " 63bc723:\t90\tnop\n")
        with self.assertRaises(ValueError):
            tool.strict_lines(
                packet_text()
                + " 63bc728:\t90 90 90 90 90 90 90 90\tnop\n")

    def test_malformed_extra_instruction_refused(self):
        for bogus in (
                " 63bc728:\tE8 00 00 00 00\tcall   63d9880 <bogus>",
                " 63bc728: call 63d9880",
                " 63bc728:\tzz zz\tcall   63d9880",
                "63bc728 call 63d9880",
                " 63bc728:\te8 00\tCALL   63d9880"):
            with self.subTest(bogus=bogus):
                with self.assertRaisesRegex(
                        ValueError,
                        "not a strict objdump instruction line"):
                    tool.strict_lines(packet_text().rstrip("\n")
                                      + "\n" + bogus + "\n")

    def test_duplicate_and_shuffled_addresses_refused(self):
        for text in (GOOD + "\n" + GOOD + "\n",
                     NEXT + "\n" + GOOD + "\n"):
            with self.assertRaisesRegex(
                    ValueError, "instruction addresses do not tile"):
                tool.strict_lines(text)

    def test_non_str_text_refused(self):
        for bad in (b"", None, 145, [GOOD]):
            with self.assertRaisesRegex(
                    ValueError, "objdump text must be exact"):
                tool.strict_lines(bad)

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
            data = (PACKET / name.strip().lstrip("*")).resolve().read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), digest)
        rec = json.loads(
            (PACKET / "records.json").read_text(encoding="utf-8"))
        self.assertIs(type(rec["exhibits"][0]["strict"]), int)
        self.assertEqual(rec["exhibits"][0]["strict"], 145)
        self.assertEqual(rec["exhibits"][0]["bytes"], 664)
        self.assertEqual(rec["exhibits"][0]["range"],
                         "0x63bc490..0x63bc728")
        self.assertEqual(rec["census"]["strict"], 145)
        self.assertEqual(rec["census"]["calls_total"], 3)
        self.assertEqual(len((PACKET / (NAME + ".hex")).read_bytes()),
                         664)
        self.assertEqual(0x63bc728 - 0x63bc490, 664)

    def test_merged_check_guards_preserved(self):
        before = (tool.PASS, len(tool.FAILURES))
        tool.check("strict-lines positive control", True)
        self.assertEqual(tool.PASS, before[0] + 1)
        for call in (lambda: tool.check(123, True),
                     lambda: tool.check("x", 1),
                     lambda: tool.check("x", True, 1.5)):
            with self.assertRaises(ValueError):
                call()
        self.assertEqual(len(tool.FAILURES), before[1])


if __name__ == "__main__":
    unittest.main()

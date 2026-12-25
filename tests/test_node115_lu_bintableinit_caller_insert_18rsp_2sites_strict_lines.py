import collections
import hashlib
import json
import re
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_lu_bintableinit_caller_insert_18rsp_2sites as tool  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-bintableinit-caller-2sites-insert-18rsp")
NAME = "bintableinit_caller_insert_18rsp_2sites"
GOOD = ' 63d4289:\t41 56                \tpush   %r14'
NEXT = ' 63d428b:\t41 55                \tpush   %r13'


def packet_text():
    return (PACKET / (NAME + ".objdump.txt")).read_text(encoding="utf-8")


class StrictLinesTest(unittest.TestCase):
    def test_real_packet_positive_control(self):
        lines = tool.strict_lines(packet_text())
        self.assertEqual(len(lines), 102)
        self.assertEqual(tool.addr_of(lines[0]), 0x63d4289)
        self.assertEqual(tool.mnemonic_of(lines[0]), "push")
        self.assertEqual(tool.addr_of(lines[-1]), 0x63d4424)
        self.assertEqual(tool.mnemonic_of(lines[-1]), "ret")
        addrs = [tool.addr_of(line) for line in lines]
        self.assertEqual(addrs, sorted(set(addrs)))
        calls = [line for line in lines
                 if tool.mnemonic_of(line) == "call"]
        self.assertEqual(len(calls), 9)
        self.assertEqual(
            collections.Counter(
                re.search(r"\tcall\s+([0-9a-f]+)", line).group(1)
                for line in calls),
            {'63d9880': 2, '63d3eee': 1, '63d3b3d': 1, '6364880': 1, '63d3f0e': 1, '63d4048': 1, '63d39a0': 1, '63f0d70': 1})
        self.assertEqual(
            [tool.addr_of(line) for line in lines
             if tool.mnemonic_of(line) == "ret"],
            [0x63d4424])
        self.assertEqual(
            sorted(tool.addr_of(line) for line in calls
                   if re.search(r"\tcall\s+63d9880\b", line)),
            [0x63d431c, 0x63d4358])

    def test_banner_and_continuation_lines_allowed(self):
        wide = ' 63d429e:\t64 48 8b 04 25 28 00 \tmov    %fs:0x28,%rax'
        after = ' 63d42a7:\t48 89 84 24 98 01 00 \tmov    %rax,0x198(%rsp)'
        text = ("\n/path/hl-node:     file format elf64-x86-64\n\n"
                "Disassembly of section .text:\n\n"
                "00000000063d429e <sym+0x1>:\n"
                + wide + "\n" + ' 63d42a5:\t00 00 ' + "\n" + after + "\n"
                + ' 63d42ae:\t00 ' + "\n")
        self.assertEqual(tool.strict_lines(text), [wide, after])
        cont = [line for line in packet_text().splitlines()
                if re.match(r"^\s*[0-9a-f]+:\t(?:[0-9a-f]{2} )+\s*$",
                            line)]
        self.assertEqual(len(cont), 6)
        self.assertEqual(len(tool.strict_lines(packet_text())), 102)
        self.assertEqual(
            len(tool._strict_tuples(packet_text().splitlines())), 102)

    def test_allowances_do_not_drop_malformed_lines(self):
        text = packet_text()
        wide = ' 63d429e:\t64 48 8b 04 25 28 00 \tmov    %fs:0x28,%rax'
        mutations = [
            text + " 63d4425:\te8 00 00 00 00 \n",
            text + "Disassembly of section .text:\n",
            text + "/path/hl-node:     file format elf64-x86-64\n",
            text + "00000000063d4425 <bogus>:\n",
            text + "\n",
            text.replace(" 63d428b:", "\n 63d428b:", 1),
            text.replace("Disassembly of section .text:\n", "Disassembly of section .text:\nDisassembly of section .text:\n", 1),
            text.replace("file format elf64-x86-64\n", "file format elf64-x86-64\n/path/hl-node:     file format elf64-x86-64\n", 1),
            text.replace("00000000063d4289 <", "00000000063d4289 <bogus>:\n00000000063d4289 <", 1),
            text.replace("00000000063d4289 <", "00000000063d428a <", 1),
            text.replace("artifacts/node/115/hl-node:     file format elf64-x86-64\n", "Disassembly of section .text:\n", 1).replace("Disassembly of section .text:\n\n00000000063d4289", "artifacts/node/115/hl-node:     file format elf64-x86-64\n\n00000000063d4289", 1),
            text.replace(" 63d428b:", "00000000063d428b <bogus>:\n 63d428b:", 1),
            " 63d4100:\t00 \n" + text,
            text.replace(' 63d42a5:\t00 00 \n', ' 63d42a6:\t00 00 \n', 1),
            wide + "\n" + ' 63d42a5:\t00 00 00 00 00 00 00 00 ' + "\n" + ' 63d42ad:\t41 56                \tpush   %r14' + "\n",
            text.replace(' 63d42a5:\t00 00 \n', '\n 63d42a5:\t00 00 \n', 1),
            text.replace(' 63d42a5:\t00 00 \n', 'Disassembly of section .text:\n 63d42a5:\t00 00 \n', 1),
            ' 63d4289:\t41 56                \tpush   %r14' + "\n" + ' 63d428b:\t00 ' + "\n" + ' 63d428c:\t41 56                \tpush   %r14' + "\n",
            wide + "\n" + ' 63d42a5:\t00 00 ' + "\n" + ' 63d42a7:\t00 ' + "\n" + ' 63d42a8:\t41 56                \tpush   %r14' + "\n",
            text + " 63d442d:\t90\tnop\n",
            text.replace(" 63d428b:", " 63d428c:", 1),
        ]
        for mutated in mutations:
            with self.subTest(mutated=mutated[:60]):
                self.assertNotEqual(mutated, text)
                with self.assertRaises(ValueError):
                    tool.strict_lines(mutated)
                if mutated.splitlines() != text.splitlines():
                    with self.assertRaises(ValueError):
                        tool._strict_tuples(mutated.splitlines())

    def test_overlapping_and_shown_size_refused(self):
        with self.assertRaisesRegex(
                ValueError, "instruction addresses do not tile"):
            tool.strict_lines(packet_text()
                              + " 63d4424:\t90\tnop\n")
        with self.assertRaises(ValueError):
            tool.strict_lines(
                packet_text()
                + " 63d4425:\t90 90 90 90 90 90 90 90\tnop\n")

    def test_malformed_extra_instruction_refused(self):
        for bogus in (
                " 63d4425:\tE8 00 00 00 00\tcall   63d9880 <bogus>",
                " 63d4425: call 63d9880",
                " 63d4425:\tzz zz\tcall   63d9880",
                "63d4425 call 63d9880",
                " 63d4425:\te8 00\tCALL   63d9880"):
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
        for bad in (b"", None, 102, [GOOD]):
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
        self.assertEqual(rec["exhibits"][0]["strict"], 102)
        self.assertEqual(rec["exhibits"][0]["bytes"], 412)
        self.assertEqual(rec["exhibits"][0]["range"],
                         "0x63d4289..0x63d4425")
        self.assertEqual(rec["exhibits"][0]["calls_total"], 9)
        self.assertEqual(rec["exhibits"][0]["ret"], 1)
        self.assertEqual(rec["exhibits"][0]["bin_table_init_sites"],
                         ["0x63d431c", "0x63d4358"])
        self.assertEqual(len((PACKET / (NAME + ".hex")).read_bytes()),
                         412)
        self.assertEqual(0x63d4425 - 0x63d4289, 412)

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

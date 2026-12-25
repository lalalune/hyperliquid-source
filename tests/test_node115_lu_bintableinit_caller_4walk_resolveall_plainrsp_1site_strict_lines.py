import collections
import hashlib
import json
import re
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_lu_bintableinit_caller_4walk_resolveall_plainrsp_1site as tool  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-bintableinit-caller-1site-4walk-resolveall-plainrsp")
NAME = "bintableinit_caller_4walk_resolveall_plainrsp_1site"
GOOD = ' 63afc60:\tf3 0f 1e fa          \tendbr64'
NEXT = ' 63afc64:\t41 57                \tpush   %r15'


def packet_text():
    return (PACKET / (NAME + ".objdump.txt")).read_text(encoding="utf-8")


class StrictLinesTest(unittest.TestCase):
    def test_real_packet_positive_control(self):
        lines = tool.strict_lines(packet_text())
        self.assertEqual(len(lines), 342)
        self.assertEqual(tool.addr_of(lines[0]), 0x63afc60)
        self.assertEqual(tool.mnemonic_of(lines[0]), "endbr64")
        self.assertEqual(tool.addr_of(lines[-1]), 0x63b031f)
        self.assertEqual(tool.mnemonic_of(lines[-1]), "call")
        addrs = [tool.addr_of(line) for line in lines]
        self.assertEqual(addrs, sorted(set(addrs)))
        calls = [line for line in lines
                 if tool.mnemonic_of(line) == "call"]
        self.assertEqual(len(calls), 6)
        self.assertEqual(
            collections.Counter(
                re.search(r"\tcall\s+([0-9a-f]+)", line).group(1)
                for line in calls),
            {'63d9700': 4, '63d9880': 1, '63f0d70': 1})
        self.assertEqual(
            [tool.addr_of(line) for line in lines
             if tool.mnemonic_of(line) == "ret"],
            [0x63afe10])
        self.assertEqual(
            sorted(tool.addr_of(line) for line in calls
                   if re.search(r"\tcall\s+63d9880\b", line)),
            [0x63afe1e])

    def test_banner_and_continuation_lines_allowed(self):
        wide = ' 63afc8b:\t64 48 8b 04 25 28 00 \tmov    %fs:0x28,%rax'
        after = ' 63afc94:\t48 89 84 24 88 01 00 \tmov    %rax,0x188(%rsp)'
        text = ("\n/path/hl-node:     file format elf64-x86-64\n\n"
                "Disassembly of section .text:\n\n"
                "00000000063afc8b <sym+0x1>:\n"
                + wide + "\n" + ' 63afc92:\t00 00 ' + "\n" + after + "\n"
                + ' 63afc9b:\t00 ' + "\n")
        self.assertEqual(tool.strict_lines(text), [wide, after])
        cont = [line for line in packet_text().splitlines()
                if re.match(r"^\s*[0-9a-f]+:\t(?:[0-9a-f]{2} )+\s*$",
                            line)]
        self.assertEqual(len(cont), 8)
        self.assertEqual(len(tool.strict_lines(packet_text())), 342)

    def test_allowances_do_not_drop_malformed_lines(self):
        text = packet_text()
        wide = ' 63afc8b:\t64 48 8b 04 25 28 00 \tmov    %fs:0x28,%rax'
        mutations = [
            text + " 63b0324:\te8 00 00 00 00 \n",
            text + "Disassembly of section .text:\n",
            text + "/path/hl-node:     file format elf64-x86-64\n",
            text + "00000000063b0324 <bogus>:\n",
            text + "\n",
            text.replace(" 63afc64:", "\n 63afc64:", 1),
            text.replace("Disassembly of section .text:\n", "Disassembly of section .text:\nDisassembly of section .text:\n", 1),
            text.replace("file format elf64-x86-64\n", "file format elf64-x86-64\n/path/hl-node:     file format elf64-x86-64\n", 1),
            text.replace("00000000063afc60 <", "00000000063afc60 <bogus>:\n00000000063afc60 <", 1),
            text.replace("00000000063afc60 <", "00000000063afc61 <", 1),
            text.replace("artifacts/node/115/hl-node:     file format elf64-x86-64\n", "Disassembly of section .text:\n", 1).replace("Disassembly of section .text:\n\n00000000063afc60", "artifacts/node/115/hl-node:     file format elf64-x86-64\n\n00000000063afc60", 1),
            text.replace(" 63afc64:", "00000000063afc64 <bogus>:\n 63afc64:", 1),
            " 63afb00:\t00 \n" + text,
            text.replace(' 63afc92:\t00 00 \n', ' 63afc93:\t00 00 \n', 1),
            wide + "\n" + ' 63afc92:\t00 00 00 00 00 00 00 00 ' + "\n" + ' 63afc9a:\t41 56                \tpush   %r14' + "\n",
            text.replace(' 63afc92:\t00 00 \n', '\n 63afc92:\t00 00 \n', 1),
            text.replace(' 63afc92:\t00 00 \n', 'Disassembly of section .text:\n 63afc92:\t00 00 \n', 1),
            ' 63afc64:\t41 57                \tpush   %r15' + "\n" + ' 63afc66:\t00 ' + "\n" + ' 63afc67:\t41 56                \tpush   %r14' + "\n",
            wide + "\n" + ' 63afc92:\t00 00 ' + "\n" + ' 63afc94:\t00 ' + "\n" + ' 63afc95:\t41 56                \tpush   %r14' + "\n",
            text + " 63b032c:\t90\tnop\n",
            text.replace(" 63afc64:", " 63afc65:", 1),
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
                              + " 63b031f:\t90\tnop\n")
        with self.assertRaises(ValueError):
            tool.strict_lines(
                packet_text()
                + " 63b0324:\t90 90 90 90 90 90 90 90\tnop\n")

    def test_malformed_extra_instruction_refused(self):
        for bogus in (
                " 63b0324:\tE8 00 00 00 00\tcall   63d9880 <bogus>",
                " 63b0324: call 63d9880",
                " 63b0324:\tzz zz\tcall   63d9880",
                "63b0324 call 63d9880",
                " 63b0324:\te8 00\tCALL   63d9880"):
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
        for bad in (b"", None, 342, [GOOD]):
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
        self.assertEqual(rec["exhibits"][0]["strict"], 342)
        self.assertEqual(rec["exhibits"][0]["bytes"], 1732)
        self.assertEqual(rec["exhibits"][0]["range"],
                         "0x63afc60..0x63b0324")
        self.assertEqual(rec["census"]["strict"], 342)
        self.assertEqual(rec["census"]["calls_total"], 6)
        self.assertEqual(len((PACKET / (NAME + ".hex")).read_bytes()),
                         1732)
        self.assertEqual(0x63b0324 - 0x63afc60, 1732)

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

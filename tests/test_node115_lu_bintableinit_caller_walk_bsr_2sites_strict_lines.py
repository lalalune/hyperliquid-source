import collections
import hashlib
import json
import re
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_lu_bintableinit_caller_walk_bsr_2sites as tool  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-bintableinit-caller-2sites-walk-bsr")
NAME = "bintableinit_caller_walk_bsr_2sites"
GOOD = ' 63ed8b0:\tf3 0f 1e fa          \tendbr64'
NEXT = ' 63ed8b4:\t41 57                \tpush   %r15'
WIDE = ' 63ed8cf:\t64 48 8b 04 25 28 00 \tmov    %fs:0x28,%rax'


def packet_text():
    return (PACKET / (NAME + ".objdump.txt")).read_text(encoding="utf-8")


class StrictLinesTest(unittest.TestCase):
    def test_real_packet_positive_control(self):
        lines = tool.strict_lines(packet_text())
        self.assertEqual(len(lines), 338)
        self.assertEqual(tool.addr_of(lines[0]), 0x63ED8B0)
        self.assertEqual(tool.mnemonic_of(lines[0]), "endbr64")
        self.assertEqual(tool.addr_of(lines[-1]), 0x63EDF00)
        self.assertEqual(tool.mnemonic_of(lines[-1]), "call")
        addrs = [tool.addr_of(line) for line in lines]
        self.assertEqual(addrs, sorted(set(addrs)))
        calls = [line for line in lines
                 if tool.mnemonic_of(line) == "call"]
        self.assertEqual(len(calls), 13)
        self.assertEqual(
            collections.Counter(
                re.search(r"\tcall\s+([0-9a-f]+)", line).group(1)
                for line in calls),
            {'63ec4c0': 2, '634ebb0': 2, '63d9880': 2, '63d9700': 2,
             '6365150': 1, '63e91c0': 1, '6352fc0': 1, '63ec7a0': 1,
             '63f0d70': 1})
        self.assertEqual(
            [tool.addr_of(line) for line in lines
             if tool.mnemonic_of(line) == "ret"],
            [0x63EDADD])
        self.assertEqual(
            sorted(tool.addr_of(line) for line in calls
                   if re.search(r"\tcall\s+63d9880\b", line)),
            [0x63EDB88, 0x63EDC65])

    def test_banner_and_continuation_lines_allowed(self):
        after = ' 63ed8d8:\t48 89 84 24 98 01 00 \tmov    %rax,0x198(%rsp)'
        text = ("\n/path/hl-node:     file format elf64-x86-64\n\n"
                "Disassembly of section .text:\n\n"
                "00000000063ed8cf <sym+0x1>:\n"
                + WIDE + "\n" + ' 63ed8d6:\t00 00 ' + "\n" + after + "\n")
        self.assertEqual(tool.strict_lines(text), [WIDE, after])
        cont = [line for line in packet_text().splitlines()
                if re.match(r"^\s*[0-9a-f]+:\t(?:[0-9a-f]{2} )+\s*$",
                            line)]
        self.assertEqual(len(cont), 11)
        self.assertEqual(len(tool.strict_lines(packet_text())), 338)

    def test_allowances_do_not_drop_malformed_lines(self):
        text = packet_text()
        mutations = [
            text + " 63edf05:\te8 00 00 00 00 \n",
            text + "Disassembly of section .text:\n",
            text + "/path/hl-node:     file format elf64-x86-64\n",
            text + "00000000063edf05 <bogus>:\n",
            text + "\n",
            text.replace(" 63ed8b4:", "\n 63ed8b4:", 1),
            text.replace("Disassembly of section .text:\n", "Disassembly of section .text:\nDisassembly of section .text:\n", 1),
            text.replace("file format elf64-x86-64\n", "file format elf64-x86-64\n/path/hl-node:     file format elf64-x86-64\n", 1),
            text.replace("00000000063ed8b0 <", "00000000063ed8b0 <bogus>:\n00000000063ed8b0 <", 1),
            text.replace("00000000063ed8b0 <", "00000000063ed8b1 <", 1),
            text.replace("artifacts/node/115/hl-node:     file format elf64-x86-64\n", "Disassembly of section .text:\n", 1).replace("\n\n\nDisassembly of section .text:\n\n00000000063ed8b0", "\n\n\nartifacts/node/115/hl-node:     file format elf64-x86-64\n\n00000000063ed8b0", 1),
            text.replace(" 63ed8b4:", "00000000063ed8b4 <bogus>:\n 63ed8b4:", 1),
            " 63ed000:\t00 \n" + text,
            text.replace(' 63ed8d6:\t00 00 \n', ' 63ed8d7:\t00 00 \n', 1),
            WIDE + "\n" + ' 63ed8d6:\t00 00 00 00 00 00 00 00 ' + "\n" + ' 63ed8de:\t41 56                \tpush   %r14' + "\n",
            text.replace(' 63ed8d6:\t00 00 \n', '\n 63ed8d6:\t00 00 \n', 1),
            text.replace(' 63ed8d6:\t00 00 \n', 'Disassembly of section .text:\n 63ed8d6:\t00 00 \n', 1),
            ' 63ed8b4:\t41 57                \tpush   %r15' + "\n" + ' 63ed8b6:\t00 ' + "\n" + ' 63ed8b7:\t41 56                \tpush   %r14' + "\n",
            WIDE + "\n" + ' 63ed8d6:\t00 ' + "\n" + ' 63ed8d7:\t00 ' + "\n" + ' 63ed8d8:\t41 56                \tpush   %r14' + "\n",
            text + " 63edf0d:\t90\tnop\n",
            text.replace(" 63ed8b4:", " 63ed8b5:", 1),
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
                              + " 63edf00:\t90\tnop\n")
        with self.assertRaises(ValueError):
            tool.strict_lines(
                packet_text()
                + " 63edf05:\t90 90 90 90 90 90 90 90\tnop\n")

    def test_malformed_extra_instruction_refused(self):
        for bogus in (
                " 63edf05:\tE8 00 00 00 00\tcall   63d9880 <bogus>",
                " 63edf05: call 63d9880",
                " 63edf05:\tzz zz\tcall   63d9880",
                "63edf05 call 63d9880",
                " 63edf05:\te8 00\tCALL   63d9880"):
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
        for bad in (b"", None, 338, [GOOD]):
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
        self.assertEqual(rec["exhibits"][0]["strict"], 338)
        self.assertEqual(rec["exhibits"][0]["bytes"], 1621)
        self.assertEqual(rec["exhibits"][0]["range"],
                         "0x63ed8b0..0x63edf05")
        self.assertEqual(rec["exhibits"][0]["calls_total"], 13)
        self.assertEqual(rec["exhibits"][0]["ret"], 1)
        self.assertEqual(rec["exhibits"][0]["bin_table_init_sites"],
                         ["0x63edb88", "0x63edc65"])
        self.assertEqual(len((PACKET / (NAME + ".hex")).read_bytes()),
                         1621)
        self.assertEqual(0x63EDF05 - 0x63ED8B0, 1621)

    def test_merged_check_guards_preserved(self):
        before = (tool.PASS, tool.FAIL)
        tool.check("strict-lines positive control", True)
        self.assertEqual(tool.PASS, before[0] + 1)
        for call in (lambda: tool.check(123, True),
                     lambda: tool.check("x", 1),
                     lambda: tool.check("x", True, 1.5)):
            with self.assertRaises(ValueError):
                call()
        self.assertEqual(tool.FAIL, before[1])


if __name__ == "__main__":
    unittest.main()

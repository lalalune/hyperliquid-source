import collections
import hashlib
import json
import re
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_lu_miss_caller_1site_dispatch3 as tool  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-miss-caller-1site-dispatch3")
NAME = "lu_miss_caller_1site_dispatch3"
GOOD = ' 63577f0:\tf3 0f 1e fa          \tendbr64'
NEXT = ' 63577f4:\t41 57                \tpush   %r15'


def packet_text():
    return (PACKET / (NAME + ".objdump.txt")).read_text(encoding="utf-8")


class StrictLinesTest(unittest.TestCase):
    def test_real_packet_positive_control(self):
        lines = tool.strict_lines(packet_text())
        self.assertEqual(len(lines), 2679)
        self.assertEqual(tool.addr_of(lines[0]), 0x63577f0)
        self.assertEqual(tool.mnemonic_of(lines[0]), "endbr64")
        self.assertEqual(tool.addr_of(lines[-1]), 0x635a781)
        self.assertEqual(tool.mnemonic_of(lines[-1]), "jmp")
        addrs = [tool.addr_of(line) for line in lines]
        self.assertEqual(addrs, sorted(set(addrs)))
        calls = [line for line in lines
                 if tool.mnemonic_of(line) == "call"]
        self.assertEqual(len(calls), 132)
        self.assertEqual(
            collections.Counter(
                re.search(r"\tcall\s+([0-9a-f]+)", line).group(1)
                for line in calls
                if re.search(r"\tcall\s+[0-9a-f]+", line)),
            {'63ef8e0': 1, '63b7240': 1, '63c3890': 2, '63c2f00': 2, '63c3b00': 2, '6364880': 13, '63be540': 2, '63eec80': 2, '63bf5b6': 2, '63f0bf0': 2, '63e9cd0': 12, '63e9c40': 4, '63c2e80': 2, '6365150': 8, '63f0a90': 11, '63ed8b0': 8, '634ebb0': 10, '63495b0': 1, '634f0b0': 1, '63f0ad0': 1, '6353610': 10, '6362f90': 2, '63f1ad0': 2, '6364420': 2, '6364410': 2, '6364400': 2, '63edf10': 4, '63bd2c0': 8, '63c3780': 2, '6352fc0': 2, '63f0d70': 1, '634f8e0': 2, '63ec4c0': 2, '6360ed0': 2, '63d9700': 1})
        self.assertEqual(
            [tool.addr_of(line) for line in lines
             if tool.mnemonic_of(line) == "ret"],
            [0x6357e19])
        self.assertEqual(
            sorted(tool.addr_of(line) for line in calls
                   if re.search(r"\tcall\s+63d9700\b", line)),
            [0x635a6cd])

    def test_banner_and_continuation_lines_allowed(self):
        wide = ' 635780b:\t64 48 8b 04 25 28 00 \tmov    %fs:0x28,%rax'
        after = ' 6357814:\t48 89 84 24 98 00 00 \tmov    %rax,0x98(%rsp)'
        text = ("\n/path/hl-node:     file format elf64-x86-64\n\n"
                "Disassembly of section .text:\n\n"
                "000000000635780b <sym+0x1>:\n"
                + wide + "\n" + ' 6357812:\t00 00 ' + "\n" + after + "\n"
                + ' 635781b:\t00 ' + "\n")
        self.assertEqual(tool.strict_lines(text), [wide, after])
        cont = [line for line in packet_text().splitlines()
                if re.match(r"^\s*[0-9a-f]+:\t(?:[0-9a-f]{2} )+\s*$",
                            line)]
        self.assertEqual(len(cont), 53)
        self.assertEqual(len(tool.strict_lines(packet_text())), 2679)

    def test_allowances_do_not_drop_malformed_lines(self):
        text = packet_text()
        wide = ' 635780b:\t64 48 8b 04 25 28 00 \tmov    %fs:0x28,%rax'
        mutations = [
            text + " 635a786:\te8 00 00 00 00 \n",
            text + "Disassembly of section .text:\n",
            text + "/path/hl-node:     file format elf64-x86-64\n",
            text + "000000000635a786 <bogus>:\n",
            text + "\n",
            text.replace(" 63577f4:", "\n 63577f4:", 1),
            text.replace("Disassembly of section .text:\n", "Disassembly of section .text:\nDisassembly of section .text:\n", 1),
            text.replace("file format elf64-x86-64\n", "file format elf64-x86-64\n/path/hl-node:     file format elf64-x86-64\n", 1),
            text.replace("00000000063577f0 <", "00000000063577f0 <bogus>:\n00000000063577f0 <", 1),
            text.replace("00000000063577f0 <", "00000000063577f1 <", 1),
            text.replace("/home/hatch/workspace/hyperliquid-source/artifacts/node/115/hl-node:     file format elf64-x86-64\n", "Disassembly of section .text:\n", 1).replace("Disassembly of section .text:\n\n00000000063577f0", "/path/hl-node:     file format elf64-x86-64\n\n00000000063577f0", 1),
            text.replace(" 63577f4:", "00000000063577f4 <bogus>:\n 63577f4:", 1),
            " 6357700:\t00 \n" + text,
            text.replace(' 6357812:\t00 00 \n', ' 6357813:\t00 00 \n', 1),
            wide + "\n" + ' 6357812:\t00 00 00 00 00 00 00 00 ' + "\n" + ' 635781a:\t41 57                \tpush   %r15' + "\n",
            text.replace(' 6357812:\t00 00 \n', '\n 6357812:\t00 00 \n', 1),
            text.replace(' 6357812:\t00 00 \n', 'Disassembly of section .text:\n 6357812:\t00 00 \n', 1),
            ' 63577f0:\tf3 0f 1e fa          \tendbr64' + "\n" + ' 63577f4:\t00 ' + "\n" + ' 63577f5:\t41 57                \tpush   %r15' + "\n",
            wide + "\n" + ' 6357812:\t00 00 ' + "\n" + ' 6357814:\t00 ' + "\n" + ' 6357815:\t41 57                \tpush   %r15' + "\n",
            text + " 635a78e:\t90\tnop\n",
            text.replace(" 63577f4:", " 63577f5:", 1),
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
                              + " 635a781:\t90\tnop\n")
        with self.assertRaises(ValueError):
            tool.strict_lines(
                packet_text()
                + " 635a786:\t90 90 90 90 90 90 90 90\tnop\n")

    def test_malformed_extra_instruction_refused(self):
        for bogus in (
                " 635a786:\tE8 00 00 00 00\tcall   63d9700 <bogus>",
                " 635a786: call 63d9700",
                " 635a786:\tzz zz\tcall   63d9700",
                "635a786 call 63d9700",
                " 635a786:\te8 00\tCALL   63d9700"):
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
        for bad in (b"", None, 2679, [GOOD]):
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
        self.assertIs(type(rec["exhibits"][1]["strict"]), int)
        self.assertEqual(rec["exhibits"][1]["strict"], 2679)
        self.assertEqual(rec["exhibits"][0]["bytes"], 12182)
        self.assertEqual(rec["exhibits"][0]["range"],
                         "0x63577f0..0x635a786")
        self.assertEqual(rec["window"]["strict"], 2679)
        self.assertEqual(rec["window"]["bytes"], 12182)
        self.assertEqual(rec["calls"]["total"], 132)
        self.assertEqual(rec["lu_miss_sites"][0]["site"], "0x635a6cd")
        self.assertEqual(len((PACKET / (NAME + ".hex")).read_bytes()),
                         12182)
        self.assertEqual(0x635a786 - 0x63577f0, 12182)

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

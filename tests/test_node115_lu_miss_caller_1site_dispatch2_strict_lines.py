import collections
import hashlib
import json
import re
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_lu_miss_caller_1site_dispatch2 as tool  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-miss-caller-1site-dispatch2")
NAME = "lu_miss_caller_1site_dispatch2"
GOOD = ' 6355900:\tf3 0f 1e fa          \tendbr64'
NEXT = ' 6355904:\t41 57                \tpush   %r15'


def packet_text():
    return (PACKET / (NAME + ".objdump.txt")).read_text(encoding="utf-8")


class StrictLinesTest(unittest.TestCase):
    def test_real_packet_positive_control(self):
        lines = tool.strict_lines(packet_text())
        self.assertEqual(len(lines), 1717)
        self.assertEqual(tool.addr_of(lines[0]), 0x6355900)
        self.assertEqual(tool.mnemonic_of(lines[0]), "endbr64")
        self.assertEqual(tool.addr_of(lines[-1]), 0x63577dd)
        self.assertEqual(tool.mnemonic_of(lines[-1]), "jmp")
        addrs = [tool.addr_of(line) for line in lines]
        self.assertEqual(addrs, sorted(set(addrs)))
        calls = [line for line in lines
                 if tool.mnemonic_of(line) == "call"]
        self.assertEqual(len(calls), 111)
        self.assertEqual(
            collections.Counter(
                re.search(r"\tcall\s+([0-9a-f]+)", line).group(1)
                for line in calls),
            {'6364880': 13, '63f0a90': 12, '63e9cd0': 12, '6353610': 10, '63bd2c0': 8, '634ebb0': 6, '6365150': 4, '63e9c40': 4, '63edf10': 4, '63c3890': 2, '63c2f00': 2, '63c3b00': 2, '63c2e80': 2, '63f0ad0': 2, '63eec80': 2, '63be540': 2, '63f1ad0': 2, '6364420': 2, '6364410': 2, '6364400': 2, '6362f90': 2, '6352fc0': 2, '63c3780': 2, '63ec4c0': 2, '6360ed0': 2, '63ef8e0': 1, '63b7240': 1, '634f0b0': 1, '63495b0': 1, '63f0d70': 1, '63d9700': 1})
        self.assertEqual(
            [tool.addr_of(line) for line in lines
             if tool.mnemonic_of(line) == "ret"],
            [0x6355aa8])
        self.assertEqual(
            sorted(tool.addr_of(line) for line in calls
                   if re.search(r"\tcall\s+63d9700\b", line)),
            [0x635774a])

    def test_banner_and_continuation_lines_allowed(self):
        wide = ' 63495c6:\t48 81 e6 00 00 00 c0 \tand    $0xffffffffc0000000,%rsi'
        after = ' 63495cf:\t48 89 84 24 98 01 00 \tmov    %rax,0x198(%rsp)'
        text = ("\n/path/hl-node:     file format elf64-x86-64\n\n"
                "Disassembly of section .text:\n\n"
                "00000000063495c6 <sym+0x1>:\n"
                + wide + "\n" + ' 63495cd:\t00 00 ' + "\n" + after + "\n"
                + ' 63495d6:\t00 ' + "\n")
        self.assertEqual(tool.strict_lines(text), [wide, after])
        cont = [line for line in packet_text().splitlines()
                if re.match(r"^\s*[0-9a-f]+:\t(?:[0-9a-f]{2} )+\s*$",
                            line)]
        self.assertEqual(len(cont), 58)
        self.assertEqual(len(tool.strict_lines(packet_text())), 1717)

    def test_allowances_do_not_drop_malformed_lines(self):
        text = packet_text()
        wide = ' 63495c6:\t48 81 e6 00 00 00 c0 \tand    $0xffffffffc0000000,%rsi'
        mutations = [
            text + " 63577e2:\te8 00 00 00 00 \n",
            text + "Disassembly of section .text:\n",
            text + "/path/hl-node:     file format elf64-x86-64\n",
            text + "00000000063577e2 <bogus>:\n",
            text + "\n",
            text.replace(" 6355904:", "\n 6355904:", 1),
            text.replace("Disassembly of section .text:\n", "Disassembly of section .text:\nDisassembly of section .text:\n", 1),
            text.replace("file format elf64-x86-64\n", "file format elf64-x86-64\n/path/hl-node:     file format elf64-x86-64\n", 1),
            text.replace("0000000006355900 <", "0000000006355900 <bogus>:\n0000000006355900 <", 1),
            text.replace("0000000006355900 <", "0000000006355901 <", 1),
            text.replace("/home/hatch/workspace/hl-wt-calls316-115/artifacts/node/115/hl-node:     file format elf64-x86-64\n", "Disassembly of section .text:\n", 1).replace("Disassembly of section .text:\n\n0000000006355900", "/home/hatch/workspace/hl-wt-calls316-115/artifacts/node/115/hl-node:     file format elf64-x86-64\n\n0000000006355900", 1),
            text.replace(" 6355904:", "0000000006355904 <bogus>:\n 6355904:", 1),
            " 6349000:\t00 \n" + text,
            wide + "\n" + ' 63495ce:\t00 00 ' + "\n" + ' 63495d0:\t41 57                \tpush   %r15' + "\n",
            wide + "\n" + ' 63495cd:\t00 00 00 00 00 00 00 00 ' + "\n" + ' 63495d5:\t41 57                \tpush   %r15' + "\n",
            wide + "\n\n" + ' 63495cd:\t00 00 ' + "\n" + ' 63495cf:\t41 57                \tpush   %r15' + "\n",
            wide + "\nDisassembly of section .text:\n" + ' 63495cd:\t00 00 ' + "\n" + ' 63495cf:\t41 57                \tpush   %r15' + "\n",
            GOOD + "\n" + ' 6355904:\t00 ' + "\n" + ' 6355905:\t41 57                \tpush   %r15' + "\n",
            wide + "\n" + ' 63495cd:\t00 00 ' + "\n" + ' 63495cf:\t00 ' + "\n" + ' 63495d0:\t41 57                \tpush   %r15' + "\n",
            text + " 63577ea:\t90\tnop\n",
            text.replace(" 63577dd:", " 63577de:", 1),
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
                              + " 63577dd:\t90\tnop\n")
        with self.assertRaises(ValueError):
            tool.strict_lines(
                packet_text()
                + " 63577e2:\t90 90 90 90 90 90 90 90\tnop\n")

    def test_malformed_extra_instruction_refused(self):
        for bogus in (
                " 63577e2:\tE8 00 00 00 00\tcall   63d9700 <bogus>",
                " 63577e2: call 63d9700",
                " 63577e2:\tzz zz\tcall   63d9700",
                "63577e2 call 63d9700",
                " 63577e2:\te8 00\tCALL   63d9700"):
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
        for bad in (b"", None, 100, [GOOD]):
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
        self.assertIs(type(rec["window"]["strict"]), int)
        self.assertEqual(rec["window"]["strict"], 1717)
        self.assertEqual(rec["window"]["bytes"], 7906)
        self.assertEqual(rec["window"]["range"],
                         "0x6355900..0x63577e2")
        self.assertEqual(rec["sites"]["lu_miss"], 1)
        self.assertEqual(len((PACKET / (NAME + ".hex")).read_bytes()),
                         7906)
        self.assertEqual(0x63577e2 - 0x6355900, 7906)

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

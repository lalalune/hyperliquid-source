import collections
import hashlib
import json
import re
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_lu_miss_caller_1site_direct as tool  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-miss-caller-1site-direct")
NAME = "lu_miss_caller_1site_direct"
GOOD = ' 63d4048:\t48 89 f0             \tmov    %rsi,%rax'
NEXT = ' 63d404b:\t48 89 d6             \tmov    %rdx,%rsi'


def packet_text():
    return (PACKET / (NAME + ".objdump.txt")).read_text(encoding="utf-8")


class StrictLinesTest(unittest.TestCase):
    def test_real_packet_positive_control(self):
        lines = tool.strict_lines(packet_text())
        self.assertEqual(len(lines), 76)
        self.assertEqual(tool.addr_of(lines[0]), 0x63d4048)
        self.assertEqual(tool.mnemonic_of(lines[0]), "mov")
        self.assertEqual(tool.addr_of(lines[-1]), 0x63d4170)
        self.assertEqual(tool.mnemonic_of(lines[-1]), "ret")
        addrs = [tool.addr_of(line) for line in lines]
        self.assertEqual(addrs, sorted(set(addrs)))
        calls = [line for line in lines
                 if tool.mnemonic_of(line) == "call"]
        self.assertEqual(len(calls), 1)
        self.assertEqual(
            collections.Counter(
                re.search(r"\tcall\s+([0-9a-f]+)", line).group(1)
                for line in calls),
            {'63d9700': 1})
        self.assertEqual(
            [tool.addr_of(line) for line in lines
             if tool.mnemonic_of(line) == "ret"],
            [0x63d4170])
        self.assertEqual(
            sorted(tool.addr_of(line) for line in calls
                   if re.search(r"\tcall\s+63d9700\b", line)),
            [0x63d4127])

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
        self.assertEqual(len(cont), 1)
        self.assertEqual(len(tool.strict_lines(packet_text())), 76)

    def test_allowances_do_not_drop_malformed_lines(self):
        text = packet_text()
        wide = ' 63495c6:\t48 81 e6 00 00 00 c0 \tand    $0xffffffffc0000000,%rsi'
        mutations = [
            text + " 63d4171:\te8 00 00 00 00 \n",
            text + "Disassembly of section .text:\n",
            text + "/path/hl-node:     file format elf64-x86-64\n",
            text + "00000000063d4171 <bogus>:\n",
            text + "\n",
            text.replace(" 63d404b:", "\n 63d404b:", 1),
            text.replace("Disassembly of section .text:\n", "Disassembly of section .text:\nDisassembly of section .text:\n", 1),
            text.replace("file format elf64-x86-64\n", "file format elf64-x86-64\n/path/hl-node:     file format elf64-x86-64\n", 1),
            text.replace("00000000063d4048 <", "00000000063d4048 <bogus>:\n00000000063d4048 <", 1),
            text.replace("00000000063d4048 <", "00000000063d4049 <", 1),
            text.replace("artifacts/node/115/hl-node:     file format elf64-x86-64\n", "Disassembly of section .text:\n", 1).replace("Disassembly of section .text:\n\n00000000063d4048", "artifacts/node/115/hl-node:     file format elf64-x86-64\n\n00000000063d4048", 1),
            text.replace(" 63d404b:", "00000000063d404b <bogus>:\n 63d404b:", 1),
            " 6349000:\t00 \n" + text,
            wide + "\n" + ' 63495ce:\t00 00 ' + "\n" + ' 63495d0:\t41 57                \tpush   %r15' + "\n",
            wide + "\n" + ' 63495cd:\t00 00 00 00 00 00 00 00 ' + "\n" + ' 63495d5:\t41 57                \tpush   %r15' + "\n",
            wide + "\n\n" + ' 63495cd:\t00 00 ' + "\n" + ' 63495cf:\t41 57                \tpush   %r15' + "\n",
            wide + "\nDisassembly of section .text:\n" + ' 63495cd:\t00 00 ' + "\n" + ' 63495cf:\t41 57                \tpush   %r15' + "\n",
            GOOD + "\n" + ' 63d404b:\t00 ' + "\n" + ' 63d404c:\t41 57                \tpush   %r15' + "\n",
            wide + "\n" + ' 63495cd:\t00 00 ' + "\n" + ' 63495cf:\t00 ' + "\n" + ' 63495d0:\t41 57                \tpush   %r15' + "\n",
            text + " 63d4179:\t90\tnop\n",
            text.replace(" 63d4170:", " 63d4171:", 1),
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
                              + " 63d4170:\t90\tnop\n")
        with self.assertRaises(ValueError):
            tool.strict_lines(
                packet_text()
                + " 63d4171:\t90 90 90 90 90 90 90 90\tnop\n")

    def test_malformed_extra_instruction_refused(self):
        for bogus in (
                " 63d4171:\tE8 00 00 00 00\tcall   63d9700 <bogus>",
                " 63d4171: call 63d9700",
                " 63d4171:\tzz zz\tcall   63d9700",
                "63d4171 call 63d9700",
                " 63d4171:\te8 00\tCALL   63d9700"):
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
        self.assertEqual(rec["window"]["strict"], 76)
        self.assertEqual(rec["window"]["bytes"], 297)
        self.assertEqual(rec["window"]["range"],
                         "0x63d4048..0x63d4171")
        self.assertEqual(rec["sites"]["lu_miss"], 1)
        self.assertEqual(len((PACKET / (NAME + ".hex")).read_bytes()),
                         297)
        self.assertEqual(0x63d4171 - 0x63d4048, 297)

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

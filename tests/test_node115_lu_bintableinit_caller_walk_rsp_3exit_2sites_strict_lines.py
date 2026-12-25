import collections
import hashlib
import json
import re
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_lu_bintableinit_caller_walk_rsp_3exit_2sites as tool  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-bintableinit-caller-2sites-walk-rsp-3exit")
NAME = "bintableinit_caller_walk_rsp_3exit_2sites"
GOOD = ' 63c89c0:\t41 56                \tpush   %r14'
NEXT = ' 63c89c2:\t41 55                \tpush   %r13'


def packet_text():
    return (PACKET / (NAME + ".objdump.txt")).read_text(encoding="utf-8")


class StrictLinesTest(unittest.TestCase):
    def test_real_packet_positive_control(self):
        lines = tool.strict_lines(packet_text())
        self.assertEqual(len(lines), 201)
        self.assertEqual(tool.addr_of(lines[0]), 0x63c89c0)
        self.assertEqual(tool.mnemonic_of(lines[0]), "push")
        self.assertEqual(tool.addr_of(lines[-1]), 0x63c8d55)
        self.assertEqual(tool.mnemonic_of(lines[-1]), "jmp")
        addrs = [tool.addr_of(line) for line in lines]
        self.assertEqual(addrs, sorted(set(addrs)))
        calls = [line for line in lines
                 if tool.mnemonic_of(line) == "call"]
        self.assertEqual(len(calls), 5)
        self.assertEqual(
            collections.Counter(
                re.search(r"\tcall\s+([0-9a-f]+)", line).group(1)
                for line in calls),
            {'63d9880': 2, '63d9700': 2, '63f0d70': 1})
        self.assertEqual(
            [tool.addr_of(line) for line in lines
             if tool.mnemonic_of(line) == "ret"],
            [])
        self.assertEqual(
            sorted(tool.addr_of(line) for line in calls
                   if re.search(r"\tcall\s+63d9880\b", line)),
            [0x63c8a6e, 0x63c8c16])

    def test_banner_and_continuation_lines_allowed(self):
        wide = ' 63c89dc:\t64 48 8b 04 25 28 00 \tmov    %fs:0x28,%rax'
        after = ' 63c89e5:\t48 89 84 24 88 01 00 \tmov    %rax,0x188(%rsp)'
        text = ("\n/path/hl-node:     file format elf64-x86-64\n\n"
                "Disassembly of section .text:\n\n"
                "00000000063c89dc <sym+0x1>:\n"
                + wide + "\n" + ' 63c89e3:\t00 00 ' + "\n" + after + "\n"
                + ' 63c89ec:\t00 ' + "\n")
        self.assertEqual(tool.strict_lines(text), [wide, after])
        cont = [line for line in packet_text().splitlines()
                if re.match(r"^\s*[0-9a-f]+:\t(?:[0-9a-f]{2} )+\s*$",
                            line)]
        self.assertEqual(len(cont), 10)
        self.assertEqual(len(tool.strict_lines(packet_text())), 201)

    def test_allowances_do_not_drop_malformed_lines(self):
        text = packet_text()
        wide = ' 63c89dc:\t64 48 8b 04 25 28 00 \tmov    %fs:0x28,%rax'
        mutations = [
            text + " 63c8d5a:\te8 00 00 00 00 \n",
            text + "Disassembly of section .text:\n",
            text + "/path/hl-node:     file format elf64-x86-64\n",
            text + "00000000063c8d5a <bogus>:\n",
            text + "\n",
            text.replace(" 63c89c2:", "\n 63c89c2:", 1),
            text.replace("Disassembly of section .text:\n", "Disassembly of section .text:\nDisassembly of section .text:\n", 1),
            text.replace("file format elf64-x86-64\n", "file format elf64-x86-64\n/path/hl-node:     file format elf64-x86-64\n", 1),
            text.replace("00000000063c89c0 <", "00000000063c89c0 <bogus>:\n00000000063c89c0 <", 1),
            text.replace("00000000063c89c0 <", "00000000063c89c1 <", 1),
            text.replace("artifacts/node/115/hl-node:     file format elf64-x86-64\n", "Disassembly of section .text:\n", 1).replace("Disassembly of section .text:\n\n00000000063c89c0", "artifacts/node/115/hl-node:     file format elf64-x86-64\n\n00000000063c89c0", 1),
            text.replace(" 63c89c2:", "00000000063c89c2 <bogus>:\n 63c89c2:", 1),
            " 63c8000:\t00 \n" + text,
            text.replace(' 63c89e3:\t00 00 \n', ' 63c89e4:\t00 00 \n', 1),
            wide + "\n" + ' 63c89e3:\t00 00 00 00 00 00 00 00 ' + "\n" + ' 63c89eb:\t41 57                \tpush   %r15' + "\n",
            text.replace(' 63c89e3:\t00 00 \n', '\n 63c89e3:\t00 00 \n', 1),
            text.replace(' 63c89e3:\t00 00 \n', 'Disassembly of section .text:\n 63c89e3:\t00 00 \n', 1),
            ' 63c89c0:\t41 56                \tpush   %r14' + "\n" + ' 63c89c2:\t00 ' + "\n" + ' 63c89c3:\t41 55                \tpush   %r13' + "\n",
            wide + "\n" + ' 63c89e3:\t00 00 ' + "\n" + ' 63c89e5:\t00 ' + "\n" + ' 63c89e6:\t41 57                \tpush   %r15' + "\n",
            text + " 63c8d62:\t90\tnop\n",
            text.replace(" 63c89c2:", " 63c89c3:", 1),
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
                              + " 63c8d55:\t90\tnop\n")
        with self.assertRaises(ValueError):
            tool.strict_lines(
                packet_text()
                + " 63c8d5a:\t90 90 90 90 90 90 90 90\tnop\n")

    def test_malformed_extra_instruction_refused(self):
        for bogus in (
                " 63c8d5a:\tE8 00 00 00 00\tcall   63d9880 <bogus>",
                " 63c8d5a: call 63d9880",
                " 63c8d5a:\tzz zz\tcall   63d9880",
                "63c8d5a call 63d9880",
                " 63c8d5a:\te8 00\tCALL   63d9880"):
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
        for bad in (b"", None, 201, [GOOD]):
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
        self.assertIs(type(rec["exhibits"][0]["strict_lines"]), int)
        self.assertEqual(rec["exhibits"][0]["strict_lines"], 201)
        self.assertEqual(rec["exhibits"][0]["bytes"], 922)
        self.assertEqual(rec["exhibits"][0]["range"],
                         "0x63c89c0..0x63c8d5a")
        self.assertEqual(rec["exhibits"][0]["calls_total"], 5)
        self.assertEqual(rec["exhibits"][0]["bin_table_init_sites"], ["0x63c8a6e", "0x63c8c16"])
        self.assertEqual(len((PACKET / (NAME + ".hex")).read_bytes()),
                         922)
        self.assertEqual(0x63c8d5a - 0x63c89c0, 922)

    def test_merged_check_guards_preserved(self):
        before = (len(tool.PASS), len(tool.FAIL))
        tool.check("strict-lines positive control", True)
        self.assertEqual(len(tool.PASS), before[0] + 1)
        for call in (lambda: tool.check(123, True),
                     lambda: tool.check("x", 1),
                     lambda: tool.check("x", True, 1.5)):
            with self.assertRaises(ValueError):
                call()
        self.assertEqual(len(tool.FAIL), before[1])


if __name__ == "__main__":
    unittest.main()

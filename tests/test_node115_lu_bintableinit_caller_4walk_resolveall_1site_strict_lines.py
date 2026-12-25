import collections
import hashlib
import json
import re
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_lu_bintableinit_caller_4walk_resolveall_1site as walk  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-bintableinit-caller-1site-4walk-resolveall")
NAME = "bintableinit_caller_4walk_resolveall_1site"
GOOD = ' 63af460:\tf3 0f 1e fa          \tendbr64'
NEXT = ' 63af464:\t41 57                \tpush   %r15'


def packet_text():
    return (PACKET / (NAME + ".objdump.txt")).read_text(encoding="utf-8")


class StrictLinesTest(unittest.TestCase):
    def test_real_packet_positive_control(self):
        lines = walk.strict_lines(packet_text())
        self.assertEqual(len(lines), 369)
        self.assertEqual(walk.addr_of(lines[0]), 0x63af460)
        self.assertEqual(walk.mnemonic_of(lines[0]), "endbr64")
        self.assertEqual(walk.addr_of(lines[-1]), 0x63afb9f)
        self.assertEqual(walk.mnemonic_of(lines[-1]), "call")
        addrs = [walk.addr_of(line) for line in lines]
        self.assertEqual(addrs, sorted(set(addrs)))
        calls = [line for line in lines
                 if walk.mnemonic_of(line) == "call"]
        self.assertEqual(len(calls), 6)
        self.assertEqual(
            collections.Counter(
                re.search(r"\tcall\s+([0-9a-f]+)", line).group(1)
                for line in calls),
            {'63d9700': 4, '63d9880': 1, '63f0d70': 1})
        self.assertEqual(
            [walk.addr_of(line) for line in lines
             if walk.mnemonic_of(line) == "ret"],
            [0x63af65f])

    def test_banner_and_continuation_lines_allowed(self):
        wide = ' 63af48b:\t64 48 8b 04 25 28 00 \tmov    %fs:0x28,%rax'
        after = ' 63af494:\t48 89 84 24 98 01 00 \tmov    %rax,0x198(%rsp)'
        text = ("\n/path/hl-node:     file format elf64-x86-64\n\n"
                "Disassembly of section .text:\n\n"
                "00000000063af48b <sym+0x1>:\n"
                + wide + "\n" + ' 63af492:\t00 00 ' + "\n" + after + "\n")
        self.assertEqual(walk.strict_lines(text), [wide, after])
        cont = [line for line in packet_text().splitlines()
                if re.match(r"^\s*[0-9a-f]+:\t(?:[0-9a-f]{2} )+\s*$",
                            line)]
        self.assertEqual(len(cont), 12)
        self.assertEqual(len(walk.strict_lines(packet_text())), 369)

    def test_allowances_do_not_drop_malformed_lines(self):
        text = packet_text()
        mutations = [
            text + " 63afba4:\te8 00 00 00 00 \n",
            text + "Disassembly of section .text:\n",
            text + "/path/hl-node:     file format elf64-x86-64\n",
            text + "00000000063afba4 <bogus>:\n",
            text + "\n",
            text.replace("Disassembly of section .text:\n", "Disassembly of section .text:\nDisassembly of section .text:\n", 1),
            text.replace("file format elf64-x86-64\n", "file format elf64-x86-64\n/path/hl-node:     file format elf64-x86-64\n", 1),
            text.replace("00000000063af460 <", "00000000063af460 <bogus>:\n00000000063af460 <", 1),
            text.replace("00000000063af460 <", "00000000063af461 <", 1),
            text.replace("Disassembly of section .text:\n\n00000000063af460", "00000000063af460", 1).replace(" 63af460:\t", "Disassembly of section .text:\n 63af460:\t", 1),
            text.replace(" 63af464:", "00000000063af464 <bogus>:\n 63af464:", 1),
            " 63af450:\t00 \n" + text,
            text.replace(' 63af492:\t00 00 \n', ' 63af493:\t00 00 \n', 1),
            text.replace(' 63af492:\t00 00 \n', ' 63af492:\t00 00 00 00 00 00 00 00 \n', 1),
            text.replace(' 63af492:\t00 00 \n', '\n 63af492:\t00 00 \n', 1),
            ' 63af460:\tf3 0f 1e fa          \tendbr64' + "\n" + ' 63af464:\t00 ' + "\n" + ' 63af465:\t41 57                \tpush   %r15' + "\n",
        ]
        for mutated in mutations:
            with self.subTest(mutated=mutated[:60]):
                self.assertNotEqual(mutated, text)
                with self.assertRaises(ValueError):
                    walk.strict_lines(mutated)

    def test_overlapping_and_shown_size_refused(self):
        with self.assertRaisesRegex(
                ValueError, "inside preceding instruction"):
            walk.strict_lines(packet_text()
                              + " 63afba3:\t90\tnop\n")
        with self.assertRaises(ValueError):
            walk.strict_lines(
                packet_text()
                + " 63afba4:\t90 90 90 90 90 90 90 90\tnop\n")

    def test_malformed_extra_instruction_refused(self):
        for bogus in (
                " 63afba4:\tE8 00 00 00 00\tcall   63d9700 <bogus>",
                " 63afba4: call 63d9700",
                " 63afba4:\tzz zz\tcall   63d9700",
                "63afba4 call 63d9700",
                " 63afba4:\te8 00\tCALL   63d9700"):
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
        for bad in (b"", None, 369, [GOOD]):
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
        self.assertEqual(rec["census"]["strict"], 369)
        self.assertEqual(rec["census"]["calls_total"],
                         6)
        self.assertEqual(rec["census"]["jumps"], 61)
        self.assertEqual(rec["window"]["range"], "0x63af460..0x63afba4")
        self.assertEqual(len((PACKET / (NAME + ".hex")).read_bytes()),
                         1860)
        self.assertEqual(0x63afba4 - 0x63af460, 1860)

    def test_merged_check_and_toff_guards_preserved(self):
        before = (walk.PASS, walk.FAIL)
        walk.check("strict-lines positive control", True)
        self.assertEqual(walk.PASS, before[0] + 1)
        for call in (lambda: walk.check(123, True),
                     lambda: walk.check("x", 1),
                     lambda: walk.toff(True),
                     lambda: walk.toff(0x63af460 + 0.0)):
            with self.assertRaises(ValueError):
                call()
        self.assertEqual(walk.toff(0x63af460), 0x63af460 - 0x1000)


if __name__ == "__main__":
    unittest.main()

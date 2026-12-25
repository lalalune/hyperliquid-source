import collections
import hashlib
import json
import re
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_lu_bintableinit_caller_dump_6sites as dump  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-bintableinit-caller-6sites-dump")
NAME = "bintableinit_caller_dump_6sites"
GOOD = ' 63d4bbe:\tf3 0f 1e fa          \tendbr64'
NEXT = ' 63d4bc2:\t41 57                \tpush   %r15'


def packet_text():
    return (PACKET / (NAME + ".objdump.txt")).read_text(encoding="utf-8")


class StrictLinesTest(unittest.TestCase):
    def test_real_packet_positive_control(self):
        lines = dump.strict_lines(packet_text())
        self.assertEqual(len(lines), 454)
        self.assertEqual(dump.addr_of(lines[0]), 0x63d4bbe)
        self.assertEqual(dump.mnemonic_of(lines[0]), "endbr64")
        self.assertEqual(dump.addr_of(lines[-1]), 0x63d5427)
        self.assertEqual(dump.mnemonic_of(lines[-1]), "ret")
        addrs = [dump.addr_of(line) for line in lines]
        self.assertEqual(addrs, sorted(set(addrs)))
        calls = [line for line in lines
                 if dump.mnemonic_of(line) == "call"]
        self.assertEqual(len(calls), 69)
        self.assertEqual(
            collections.Counter(
                re.search(r"\tcall\s+([0-9a-f]+)", line).group(1)
                for line in calls),
            {'63d481a': 14, '63d9880': 6, '63d3dfe': 4, '63f0b70': 3,
             '63d3bd3': 3, '63d3d66': 3, '63d3d89': 3, '63d3dc8': 3,
             '63d3f0e': 3, '63d4048': 3, '63d4171': 3, '63d46b4': 2,
             '63bfb90': 2, '63d3ce2': 2, '63d3080': 2, '63f1b70': 1,
             '63f0ad0': 1, '63bf5b6': 1, '63f0bf0': 1, '636c4a0': 1,
             '63d3d27': 1, '63bfd50': 1, '63d7c40': 1, '63bf47c': 1,
             '63d46fb': 1, '636c620': 1, '63f0ab0': 1, '63f0d70': 1})
        self.assertEqual(
            [dump.addr_of(line) for line in lines
             if dump.mnemonic_of(line) == "ret"],
            [0x63d5427])
        self.assertEqual(
            sorted(dump.addr_of(line) for line in calls
                   if re.search(r"\tcall\s+63d9880\b", line)),
            [0x63d4eed, 0x63d4f2b, 0x63d50af,
             0x63d50e7, 0x63d5267, 0x63d529c])

    def test_banner_and_continuation_lines_allowed(self):
        wide = ' 63d4bd3:\t64 48 8b 04 25 28 00 \tmov    %fs:0x28,%rax'
        after = ' 63d4bdc:\t48 89 84 24 08 0a 00 \tmov    %rax,0xa08(%rsp)'
        text = ("\n/path/hl-node:     file format elf64-x86-64\n\n"
                "Disassembly of section .text:\n\n"
                "00000000063d4bd3 <sym+0x1>:\n"
                + wide + "\n" + ' 63d4bda:\t00 00 ' + "\n" + after + "\n"
                + ' 63d4be3:\t00 ' + "\n")
        self.assertEqual(dump.strict_lines(text), [wide, after])
        cont = [line for line in packet_text().splitlines()
                if re.match(r"^\s*[0-9a-f]+:\t(?:[0-9a-f]{2} )+\s*$",
                            line)]
        self.assertEqual(len(cont), 40)
        self.assertEqual(len(dump.strict_lines(packet_text())), 454)

    def test_allowances_do_not_drop_malformed_lines(self):
        text = packet_text()
        wide = ' 63d4bd3:\t64 48 8b 04 25 28 00 \tmov    %fs:0x28,%rax'
        mutations = [
            text + " 63d5428:\te8 00 00 00 00 \n",
            text + "Disassembly of section .text:\n",
            text + "/path/hl-node:     file format elf64-x86-64\n",
            text + "00000000063d5428 <bogus>:\n",
            text + "\n",
            text.replace(" 63d4bc2:", "\n 63d4bc2:", 1),
            text.replace("Disassembly of section .text:\n", "Disassembly of section .text:\nDisassembly of section .text:\n", 1),
            text.replace("file format elf64-x86-64\n", "file format elf64-x86-64\n/path/hl-node:     file format elf64-x86-64\n", 1),
            text.replace("00000000063d4bbe <", "00000000063d4bbe <bogus>:\n00000000063d4bbe <", 1),
            text.replace("00000000063d4bbe <", "00000000063d4bbf <", 1),
            text.replace("artifacts/node/115/hl-node:     file format elf64-x86-64\n", "Disassembly of section .text:\n", 1).replace("Disassembly of section .text:\n\n00000000063d4bbe", "artifacts/node/115/hl-node:     file format elf64-x86-64\n\n00000000063d4bbe", 1),
            text.replace(" 63d4bc2:", "00000000063d4bc2 <bogus>:\n 63d4bc2:", 1),
            " 63d4b50:\t00 \n" + text,
            text.replace(' 63d4bda:\t00 00 \n', ' 63d4bdb:\t00 00 \n', 1),
            wide + "\n" + ' 63d4bda:\t00 00 00 00 00 00 00 00 ' + "\n" + ' 63d4be2:\t41 57                \tpush   %r15' + "\n",
            text.replace(' 63d4bda:\t00 00 \n', '\n 63d4bda:\t00 00 \n', 1),
            text.replace(' 63d4bda:\t00 00 \n', 'Disassembly of section .text:\n 63d4bda:\t00 00 \n', 1),
            ' 63d4bbe:\t41 57                \tpush   %r15' + "\n" + ' 63d4bc0:\t00 ' + "\n" + ' 63d4bc1:\t41 56                \tpush   %r14' + "\n",
            wide + "\n" + ' 63d4bda:\t00 00 ' + "\n" + ' 63d4bdc:\t00 ' + "\n" + ' 63d4bdd:\t41 57                \tpush   %r15' + "\n",
            text + " 63d5430:\t90\tnop\n",
            text.replace(" 63d4bc2:", " 63d4bc3:", 1),
        ]
        for mutated in mutations:
            with self.subTest(mutated=mutated[:60]):
                self.assertNotEqual(mutated, text)
                with self.assertRaises(ValueError):
                    dump.strict_lines(mutated)

    def test_overlapping_and_shown_size_refused(self):
        with self.assertRaisesRegex(
                ValueError, "instruction addresses do not tile"):
            dump.strict_lines(packet_text()
                              + " 63d5427:\t90\tnop\n")
        with self.assertRaises(ValueError):
            dump.strict_lines(
                packet_text()
                + " 63d5428:\t90 90 90 90 90 90 90 90\tnop\n")

    def test_malformed_extra_instruction_refused(self):
        for bogus in (
                " 63d5428:\tE8 00 00 00 00\tcall   63d9880 <bogus>",
                " 63d5428: call 63d9880",
                " 63d5428:\tzz zz\tcall   63d9880",
                "63d5428 call 63d9880",
                " 63d5428:\te8 00\tCALL   63d9880"):
            with self.subTest(bogus=bogus):
                with self.assertRaisesRegex(
                        ValueError,
                        "not a strict objdump instruction line"):
                    dump.strict_lines(packet_text().rstrip("\n")
                                      + "\n" + bogus + "\n")

    def test_duplicate_and_shuffled_addresses_refused(self):
        for text in (GOOD + "\n" + GOOD + "\n",
                     NEXT + "\n" + GOOD + "\n"):
            with self.assertRaisesRegex(
                    ValueError, "instruction addresses do not tile"):
                dump.strict_lines(text)

    def test_non_str_text_refused(self):
        for bad in (b"", None, 454, [GOOD]):
            with self.assertRaisesRegex(
                    ValueError, "objdump text must be exact"):
                dump.strict_lines(bad)

    def test_packet_manifest_and_records_positive_controls(self):
        man = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8")
        entries = [line.split(None, 1)
                   for line in man.strip().splitlines()]
        self.assertEqual(len(entries), 7)
        self.assertEqual(
            {name.strip().lstrip("*") for _h, name in entries},
            {"README.md", "EVIDENCE.md", "records.json",
             NAME + ".hex", NAME + ".objdump.txt",
             "../../../tools/node115_lu_bintableinit_caller_dump_"
             "6sites.py",
             "../../../tests/test_node115_lu_bintableinit_caller_dump_"
             "6sites.py"})
        for digest, name in entries:
            data = (PACKET / name.strip().lstrip("*")).resolve().read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), digest)
        rec = json.loads(
            (PACKET / "records.json").read_text(encoding="utf-8"))
        self.assertIs(type(rec["exhibits"][0]["strict"]), int)
        self.assertEqual(rec["exhibits"][0]["strict"], 454)
        self.assertEqual(rec["exhibits"][0]["bytes"], 2154)
        self.assertEqual(rec["exhibits"][0]["range"],
                         "0x63d4bbe..0x63d5428")
        self.assertEqual(rec["fde"]["strict"], 454)
        self.assertEqual(rec["fde"]["calls"], 69)
        self.assertEqual(len((PACKET / (NAME + ".hex")).read_bytes()),
                         2154)
        self.assertEqual(0x63d5428 - 0x63d4bbe, 2154)

    def test_merged_check_guards_preserved(self):
        before = (len(dump.PASSES), len(dump.FAILURES))
        dump.check("strict-lines positive control", True)
        self.assertEqual(len(dump.PASSES), before[0] + 1)
        for call in (lambda: dump.check(123, True),
                     lambda: dump.check("x", 1),
                     lambda: dump.check("x", True, 1.5)):
            with self.assertRaises(ValueError):
                call()
        self.assertEqual(len(dump.FAILURES), before[1])


if __name__ == "__main__":
    unittest.main()

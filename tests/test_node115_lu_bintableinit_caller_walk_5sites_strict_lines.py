import collections
import hashlib
import json
import re
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_lu_bintableinit_caller_walk_5sites as walk  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-bintableinit-caller-5sites-walk")
NAME = "bintableinit_caller_walk_5sites"
GOOD = ' 63bd8c0:\tf3 0f 1e fa          \tendbr64'
NEXT = ' 63bd8c4:\t41 57                \tpush   %r15'


def packet_text():
    return (PACKET / (NAME + ".objdump.txt")).read_text(encoding="utf-8")


class StrictLinesTest(unittest.TestCase):
    def test_real_packet_positive_control(self):
        lines = walk.strict_lines(packet_text())
        self.assertEqual(len(lines), 661)
        self.assertEqual(walk.addr_of(lines[0]), 0x63bd8c0)
        self.assertEqual(walk.mnemonic_of(lines[0]), "endbr64")
        self.assertEqual(walk.addr_of(lines[-1]), 0x63be4c9)
        self.assertEqual(walk.mnemonic_of(lines[-1]), "jmp")
        addrs = [walk.addr_of(line) for line in lines]
        self.assertEqual(addrs, sorted(set(addrs)))
        calls = [line for line in lines
                 if walk.mnemonic_of(line) == "call"]
        self.assertEqual(len(calls), 23)
        self.assertEqual(
            collections.Counter(
                re.search(r"\tcall\s+([0-9a-f]+)", line).group(1)
                for line in calls),
            {'63d9880': 5, '63d9700': 5, '6363260': 2, '63bd2e0': 1,
             '63bcd20': 1, '63b7240': 1, '63b73a0': 1, '63f0a60': 1,
             '63b7500': 1, '63bd6c0': 1, '63637f0': 1, '63ead50': 1,
             '63eb870': 1, '63f0d70': 1})
        self.assertEqual(
            [walk.addr_of(line) for line in lines
             if walk.mnemonic_of(line) == "ret"],
            [0x63bdad2])
        self.assertEqual(
            sorted(walk.addr_of(line) for line in calls
                   if re.search(r"\tcall\s+63d9880\b", line)),
            [0x63bdbcd, 0x63bdea5, 0x63bdf68,
             0x63be099, 0x63be24a])

    def test_banner_and_continuation_lines_allowed(self):
        wide = ' 63bd8e8:\t48 8b 84 24 f0 01 00 \tmov    0x1f0(%rsp),%rax'
        after = ' 63bd8f0:\t48 89 74 24 18       \tmov    %rsi,0x18(%rsp)'
        text = ("\n/path/hl-node:     file format elf64-x86-64\n\n"
                "Disassembly of section .text:\n\n"
                "00000000063bd8e8 <sym+0x1>:\n"
                + wide + "\n" + ' 63bd8ef:\t00 ' + "\n" + after + "\n")
        self.assertEqual(walk.strict_lines(text), [wide, after])
        cont = [line for line in packet_text().splitlines()
                if re.match(r"^\s*[0-9a-f]+:\t(?:[0-9a-f]{2} )+\s*$",
                            line)]
        self.assertEqual(len(cont), 13)
        self.assertEqual(len(walk.strict_lines(packet_text())), 661)

    def test_allowances_do_not_drop_malformed_lines(self):
        text = packet_text()
        wide = ' 63bd8e8:\t48 8b 84 24 f0 01 00 \tmov    0x1f0(%rsp),%rax'
        mutations = [
            text + " 63be4ce:\te8 00 00 00 00 \n",
            text + "Disassembly of section .text:\n",
            text + "/path/hl-node:     file format elf64-x86-64\n",
            text + "00000000063be4ce <bogus>:\n",
            text + "\n",
            text.replace(" 63bd8c4:", "\n 63bd8c4:", 1),
            text.replace("Disassembly of section .text:\n", "Disassembly of section .text:\nDisassembly of section .text:\n", 1),
            text.replace("file format elf64-x86-64\n", "file format elf64-x86-64\n/path/hl-node:     file format elf64-x86-64\n", 1),
            text.replace("00000000063bd8c0 <", "00000000063bd8c0 <bogus>:\n00000000063bd8c0 <", 1),
            text.replace("00000000063bd8c0 <", "00000000063bd8c1 <", 1),
            text.replace("artifacts/node/115/hl-node:     file format elf64-x86-64\n", "Disassembly of section .text:\n", 1).replace("Disassembly of section .text:\n\n00000000063bd8c0", "artifacts/node/115/hl-node:     file format elf64-x86-64\n\n00000000063bd8c0", 1),
            text.replace(" 63bd8c4:", "00000000063bd8c4 <bogus>:\n 63bd8c4:", 1),
            " 63bd800:\t00 \n" + text,
            text.replace(' 63bd8ef:\t00 \n', ' 63bd8ee:\t00 \n', 1),
            wide + "\n" + ' 63bd8ef:\t00 00 00 00 00 00 00 00 ' + "\n" + ' 63bd8f7:\t41 57                \tpush   %r15' + "\n",
            text.replace(' 63bd8ef:\t00 \n', '\n 63bd8ef:\t00 \n', 1),
            text.replace(' 63bd8ef:\t00 \n', 'Disassembly of section .text:\n 63bd8ef:\t00 \n', 1),
            ' 63bd8c0:\t41 57                \tpush   %r15' + "\n" + ' 63bd8c2:\t00 ' + "\n" + ' 63bd8c3:\t41 56                \tpush   %r14' + "\n",
            wide + "\n" + ' 63bd8ef:\t00 00 ' + "\n" + ' 63bd8f1:\t00 ' + "\n" + ' 63bd8f2:\t41 57                \tpush   %r15' + "\n",
            text + " 63be4d6:\t90\tnop\n",
            text.replace(" 63bd8c4:", " 63bd8c5:", 1),
        ]
        for mutated in mutations:
            with self.subTest(mutated=mutated[:60]):
                self.assertNotEqual(mutated, text)
                with self.assertRaises(ValueError):
                    walk.strict_lines(mutated)

    def test_overlapping_and_shown_size_refused(self):
        with self.assertRaisesRegex(
                ValueError, "instruction addresses do not tile"):
            walk.strict_lines(packet_text()
                              + " 63be4c9:\t90\tnop\n")
        with self.assertRaises(ValueError):
            walk.strict_lines(
                packet_text()
                + " 63be4ce:\t90 90 90 90 90 90 90 90\tnop\n")

    def test_malformed_extra_instruction_refused(self):
        for bogus in (
                " 63be4ce:\tE8 00 00 00 00\tcall   63d9880 <bogus>",
                " 63be4ce: call 63d9880",
                " 63be4ce:\tzz zz\tcall   63d9880",
                "63be4ce call 63d9880",
                " 63be4ce:\te8 00\tCALL   63d9880"):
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
                    ValueError, "instruction addresses do not tile"):
                walk.strict_lines(text)

    def test_non_str_text_refused(self):
        for bad in (b"", None, 661, [GOOD]):
            with self.assertRaisesRegex(
                    ValueError, "objdump text must be exact"):
                walk.strict_lines(bad)

    def test_packet_manifest_and_records_positive_controls(self):
        man = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8")
        entries = [line.split(None, 1)
                   for line in man.strip().splitlines()]
        self.assertEqual(len(entries), 7)
        self.assertEqual(
            {name.strip().lstrip("*") for _h, name in entries},
            {"README.md", "EVIDENCE.md", "records.json",
             NAME + ".hex", NAME + ".objdump.txt",
             "../../../tools/node115_lu_bintableinit_caller_walk_"
             "5sites.py",
             "../../../tests/test_node115_lu_bintableinit_caller_walk_"
             "5sites.py"})
        for digest, name in entries:
            data = (PACKET / name.strip().lstrip("*")).resolve().read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), digest)
        rec = json.loads(
            (PACKET / "records.json").read_text(encoding="utf-8"))
        self.assertIs(type(rec["exhibits"][0]["strict"]), int)
        self.assertEqual(rec["exhibits"][0]["strict"], 661)
        self.assertEqual(rec["exhibits"][0]["bytes"], 3086)
        self.assertEqual(rec["exhibits"][0]["range"],
                         "0x63bd8c0..0x63be4ce")
        self.assertEqual(rec["fde"]["strict"], 661)
        self.assertEqual(rec["fde"]["calls"], 23)
        self.assertEqual(len((PACKET / (NAME + ".hex")).read_bytes()),
                         3086)
        self.assertEqual(0x63be4ce - 0x63bd8c0, 3086)

    def test_merged_check_guards_preserved(self):
        before = (len(walk.PASSES), len(walk.FAILURES))
        walk.check("strict-lines positive control", True)
        self.assertEqual(len(walk.PASSES), before[0] + 1)
        for call in (lambda: walk.check(123, True),
                     lambda: walk.check("x", 1),
                     lambda: walk.check("x", True, 1.5)):
            with self.assertRaises(ValueError):
                call()
        self.assertEqual(len(walk.FAILURES), before[1])


if __name__ == "__main__":
    unittest.main()

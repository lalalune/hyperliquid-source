import collections
import hashlib
import json
import re
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_lu_miss_caller_1site_arraywalk as walk  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-miss-caller-1site-arraywalk")
NAME = "lu_miss_caller_1site_arraywalk"
GOOD = ' 635e2e0:\tf3 0f 1e fa          \tendbr64'
NEXT = ' 635e2e4:\t41 57                \tpush   %r15'
WIDE = ' 635e2f4:\t48 81 ec a8 00 00 00 \tsub    $0xa8,%rsp'
WRAPPED = ' 635e2fb:\t64 4c 8b 1c 25 00 00 \tmov    %fs:0x0,%r11'
AFTER = ' 635e304:\t48 89 7c 24 18       \tmov    %rdi,0x18(%rsp)'


def packet_text():
    return (PACKET / (NAME + ".objdump.txt")).read_text(encoding="utf-8")


class StrictLinesTest(unittest.TestCase):
    def test_real_packet_positive_control(self):
        lines = walk.strict_lines(packet_text())
        self.assertEqual(len(lines), 898)
        self.assertEqual(walk.addr_of(lines[0]), 0x635e2e0)
        self.assertEqual(walk.mnemonic_of(lines[0]), "endbr64")
        self.assertEqual(walk.addr_of(lines[-1]), 0x635f310)
        self.assertEqual(walk.mnemonic_of(lines[-1]), "jmp")
        addrs = [walk.addr_of(line) for line in lines]
        self.assertEqual(addrs, sorted(set(addrs)))
        calls = [line for line in lines
                 if walk.mnemonic_of(line) == "call"]
        self.assertEqual(len(calls), 38)
        self.assertEqual(
            collections.Counter(
                re.search(r"\tcall\s+([0-9a-f]+)", line).group(1)
                for line in calls
                if re.search(r"\tcall\s+[0-9a-f]+", line))['63d9700'], 1)
        self.assertEqual(
            [walk.addr_of(line) for line in calls
             if re.search(r"\tcall\s+63d9700\b", line)],
            [0x635f30b])
        self.assertEqual(
            [walk.addr_of(line) for line in calls
             if re.search(r"\tcall\s+634ebb0\b", line)],
            [0x635ec8d, 0x635ef3e, 0x635f24d])
        self.assertEqual(
            [walk.addr_of(line) for line in lines
             if walk.mnemonic_of(line) == "ret"],
            [0x635e7eb])

    def test_banner_and_continuation_lines_allowed(self):
        text = ("\n/path/hl-node:     file format elf64-x86-64\n\n"
                "Disassembly of section .text:\n\n"
                "000000000635e2fb <sym+0x1>:\n"
                + WRAPPED + "\n" + ' 635e302:\t00 00 ' + "\n"
                + AFTER + "\n")
        self.assertEqual(walk.strict_lines(text), [WRAPPED, AFTER])
        cont = [line for line in packet_text().splitlines()
                if re.match(r"^\s*[0-9a-f]+:\t(?:[0-9a-f]{2} )+\s*$",
                            line)]
        self.assertEqual(len(cont), 31)
        self.assertEqual(len(walk.strict_lines(packet_text())), 898)

    def test_allowances_do_not_drop_malformed_lines(self):
        text = packet_text()
        mutations = [
            text + " 635f315:\te8 00 00 00 00 \n",
            text + "Disassembly of section .text:\n",
            text + "/path/hl-node:     file format elf64-x86-64\n",
            text + "000000000635f315 <bogus>:\n",
            text + "\n",
            text.replace("Disassembly of section .text:\n", "Disassembly of section .text:\nDisassembly of section .text:\n", 1),
            text.replace("file format elf64-x86-64\n", "file format elf64-x86-64\n/path/hl-node:     file format elf64-x86-64\n", 1),
            text.replace("000000000635e2e0 <", "000000000635e2e0 <bogus>:\n000000000635e2e0 <", 1),
            text.replace("000000000635e2e0 <", "000000000635e2e1 <", 1),
            text.replace("Disassembly of section .text:\n\n000000000635e2e0", "000000000635e2e0", 1).replace(" 635e2e0:\t", "Disassembly of section .text:\n 635e2e0:\t", 1),
            text.replace(" 635e2e4:", "000000000635e2e4 <bogus>:\n 635e2e4:", 1),
            " 635e2d0:\t00 \n" + text,
            WIDE + "\n" + ' 635e2fc:\t00 ' + "\n" + ' 635e2fd:\t90\tnop' + "\n",
            WIDE + "\n" + ' 635e2fb:\t00 00 00 00 00 00 00 00 ' + "\n",
            WIDE + "\n\n" + ' 635e2fb:\t00 ' + "\n" + ' 635e2fc:\t90\tnop' + "\n",
            GOOD + "\n" + ' 635e2e4:\t00 ' + "\n" + ' 635e2e5:\t90\tnop' + "\n",
        ]
        for mutated in mutations:
            with self.subTest(mutated=mutated[:60]):
                self.assertNotEqual(mutated, text)
                with self.assertRaises(ValueError):
                    walk.strict_lines(mutated)

    def test_overlapping_and_shown_size_refused(self):
        with self.assertRaisesRegex(
                ValueError, "does not continue preceding"):
            walk.strict_lines(WIDE + "\n" + " 635e2fa:\t90\tnop\n")
        with self.assertRaisesRegex(
                ValueError, "does not continue preceding"):
            walk.strict_lines(WIDE + "\n" + " 635e2fc:\t90\tnop\n")
        with self.assertRaises(ValueError):
            walk.strict_lines(
                packet_text()
                + " 635f315:\t90 90 90 90 90 90 90 90\tnop\n")

    def test_malformed_extra_instruction_refused(self):
        for bogus in (
                " 635f315:\tE8 00 00 00 00\tcall   63d9700 <bogus>",
                " 635f315: call 63d9700",
                " 635f315:\tzz zz\tcall   63d9700",
                "635e2d0 call 63d9700",
                " 635f315:\te8 00\tCALL   63d9700"):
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
        for bad in (b"", None, 898, [GOOD]):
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
        self.assertEqual(rec["census"]["strict"], 898)
        self.assertEqual(rec["census"]["calls"], 38)
        self.assertEqual(rec["census"]["jumps"], 131)
        self.assertEqual(rec["window"]["range"],
                         "0x635e2e0..0x635f315")
        self.assertEqual(len((PACKET / (NAME + ".hex")).read_bytes()),
                         4149)
        self.assertEqual(0x635f315 - 0x635e2e0, 4149)

    def test_merged_check_and_toff_guards_preserved(self):
        before = (walk.PASS, walk.FAIL)
        walk.check("strict-lines positive control", True)
        self.assertEqual(walk.PASS, before[0] + 1)
        for call in (lambda: walk.check(123, True),
                     lambda: walk.check("x", 1),
                     lambda: walk.toff(True),
                     lambda: walk.toff(0x635e2e0 + 0.0)):
            with self.assertRaises(ValueError):
                call()
        self.assertEqual(walk.toff(0x635e2e0), 0x635e2e0 - 0x1000)


if __name__ == "__main__":
    unittest.main()

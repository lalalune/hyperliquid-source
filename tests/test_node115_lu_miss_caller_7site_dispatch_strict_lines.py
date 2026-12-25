import collections
import hashlib
import json
import re
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_lu_miss_caller_7site_dispatch as walk  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-miss-caller-7site-dispatch")
NAME = "lu_miss_caller_7site_dispatch"
GOOD = ' 635c6d0:\tf3 0f 1e fa          \tendbr64'
NEXT = ' 635c6d4:\t41 57                \tpush   %r15'
WIDE = ' 635c6e7:\t48 81 ec 88 00 00 00 \tsub    $0x88,%rsp'
WRAPPED = ' 635c6f5:\t64 48 8b 04 25 28 00 \tmov    %fs:0x28,%rax'
AFTER = ' 635c6fe:\t48 89 44 24 78       \tmov    %rax,0x78(%rsp)'


def packet_text():
    return (PACKET / (NAME + ".objdump.txt")).read_text(encoding="utf-8")


class StrictLinesTest(unittest.TestCase):
    def test_real_packet_positive_control(self):
        lines = walk.strict_lines(packet_text())
        self.assertEqual(len(lines), 1220)
        self.assertEqual(walk.addr_of(lines[0]), 0x635c6d0)
        self.assertEqual(walk.mnemonic_of(lines[0]), "endbr64")
        self.assertEqual(walk.addr_of(lines[-1]), 0x635de20)
        self.assertEqual(walk.mnemonic_of(lines[-1]), "jmp")
        addrs = [walk.addr_of(line) for line in lines]
        self.assertEqual(addrs, sorted(set(addrs)))
        calls = [line for line in lines
                 if walk.mnemonic_of(line) == "call"]
        self.assertEqual(len(calls), 31)
        self.assertEqual(
            collections.Counter(
                re.search(r"\tcall\s+([0-9a-f]+)", line).group(1)
                for line in calls
                if re.search(r"\tcall\s+[0-9a-f]+", line))['63d9700'], 7)
        self.assertEqual(
            [walk.addr_of(line) for line in calls
             if re.search(r"\tcall\s+63d9700\b", line)],
            [0x635db78, 0x635dc13, 0x635dc48, 0x635dce3,
             0x635dd28, 0x635ddda, 0x635de17])
        self.assertEqual(
            [walk.addr_of(line) for line in calls
             if re.search(r"\tcall\s+6363260\b", line)],
            [0x635d076, 0x635d44b, 0x635d9bd])
        self.assertEqual(
            [walk.addr_of(line) for line in lines
             if walk.mnemonic_of(line) == "ret"],
            [0x635c886])

    def test_banner_and_continuation_lines_allowed(self):
        text = ("\n/path/hl-node:     file format elf64-x86-64\n\n"
                "Disassembly of section .text:\n\n"
                "000000000635c6f5 <sym+0x1>:\n"
                + WRAPPED + "\n" + ' 635c6fc:\t00 00 ' + "\n"
                + AFTER + "\n")
        self.assertEqual(walk.strict_lines(text), [WRAPPED, AFTER])
        cont = [line for line in packet_text().splitlines()
                if re.match(r"^\s*[0-9a-f]+:\t(?:[0-9a-f]{2} )+\s*$",
                            line)]
        self.assertEqual(len(cont), 30)
        self.assertEqual(len(walk.strict_lines(packet_text())), 1220)

    def test_allowances_do_not_drop_malformed_lines(self):
        text = packet_text()
        mutations = [
            text + " 635de25:\te8 00 00 00 00 \n",
            text + "Disassembly of section .text:\n",
            text + "/path/hl-node:     file format elf64-x86-64\n",
            text + "000000000635de25 <bogus>:\n",
            text + "\n",
            text.replace("Disassembly of section .text:\n", "Disassembly of section .text:\nDisassembly of section .text:\n", 1),
            text.replace("file format elf64-x86-64\n", "file format elf64-x86-64\n/path/hl-node:     file format elf64-x86-64\n", 1),
            text.replace("000000000635c6d0 <", "000000000635c6d0 <bogus>:\n000000000635c6d0 <", 1),
            text.replace("000000000635c6d0 <", "000000000635c6d1 <", 1),
            text.replace("Disassembly of section .text:\n\n000000000635c6d0", "000000000635c6d0", 1).replace(" 635c6d0:\t", "Disassembly of section .text:\n 635c6d0:\t", 1),
            text.replace(" 635c6d4:", "000000000635c6d4 <bogus>:\n 635c6d4:", 1),
            " 635c6c0:\t00 \n" + text,
            WIDE + "\n" + ' 635c6ef:\t00 ' + "\n" + ' 635c6f0:\t90\tnop' + "\n",
            WIDE + "\n" + ' 635c6ee:\t00 00 00 00 00 00 00 00 ' + "\n",
            WIDE + "\n\n" + ' 635c6ee:\t00 ' + "\n" + ' 635c6ef:\t90\tnop' + "\n",
            GOOD + "\n" + ' 635c6d4:\t00 ' + "\n" + ' 635c6d5:\t90\tnop' + "\n",
        ]
        for mutated in mutations:
            with self.subTest(mutated=mutated[:60]):
                self.assertNotEqual(mutated, text)
                with self.assertRaises(ValueError):
                    walk.strict_lines(mutated)

    def test_overlapping_and_shown_size_refused(self):
        with self.assertRaisesRegex(
                ValueError, "does not continue preceding"):
            walk.strict_lines(WIDE + "\n" + " 635c6ed:\t90\tnop\n")
        with self.assertRaisesRegex(
                ValueError, "does not continue preceding"):
            walk.strict_lines(WIDE + "\n" + " 635c6ef:\t90\tnop\n")
        with self.assertRaises(ValueError):
            walk.strict_lines(
                packet_text()
                + " 635de25:\t90 90 90 90 90 90 90 90\tnop\n")

    def test_malformed_extra_instruction_refused(self):
        for bogus in (
                " 635de25:\tE8 00 00 00 00\tcall   63d9700 <bogus>",
                " 635de25: call 63d9700",
                " 635de25:\tzz zz\tcall   63d9700",
                "635c6c7 call 63d9700",
                " 635de25:\te8 00\tCALL   63d9700"):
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
        for bad in (b"", None, 1220, [GOOD]):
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
        self.assertEqual(rec["census"]["strict"], 1220)
        self.assertEqual(rec["census"]["calls"], 31)
        self.assertEqual(rec["census"]["jumps"], 200)
        self.assertEqual(rec["window"]["range"],
                         "0x635c6d0..0x635de25")
        self.assertEqual(len((PACKET / (NAME + ".hex")).read_bytes()),
                         5973)
        self.assertEqual(0x635de25 - 0x635c6d0, 5973)

    def test_merged_check_and_toff_guards_preserved(self):
        before = (walk.PASS, walk.FAIL)
        walk.check("strict-lines positive control", True)
        self.assertEqual(walk.PASS, before[0] + 1)
        for call in (lambda: walk.check(123, True),
                     lambda: walk.check("x", 1),
                     lambda: walk.toff(True),
                     lambda: walk.toff(0x635c6d0 + 0.0)):
            with self.assertRaises(ValueError):
                call()
        self.assertEqual(walk.toff(0x635c6d0), 0x635c6d0 - 0x1000)


if __name__ == "__main__":
    unittest.main()

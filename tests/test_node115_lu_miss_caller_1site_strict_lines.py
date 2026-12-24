import collections
import hashlib
import json
import re
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_lu_miss_caller_1site as walk  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-miss-caller-1site")
NAME = "lu_miss_caller_1site"
GOOD = ' 63495b0:\t48 89 c8             \tmov    %rcx,%rax'
NEXT = ' 63495b3:\t53                   \tpush   %rbx'


def packet_text():
    return (PACKET / (NAME + ".objdump.txt")).read_text(encoding="utf-8")


class StrictLinesTest(unittest.TestCase):
    def test_real_packet_positive_control(self):
        lines = walk.strict_lines(packet_text())
        self.assertEqual(len(lines), 100)
        self.assertEqual(walk.addr_of(lines[0]), 0x63495b0)
        self.assertEqual(walk.mnemonic_of(lines[0]), "mov")
        self.assertEqual(walk.addr_of(lines[-1]), 0x6349770)
        self.assertEqual(walk.mnemonic_of(lines[-1]), "jmp")
        addrs = [walk.addr_of(line) for line in lines]
        self.assertEqual(addrs, sorted(set(addrs)))
        calls = [line for line in lines
                 if walk.mnemonic_of(line) == "call"]
        self.assertEqual(len(calls), 1)
        self.assertEqual(
            collections.Counter(
                re.search(r"\tcall\s+([0-9a-f]+)", line).group(1)
                for line in calls),
            {'63d9700': 1})
        self.assertEqual(
            [walk.addr_of(line) for line in lines
             if walk.mnemonic_of(line) == "ret"],
            [0x634962f])

    def test_banner_and_continuation_lines_allowed(self):
        wide = ' 63495c6:\t48 81 e6 00 00 00 c0 \tand    $0xffffffffc0000000,%rsi'
        after = ' 63495d0:\t48 89 c8             \tmov    %rcx,%rax'
        text = ("\n/path/hl-node:     file format elf64-x86-64\n\n"
                "Disassembly of section .text:\n\n"
                "00000000063495c6 <sym+0x1>:\n"
                + wide + "\n" + ' 63495cd:\t00 00 00 ' + "\n" + after + "\n")
        self.assertEqual(walk.strict_lines(text), [wide, after])
        cont = [line for line in packet_text().splitlines()
                if re.match(r"^\s*[0-9a-f]+:\t(?:[0-9a-f]{2} )+\s*$",
                            line)]
        self.assertEqual(len(cont), 0)
        self.assertEqual(len(walk.strict_lines(packet_text())), 100)

    def test_allowances_do_not_drop_malformed_lines(self):
        text = packet_text()
        mutations = [
            text + " 6349775:\te8 00 00 00 00 \n",
            text + "Disassembly of section .text:\n",
            text + "/path/hl-node:     file format elf64-x86-64\n",
            text + "0000000006349775 <bogus>:\n",
            text + "\n",
            text.replace("Disassembly of section .text:\n", "Disassembly of section .text:\nDisassembly of section .text:\n", 1),
            text.replace("file format elf64-x86-64\n", "file format elf64-x86-64\n/path/hl-node:     file format elf64-x86-64\n", 1),
            text.replace("00000000063495b0 <", "00000000063495b0 <bogus>:\n00000000063495b0 <", 1),
            text.replace("00000000063495b0 <", "00000000063495b1 <", 1),
            text.replace("Disassembly of section .text:\n\n00000000063495b0", "00000000063495b0", 1).replace(" 63495b0:\t", "Disassembly of section .text:\n 63495b0:\t", 1),
            text.replace(" 63495b3:", "00000000063495b3 <bogus>:\n 63495b3:", 1),
            " 63495a0:\t00 \n" + text,
            ' 63495c6:\t48 81 e6 00 00 00 c0 \tand    $0xffffffffc0000000,%rsi' + "\n" + ' 63495ce:\t00 00 00 ' + "\n" + ' 63495d0:\t48 89 c8             \tmov    %rcx,%rax' + "\n",
            ' 63495c6:\t48 81 e6 00 00 00 c0 \tand    $0xffffffffc0000000,%rsi' + "\n" + ' 63495cd:\t00 00 00 00 00 00 00 00 ' + "\n",
            ' 63495c6:\t48 81 e6 00 00 00 c0 \tand    $0xffffffffc0000000,%rsi' + "\n\n" + ' 63495cd:\t00 00 00 ' + "\n" + ' 63495d0:\t48 89 c8             \tmov    %rcx,%rax' + "\n",
            ' 63495b0:\t48 89 c8             \tmov    %rcx,%rax' + "\n" + ' 63495b3:\t00 ' + "\n" + ' 63495b4:\t53                   \tpush   %rbx' + "\n",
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
                              + " 6349774:\t90\tnop\n")
        with self.assertRaises(ValueError):
            walk.strict_lines(
                packet_text()
                + " 6349775:\t90 90 90 90 90 90 90 90\tnop\n")

    def test_malformed_extra_instruction_refused(self):
        for bogus in (
                " 6349775:\tE8 00 00 00 00\tcall   63d9700 <bogus>",
                " 6349775: call 63d9700",
                " 6349775:\tzz zz\tcall   63d9700",
                "6349775 call 63d9700",
                " 6349775:\te8 00\tCALL   63d9700"):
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
        for bad in (b"", None, 100, [GOOD]):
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
        self.assertEqual(rec["census"]["strict"], 100)
        self.assertEqual(rec["census"]["calls_total"],
                         1)
        self.assertEqual(rec["census"]["jumps"], 13)
        self.assertEqual(rec["window"]["range"], "0x63495b0..0x6349775")
        self.assertEqual(len((PACKET / (NAME + ".hex")).read_bytes()),
                         453)
        self.assertEqual(0x6349775 - 0x63495b0, 453)

    def test_merged_check_and_toff_guards_preserved(self):
        before = (walk.PASS, walk.FAIL)
        walk.check("strict-lines positive control", True)
        self.assertEqual(walk.PASS, before[0] + 1)
        for call in (lambda: walk.check(123, True),
                     lambda: walk.check("x", 1),
                     lambda: walk.toff(True),
                     lambda: walk.toff(0x63495b0 + 0.0)):
            with self.assertRaises(ValueError):
                call()
        self.assertEqual(walk.toff(0x63495b0), 0x63495b0 - 0x1000)


if __name__ == "__main__":
    unittest.main()

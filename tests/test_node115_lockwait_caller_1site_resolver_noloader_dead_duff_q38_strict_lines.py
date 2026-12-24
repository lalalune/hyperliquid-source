import collections
import hashlib
import json
import re
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_lockwait_caller_1site_resolver_noloader_dead_duff_q38 as walk  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lockwait-caller-1site-resolver-noloader-dead-duff-q38")
NAME = "lockwait_caller_1site_resolver_noloader_dead_duff_q38"
GOOD = " 639f980:\tf3 0f 1e fa          \tendbr64"
NEXT = " 639f984:\t41 57                \tpush   %r15"


def packet_text():
    return (PACKET / (NAME + ".objdump.txt")).read_text(encoding="utf-8")


class StrictLinesTest(unittest.TestCase):
    def test_real_packet_positive_control(self):
        lines = walk.strict_lines(packet_text())
        self.assertEqual(len(lines), 185)
        self.assertEqual([walk.addr_of(line) for line in lines],
                         [addr for addr, _mn, _op in walk.EXPECT])
        self.assertEqual(walk.addr_of(lines[0]), 0x639F980)
        self.assertEqual(walk.addr_of(lines[-1]), 0x639FC33)
        self.assertEqual(
            sum(1 for line in lines
                if walk.mnemonic_of(line) == "call"), 5)
        self.assertEqual(
            collections.Counter(
                re.search(r"\tcall\s+([0-9a-f]+)", line).group(1)
                for line in lines
                if walk.mnemonic_of(line) == "call"
                and re.search(r"\tcall\s+([0-9a-f]+)", line)),
            {"6388310": 1, "63bf680": 1,
             "63f0b70": 1, "63f0d70": 1, "63f17b0": 1})
        self.assertEqual(
            [walk.addr_of(line) for line in lines
             if walk.mnemonic_of(line) == "call"
             and "63bf680" in line], [0x639FA64])
        self.assertEqual(
            [walk.addr_of(line) for line in lines
             if walk.mnemonic_of(line) == "ret"], [0x639FA27])

    def test_banner_and_continuation_lines_allowed(self):
        wide = (" 639f9ab:\t64 48 8b 04 25 28 00 "
                "\tmov    %fs:0x28,%rax")
        after = " 639f9b4:\t48 89 44 24 08       \tmov    %rax,0x8(%rsp)"
        text = ("\n/path/hl-node:     file format elf64-x86-64\n\n"
                "Disassembly of section .text:\n\n"
                "000000000639f9ab <sym+0x1>:\n"
                + wide + "\n 639f9b2:\t00 00 \n" + after + "\n")
        self.assertEqual(walk.strict_lines(text), [wide, after])
        cont = [line for line in packet_text().splitlines()
                if re.match(r"^\s*[0-9a-f]+:\t(?:[0-9a-f]{2} )+\s*$",
                            line)]
        self.assertEqual(len(cont), 5)
        self.assertEqual(len(walk.strict_lines(packet_text())), 185)

    def test_allowances_do_not_drop_appended_lines(self):
        text = packet_text()
        appended = [
            " 639fc38:\te8 00 00 00 00 \n",
            "Disassembly of section .text:\n",
            "000000000639fc38 <bogus>:\n",
            "/path/hl-node:     file format elf64-x86-64\n",
            "\n",
        ]
        for line in appended:
            with self.subTest(line=line):
                with self.assertRaises(ValueError):
                    walk.strict_lines(text + line)
        repeated = text.replace(
            "Disassembly of section .text:\n",
            "Disassembly of section .text:\n"
            "Disassembly of section .text:\n", 1)
        self.assertNotEqual(repeated, text)
        with self.assertRaises(ValueError):
            walk.strict_lines(repeated)
        wrong_label = text.replace(
            "000000000639f980 <", "000000000639f981 <", 1)
        self.assertNotEqual(wrong_label, text)
        with self.assertRaisesRegex(
                ValueError, "label address .* does not match"):
            walk.strict_lines(wrong_label)
        mid_label = text.replace(
            " 639f984:", "000000000639f984 <bogus>:\n 639f984:", 1)
        self.assertNotEqual(mid_label, text)
        with self.assertRaises(ValueError):
            walk.strict_lines(mid_label)
        out_of_order = text.replace(
            "Disassembly of section .text:\n\n000000000639f980",
            "000000000639f980", 1).replace(
            " 639f980:", "Disassembly of section .text:\n 639f980:", 1)
        self.assertNotEqual(out_of_order, text)
        with self.assertRaises(ValueError):
            walk.strict_lines(out_of_order)
        wrong_cont = text.replace(
            " 639f9b2:\t00 00 \n", " 639f9b3:\t00 00 \n", 1)
        self.assertNotEqual(wrong_cont, text)
        with self.assertRaises(ValueError):
            walk.strict_lines(wrong_cont)
        blank_break = text.replace(
            " 639f9b2:\t00 00 \n", "\n 639f9b2:\t00 00 \n", 1)
        self.assertNotEqual(blank_break, text)
        with self.assertRaises(ValueError):
            walk.strict_lines(blank_break)
        with self.assertRaises(ValueError):
            walk.strict_lines(" 639f970:\t00 \n" + text)
        with self.assertRaises(ValueError):
            walk.strict_lines(
                GOOD + "\n 639f984:\t00 \n"
                " 639f985:\t57                   \tpush   %rdi\n")

    def test_overlapping_address_refused(self):
        with self.assertRaisesRegex(
                ValueError, "inside preceding instruction"):
            walk.strict_lines(packet_text()
                              + " 639fc36:\t90\tnop\n")

    def test_malformed_extra_instruction_refused(self):
        for bogus in (
                " 639fc38:\tE8 00 00 00 00\tcall   63bf680 <lock-wait>",
                " 639fc38: call 63bf680",
                " 639fc38:\tzz zz\tcall   63bf680",
                "639fc38 call 63bf680",
                " 639fc38:\te8 00\tCALL   63bf680"):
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
        for bad in (b"", None, 185, [GOOD]):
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
        self.assertEqual(rec["census"]["strict"], 185)
        self.assertEqual(rec["census"]["calls"], 5)
        self.assertEqual(rec["window"]["range"],
                         "0x639f980..0x639fc38")
        self.assertEqual(len((PACKET / (NAME + ".hex")).read_bytes()),
                         696)

    def test_merged_check_and_toff_guards_preserved(self):
        before = (walk.PASS, walk.FAIL)
        walk.check("strict-lines positive control", True)
        self.assertEqual(walk.PASS, before[0] + 1)
        for call in (lambda: walk.check(123, True),
                     lambda: walk.check("x", 1),
                     lambda: walk.toff(True),
                     lambda: walk.toff(0x639F980 + 0.0)):
            with self.assertRaises(TypeError):
                call()
        self.assertEqual(walk.toff(0x639F980), 0x639F980 - 0x1000)


if __name__ == "__main__":
    unittest.main()

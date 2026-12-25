import collections
import hashlib
import json
from pathlib import Path
import re
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_lu_miss_caller_2site_trylock as walk  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-miss-caller-2site-trylock")
NAME = "lu_miss_caller_2site_trylock"
START, END = 0x63C9650, 0x63C9C80
PRE = ("\nartifacts/node/115/hl-node:     file format elf64-x86-64\n"
       "\n\nDisassembly of section .text:\n\n"
       "00000000063c9650 <sym>:\n")
A = " 63c9650:\t41 57                \tpush   %r15"
B = " 63c9652:\t41 56                \tpush   %r14"
W7 = " 63c9650:\t48 8d 35 90 7d 14 00 \tlea    0x147d90(%rip),%rsi"


def packet_text():
    return (PACKET / (NAME + ".objdump.txt")).read_text(encoding="utf-8")


def shown_size(line):
    return len(line.split("\t")[1].strip().split(" "))


class StrictLinesTest(unittest.TestCase):
    def test_real_packet_positive_control(self):
        lines = walk.strict_lines(packet_text())
        self.assertEqual(len(lines), 363)
        self.assertEqual(walk.addr_of(lines[0]), START)
        self.assertEqual(walk.addr_of(lines[-1]), 0x63C9C7B)
        self.assertEqual(walk.mnemonic_of(lines[0]), "push")
        self.assertEqual(walk.mnemonic_of(lines[-1]), "jmp")
        calls = [line for line in lines
                 if walk.mnemonic_of(line) == "call"]
        self.assertEqual(len(calls), 12)
        targets = collections.Counter()
        for line in calls:
            m = re.search(r"\tcall\s+([0-9a-f]+)", line)
            self.assertIsNotNone(m)
            targets[int(m.group(1), 16)] += 1
        self.assertEqual(dict(targets), {
            0x63C58B0: 1, 0x63F17B0: 1, 0x63C7620: 1, 0x63C50E0: 1,
            0x63C89C0: 1, 0x63C7EF0: 1, 0x63F0B70: 2, 0x63BF680: 1,
            0x63C9500: 1, 0x63D9700: 2})
        self.assertEqual(
            sorted(walk.addr_of(line) for line in calls
                   if re.search(r"\tcall\s+63d9700\b", line)),
            [0x63C9C29, 0x63C9C76])
        rets = [line for line in lines
                if walk.mnemonic_of(line) == "ret"]
        self.assertEqual([walk.addr_of(line) for line in rets],
                         [0x63C9868])

    def test_real_packet_tiles_window_exactly(self):
        text = packet_text()
        lines = walk.strict_lines(text)
        conts = [line for line in text.split("\n")
                 if re.match(r" *[0-9a-f]+:\t[0-9a-f ]+ \Z", line)]
        self.assertEqual(
            [(int(line.split(":", 1)[0], 16), shown_size(line))
             for line in conts],
            [(0x63C9877, 3), (0x63C992F, 1), (0x63C99F0, 1)])
        total = sum(shown_size(line) for line in lines + conts)
        self.assertEqual(total, 1584)
        self.assertEqual(END - START, 1584)
        self.assertEqual(walk.addr_of(lines[-1])
                         + shown_size(lines[-1]), END)
        self.assertTrue(all(shown_size(line) <= 7 for line in lines))
        rec = json.loads((PACKET / "records.json").read_text(
            encoding="utf-8"))
        self.assertEqual(rec["window"], {"range": "0x63c9650..0x63c9c80",
                                         "bytes": 1584, "strict": 363})
        self.assertEqual(len((PACKET / (NAME + ".hex")).read_bytes()),
                         1584)

    def test_packet_manifest_positive_control(self):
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

    def test_synthetic_preamble_and_continuation_allowed(self):
        text = (PRE + W7 + "\n 63c9657:\t00 00 00 \n"
                " 63c965a:\t41 57                \tpush   %r15\n")
        self.assertEqual(
            walk.strict_lines(text),
            [W7, " 63c965a:\t41 57                \tpush   %r15"])
        self.assertEqual(walk.strict_lines(PRE + A + "\n" + B + "\n"),
                         [A, B])
        self.assertEqual(walk.strict_lines(A + "\n" + B), [A, B])

    def test_malformed_variants_refused(self):
        real = packet_text()
        real_lines = real.split("\n")

        def inserted(extra):
            return "\n".join(real_lines[:20] + extra + real_lines[20:])

        variants = (
            inserted([""]),
            inserted(["artifacts/node/115/hl-node:     file format "
                      "elf64-x86-64"]),
            inserted(["Disassembly of section .text:"]),
            inserted(["00000000063c9700 <bogus>:"]),
            real + "\n\n",
            "\nDisassembly of section .text:\n\n"
            "artifacts/node/115/hl-node:     file format elf64-x86-64\n\n"
            "00000000063c9650 <sym>:\n" + A + "\n" + B + "\n",
            PRE.replace(
                "Disassembly",
                "artifacts/node/115/hl-node:     file format "
                "elf64-x86-64\n\nDisassembly") + A + "\n" + B + "\n",
            PRE.replace("000000",
                        "Disassembly of section .text:\n\n000000")
            + A + "\n" + B + "\n",
            PRE + "00000000063c9650 <sym2>:\n" + A + "\n" + B + "\n",
            PRE.replace("63c9650 <sym>", "63c9600 <sym>")
            + A + "\n" + B + "\n",
            PRE + A + "\n 63c9652:\t00 \n"
            " 63c9653:\t41 56                \tpush   %r14\n",
            PRE + W7 + "\n 63c9660:\t00 00 00 \n"
            " 63c9663:\t41 57                \tpush   %r15\n",
            PRE + W7 + "\n 63c9657:\t00 00 00 00 00 00 00 00 \n"
            " 63c965f:\t41 57                \tpush   %r15\n",
            PRE + " 63c9640:\t00 \n" + A + "\n" + B + "\n",
            PRE + " 63c9650:\t48 8d 35 90 7d 14 00 00 \t"
            "lea    0x147d90(%rip),%rsi\n"
            " 63c9658:\t41 57                \tpush   %r15\n",
            PRE + " 63c9650:\t" + " ".join(["90"] * 15) + " \tnop\n"
            " 63c965f:\t41 57                \tpush   %r15\n",
            PRE + A + "\n 63c9660:\t41 56                \tpush   %r14\n",
            PRE + W7 + "\n 63c9653:\t41 56                \tpush   %r14\n",
            PRE,
            "",
            PRE + A + "\n" + A + "\n",
            PRE + B + "\n" + A + "\n",
            real.rstrip("\n")
            + "\n 63c9c80:\tE8 00 00 00 00\tcall   63d9700 <bogus>\n",
            real.rstrip("\n") + "\nnot an objdump line\n",
        )
        for text in variants:
            with self.subTest(text=text[:80]):
                with self.assertRaises(ValueError):
                    walk.strict_lines(text)

    def test_non_str_text_refused(self):
        for bad in (b"", None, 363, [A]):
            with self.assertRaises(ValueError):
                walk.strict_lines(bad)

    def test_check_wrapper_preserved(self):
        before = (walk.PASS, walk.FAIL)
        walk.check("strict-lines positive control", True)
        self.assertEqual(walk.PASS, before[0] + 1)
        self.assertEqual(walk.FAIL, before[1])
        with self.assertRaises(ValueError):
            walk.check("strict-lines bad verdict", 1)


if __name__ == "__main__":
    unittest.main()

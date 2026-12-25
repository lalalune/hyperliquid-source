from pathlib import Path
import re
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_lu_miss_caller_10site_threetail as tool  # noqa: E402

PACKET = ROOT / "research" / "work-items" / "RE-001-node115-lu-miss-caller-10site-threetail"
NAME = "lu_miss_caller_10site_threetail"


def packet_text():
    return (PACKET / (NAME + ".objdump.txt")).read_text(encoding="utf-8")


class StrictLinesTest(unittest.TestCase):
    def test_real_packet_positive_control(self):
        lines = tool.strict_lines(packet_text())
        self.assertEqual(len(lines), 928)
        self.assertEqual(tool.addr_of(lines[0]), 0x63d17e0)
        self.assertEqual(tool.addr_of(lines[-1]), 0x63d2a7b)
        self.assertEqual(
            sum(1 for line in lines if tool.mnemonic_of(line) == "call"),
            20)

    def test_synthetic_continuation_tiles(self):
        head = packet_text().split("\n")[:7]
        addr = int(head[6].split(" ")[0], 16)
        text = "\n".join(head) + "\n" + (
            " %x:\t48 89 d8 48 89 c7 90 \tmov    %%rax,%%rbx\n"
            " %x:\t90 \n"
            " %x:\tc3                   \tret\n"
            % (addr, addr + 7, addr + 8))
        lines = tool.strict_lines(text)
        self.assertEqual([tool.addr_of(line) for line in lines],
                         [addr, addr + 8])

    def test_malformed_lines_refused(self):
        good = packet_text()
        rows = good.split("\n")
        insn = [i for i, row in enumerate(rows)
                if re_match_insn(row)]
        cases = {
            "empty": "",
            "not text": None,
            "preamble only": "\n".join(rows[:7]) + "\n",
            "no preamble": rows[insn[0]] + "\n",
            "garbage instead of instruction":
                "\n".join(rows[:insn[1]] + ["not an instruction"]
                           + rows[insn[1] + 1:]),
            "dropped instruction":
                "\n".join(rows[:insn[1]] + rows[insn[1] + 1:]),
            "blank line among instructions":
                "\n".join(rows[:insn[1]] + [""] + rows[insn[1]:]),
            "duplicate preamble":
                good + "Disassembly of section .text:\n",
            "trailing garbage": good + "garbage\n",
        }
        for label, text in cases.items():
            with self.subTest(case=label):
                with self.assertRaises(ValueError):
                    tool.strict_lines(text)


def re_match_insn(row):
    return re.match(r" [0-9a-f]+:\t[0-9a-f ]+\t[a-z]", row) is not None


if __name__ == "__main__":
    unittest.main()

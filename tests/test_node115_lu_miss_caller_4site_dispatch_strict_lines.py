from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_lu_miss_caller_4site_dispatch as tool  # noqa: E402

PACKET = ROOT / "research" / "work-items" / "RE-001-node115-lu-miss-caller-4site-dispatch"
NAME = "lu_miss_caller_4site_dispatch"


def packet_text():
    return (PACKET / (NAME + ".objdump.txt")).read_text(encoding="utf-8")


class StrictLinesTest(unittest.TestCase):
    def test_real_packet_positive_control(self):
        lines = tool.strict_lines(packet_text())
        self.assertEqual(len(lines), 1720)
        self.assertEqual(tool.addr_of(lines[0]), 0x635A7A0)
        self.assertEqual(tool.addr_of(lines[-1]), 0x635C6C2)
        self.assertEqual(
            sum(1 for line in lines if tool.mnemonic_of(line) == "call"),
            103)

    def test_synthetic_continuation_tiles(self):
        head = packet_text().split("\n")[:7]
        label = head[6]
        addr = int(label.split(" ")[0], 16)
        text = "\n".join(head) + "\n" + (
            " %x:\t48 89 d8 48 89 c7 90 \tmov    %%rax,%%rbx\n"
            " %x:\t90 \n"
            " %x:\tc3                   \tret\n"
            % (addr, addr + 7, addr + 8))
        lines = tool.strict_lines(text)
        self.assertEqual([tool.addr_of(line) for line in lines],
                         [addr, addr + 8])

    def test_malformed_exhibits_refused(self):
        good = packet_text()
        rows = good.split("\n")
        insn = [i for i, row in enumerate(rows)
                if tool._INSN_RE.match(row)]
        dropped = "\n".join(rows[:insn[1]] + rows[insn[1] + 1:])
        cases = {
            "empty": "",
            "preamble only": "\n".join(rows[:7]) + "\n",
            "no preamble": rows[insn[0]] + "\n",
            "dropped instruction": dropped,
            "duplicate preamble": good + "Disassembly of section .text:\n",
            "blank line among instructions":
                "\n".join(rows[:insn[1]] + [""] + rows[insn[1]:]),
            "garbage after label":
                "\n".join(rows[:7] + ["not an instruction"] + rows[7:]),
        }
        for label, text in cases.items():
            with self.subTest(case=label):
                with self.assertRaises(ValueError):
                    tool.strict_lines(text)


if __name__ == "__main__":
    unittest.main()

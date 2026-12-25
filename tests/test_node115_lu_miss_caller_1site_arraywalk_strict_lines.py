import collections
import hashlib
import json
import re
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_lu_miss_caller_1site_arraywalk as tool  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-miss-caller-1site-arraywalk")
NAME = "lu_miss_caller_1site_arraywalk"
GOOD = ' 635e2e0:\tf3 0f 1e fa          \tendbr64'
NEXT = ' 635e2e4:\t41 57                \tpush   %r15'


def packet_text():
    return (PACKET / (NAME + ".objdump.txt")).read_text(encoding="utf-8")


class StrictLinesTest(unittest.TestCase):
    def test_real_packet_positive_control(self):
        lines = tool.strict_lines(packet_text())
        self.assertEqual(len(lines), 898)
        self.assertEqual(tool.addr_of(lines[0]), 0x635e2e0)
        self.assertEqual(tool.mnemonic_of(lines[0]), "endbr64")
        self.assertEqual(tool.addr_of(lines[-1]), 0x635f310)
        self.assertEqual(tool.mnemonic_of(lines[-1]), "jmp")
        addrs = [tool.addr_of(line) for line in lines]
        self.assertEqual(addrs, sorted(set(addrs)))
        calls = [line for line in lines
                 if tool.mnemonic_of(line) == "call"]
        self.assertEqual(len(calls), 38)
        self.assertEqual(
            collections.Counter(
                re.search(r"\tcall\s+([0-9a-f]+)", line).group(1)
                for line in calls),
            {'634ebb0': 3, '6352fc0': 1, '63577f0': 1, '6360ed0': 1, '6362910': 1, '6364400': 1, '6364410': 1, '6364420': 1, '63be540': 1, '63bf5b6': 1, '63d9700': 1, '63ec4c0': 1, '63ed8b0': 1, '63edf10': 2, '63eec80': 1, '63ef8e0': 1, '63f0a60': 1, '63f0a90': 15, '63f0bf0': 1, '63f0d70': 1, '63f1ad0': 1})
        self.assertEqual(
            [tool.addr_of(line) for line in lines
             if tool.mnemonic_of(line) == "ret"],
            [0x635e7eb])
        self.assertEqual(
            sorted(tool.addr_of(line) for line in calls
                   if re.search(r"\tcall\s+63d9700\b", line)),
            [0x635f30b])

    def test_banner_and_continuation_lines_allowed(self):
        wide = ' 635e30d:\t64 48 8b 04 25 28 00 \tmov    %fs:0x28,%rax'
        after = ' 635e316:\t48 89 84 24 98 00 00 \tmov    %rax,0x98(%rsp)'
        text = ("\n/path/hl-node:     file format elf64-x86-64\n\n"
                "Disassembly of section .text:\n\n"
                "000000000635e30d <sym+0x1>:\n"
                + wide + "\n" + ' 635e314:\t00 00 ' + "\n" + after + "\n"
                + ' 635e31d:\t00 ' + "\n")
        self.assertEqual(tool.strict_lines(text), [wide, after])
        cont = [line for line in packet_text().splitlines()
                if re.match(r"^\s*[0-9a-f]+:\t(?:[0-9a-f]{2} )+\s*$",
                            line)]
        self.assertEqual(len(cont), 31)
        self.assertEqual(len(tool.strict_lines(packet_text())), 898)

    def test_allowances_do_not_drop_malformed_lines(self):
        text = packet_text()
        wide = ' 635e30d:\t64 48 8b 04 25 28 00 \tmov    %fs:0x28,%rax'
        mutations = [
            text + " 635f315:\te8 00 00 00 00 \n",
            text + "Disassembly of section .text:\n",
            text + "/path/hl-node:     file format elf64-x86-64\n",
            text + "000000000635f315 <bogus>:\n",
            text + "\n",
            text.replace(" 635e2e4:", "\n 635e2e4:", 1),
            text.replace("Disassembly of section .text:\n", "Disassembly of section .text:\nDisassembly of section .text:\n", 1),
            text.replace("file format elf64-x86-64\n", "file format elf64-x86-64\n/path/hl-node:     file format elf64-x86-64\n", 1),
            text.replace("000000000635e2e0 <", "000000000635e2e0 <bogus>:\n000000000635e2e0 <", 1),
            text.replace("000000000635e2e0 <", "000000000635e2e1 <", 1),
            text.replace("/home/hatch/workspace/hl-wt-calls320-115/artifacts/node/115/hl-node:     file format elf64-x86-64\n", "Disassembly of section .text:\n", 1).replace("Disassembly of section .text:\n\n000000000635e2e0", "/path/hl-node:     file format elf64-x86-64\n\n000000000635e2e0", 1),
            text.replace(" 635e2e4:", "000000000635e2e4 <bogus>:\n 635e2e4:", 1),
            " 635e000:\t00 \n" + text,
            text.replace(' 635e314:\t00 00 \n', ' 635e315:\t00 00 \n', 1),
            wide + "\n" + ' 635e314:\t00 00 00 00 00 00 00 00 ' + "\n" + ' 635e31c:\t41 57                \tpush   %r15' + "\n",
            text.replace(' 635e314:\t00 00 \n', '\n 635e314:\t00 00 \n', 1),
            text.replace(' 635e314:\t00 00 \n', 'Disassembly of section .text:\n 635e314:\t00 00 \n', 1),
            ' 635e2e0:\tf3 0f 1e fa          \tendbr64' + "\n" + ' 635e2e4:\t00 ' + "\n" + ' 635e2e5:\t41 57                \tpush   %r15' + "\n",
            wide + "\n" + ' 635e314:\t00 00 ' + "\n" + ' 635e316:\t00 ' + "\n" + ' 635e317:\t41 57                \tpush   %r15' + "\n",
            text + " 635f31d:\t90\tnop\n",
            text.replace(" 635e2e4:", " 635e2e5:", 1),
        ]
        for mutated in mutations:
            with self.subTest(mutated=mutated[:60]):
                self.assertNotEqual(mutated, text)
                with self.assertRaises(ValueError):
                    tool.strict_lines(mutated)

    def test_overlapping_and_shown_size_refused(self):
        with self.assertRaisesRegex(
                ValueError, "instruction addresses do not tile"):
            tool.strict_lines(packet_text()
                              + " 635f310:\t90\tnop\n")
        with self.assertRaises(ValueError):
            tool.strict_lines(
                packet_text()
                + " 635f315:\t90 90 90 90 90 90 90 90\tnop\n")

    def test_malformed_extra_instruction_refused(self):
        for bogus in (
                " 635f315:\tE8 00 00 00 00\tcall   63d9700 <bogus>",
                " 635f315: call 63d9700",
                " 635f315:\tzz zz\tcall   63d9700",
                "635f315 call 63d9700",
                " 635f315:\te8 00\tCALL   63d9700"):
            with self.subTest(bogus=bogus):
                with self.assertRaisesRegex(
                        ValueError,
                        "not a strict objdump instruction line"):
                    tool.strict_lines(packet_text().rstrip("\n")
                                      + "\n" + bogus + "\n")

    def test_duplicate_and_shuffled_addresses_refused(self):
        for text in (GOOD + "\n" + GOOD + "\n",
                     NEXT + "\n" + GOOD + "\n"):
            with self.assertRaisesRegex(
                    ValueError, "instruction addresses do not tile"):
                tool.strict_lines(text)

    def test_non_str_text_refused(self):
        for bad in (b"", None, 898, [GOOD]):
            with self.assertRaisesRegex(
                    ValueError, "objdump text must be exact"):
                tool.strict_lines(bad)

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
            data = (PACKET / name.strip().lstrip("*")).resolve().read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), digest)
        rec = json.loads(
            (PACKET / "records.json").read_text(encoding="utf-8"))
        self.assertIs(type(rec["exhibits"][1]["strict"]), int)
        self.assertEqual(rec["exhibits"][1]["strict"], 898)
        self.assertEqual(rec["exhibits"][0]["bytes"], 4149)
        self.assertEqual(rec["exhibits"][0]["range"],
                         "0x635e2e0..0x635f315")
        self.assertEqual(rec["window"]["strict"], 898)
        self.assertEqual(rec["window"]["bytes"], 4149)
        self.assertEqual(rec["calls"]["total"], 38)
        self.assertEqual(rec["lu_miss_sites"][0]["site"], "0x635f30b")
        self.assertEqual(len((PACKET / (NAME + ".hex")).read_bytes()),
                         4149)
        self.assertEqual(0x635f315 - 0x635e2e0, 4149)

    def test_merged_check_guards_preserved(self):
        before = (tool.PASS, len(tool.FAILURES))
        tool.check("strict-lines positive control", True)
        self.assertEqual(tool.PASS, before[0] + 1)
        for call in (lambda: tool.check(123, True),
                     lambda: tool.check("x", 1),
                     lambda: tool.check("x", True, 1.5)):
            with self.assertRaises(ValueError):
                call()
        self.assertEqual(len(tool.FAILURES), before[1])


if __name__ == "__main__":
    unittest.main()

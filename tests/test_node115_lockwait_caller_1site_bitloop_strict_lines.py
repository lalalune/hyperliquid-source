import hashlib
import importlib.util
import json
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "node115_lockwait_caller_1site_bitloop.py"
PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lockwait-caller-1site-bitloop")
NAME = "lockwait_caller_1site_bitloop"


def load_tool():
    spec = importlib.util.spec_from_file_location("bitloop", TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class StrictLinesTest(unittest.TestCase):
    def setUp(self):
        self.tool = load_tool()
        self.records = json.loads((PACKET / "records.json").read_text())
        self.text = (PACKET / (NAME + ".objdump.txt")).read_text()

    def test_strict_lines_and_call_census(self):
        lines = self.tool.strict_lines(self.text)
        self.assertEqual(len(lines), 446)
        self.assertEqual(self.records["census"]["strict"], 446)
        calls = [l for l in lines if self.tool.mnemonic_of(l) == "call"]
        self.assertEqual(len(calls), 13)
        self.assertEqual(self.records["calls"]["total"], 13)
        tgt = {}
        for l in calls:
            t = int(re.search(r"\tcall\s+([0-9a-f]+)", l).group(1), 16)
            tgt[t] = tgt.get(t, 0) + 1
        self.assertEqual(tgt, {0x63F17B0: 2, 0x63AC480: 1, 0x63F0960: 1,
                               0x63F0B70: 2, 0x63C0340: 1, 0x63606D0: 1,
                               0x63BF680: 1, 0x63F0A70: 1, 0x6360610: 1,
                               0x635F340: 1, 0x63F0D70: 1})
        self.assertEqual(
            [self.tool.addr_of(l) for l in calls
             if "63bf680" in l], [0x636286F])
        rets = [l for l in lines if self.tool.mnemonic_of(l) == "ret"]
        self.assertEqual([self.tool.addr_of(l) for l in rets],
                         [0x636282D])
        self.assertEqual(self.records["census"]["jumps"], 49)
        self.assertEqual(self.records["census"]["calls"], 13)

    def test_exhibit_bounds_and_hex(self):
        lines = self.tool.strict_lines(self.text)
        self.assertEqual(self.tool.addr_of(lines[0]), 0x6362190)
        self.assertIn("endbr64", lines[0])
        self.assertEqual(self.tool.addr_of(lines[-1]), 0x63628FC)
        self.assertIn("call", lines[-1])
        self.assertIn("63f0d70", lines[-1])
        hexb = (PACKET / (NAME + ".hex")).read_bytes()
        self.assertEqual(len(hexb), 1905)
        self.assertEqual(0x6362901 - 0x6362190, 1905)

    def test_manifest_digests(self):
        entries = []
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ")
            entries.append(name)
            self.assertEqual(
                hashlib.sha256((PACKET / name).read_bytes()).hexdigest(),
                digest)
        self.assertEqual(entries, ["README.md", "EVIDENCE.md",
                                   "records.json", NAME + ".hex",
                                   NAME + ".objdump.txt"])

    def test_preamble_and_continuation_allowed(self):
        head = self.text.splitlines()[:7]
        self.assertEqual(head[1].endswith(
            ":     file format elf64-x86-64"), True)
        self.assertEqual(head[4], "Disassembly of section .text:")
        self.assertTrue(head[6].startswith("0000000006362190 <"))
        conts = [l for l in self.text.splitlines()
                 if re.match(r" *[0-9a-f]+:\t(?:[0-9a-f]{2} )+\Z", l)]
        self.assertEqual(len(conts), 32)
        wrapped = ("\nartifacts/node/115/hl-node:     file format "
                   "elf64-x86-64\n\n\nDisassembly of section .text:\n\n"
                   "0000000006362190 <fn>:\n"
                   " 6362190:\t48 8b 04 25 00 00 00 \tmov    0x0,%rax\n"
                   " 6362197:\t00 \n"
                   " 6362198:\tc3                   \tret\n")
        self.assertEqual(len(self.tool.strict_lines(wrapped)), 2)

    def test_appended_allowance_lines_refused(self):
        for extra in (
                "Disassembly of section .text:\n",
                "artifacts/node/115/hl-node:     file format "
                "elf64-x86-64\n",
                "0000000006362901 <bogus>:\n",
                "\n",
                " 6362901:\te8 00 00 00 00 \n"):
            with self.assertRaises(ValueError):
                self.tool.strict_lines(self.text + extra)

    def test_misplaced_allowances_refused(self):
        cases = [
            self.text.replace(" 6362190:",
                              "0000000006362190 <bogus>:\n 6362190:", 1),
            self.text.replace("0000000006362190 <",
                              "0000000006362000 <", 1),
            self.text.replace(" 6362190:",
                              " 6362180:\te8 00 00 00 00 \n 6362190:", 1),
            self.text.replace(" 63621d5:", " 63621d6:", 1),
            self.text + " 63628fd:\t90                \tnop\n",
        ]
        for text in cases:
            with self.assertRaises(ValueError):
                self.tool.strict_lines(text)

    def test_malformed_and_reordered_refused(self):
        for extra in (
                " 6362901:\tE8 00 00 00 00\tcall   63bf680\n",
                " 6362901:\tzz zz\tcall   63bf680\n",
                " 6362901:\t\tcall   63bf680\n",
                " 6362901: e8 00 00 00 00 call 63bf680\n"):
            with self.assertRaises(ValueError):
                self.tool.strict_lines(self.text + extra)
        lines = self.text.splitlines()
        with self.assertRaises(ValueError):
            self.tool.strict_lines(
                self.text + lines[-1] + "\n")
        swapped = lines[:]
        swapped[7], swapped[8] = swapped[8], swapped[7]
        with self.assertRaises(ValueError):
            self.tool.strict_lines("\n".join(swapped) + "\n")


if __name__ == "__main__":
    unittest.main()

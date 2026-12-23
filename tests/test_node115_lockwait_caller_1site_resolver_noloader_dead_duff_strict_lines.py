import hashlib
import json
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_lockwait_caller_1site_resolver_noloader_dead_duff as walk  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lockwait-caller-1site-resolver-noloader-dead-duff")
NAME = "lockwait_caller_1site_resolver_noloader_dead_duff"
GOOD = " 63a01c0:\tf3 0f 1e fa          \tendbr64"
NEXT = " 63a01c4:\t41 57                \tpush   %r15"


def packet_text():
    return (PACKET / (NAME + ".objdump.txt")).read_text(encoding="utf-8")


class StrictLinesTest(unittest.TestCase):
    def test_real_packet_positive_control(self):
        lines = walk.strict_lines(packet_text())
        self.assertEqual(len(lines), 185)
        self.assertEqual([walk.addr_of(line) for line in lines],
                         [addr for addr, _mn, _op in walk.EXPECT])
        self.assertEqual(walk.addr_of(lines[0]), 0x63A01C0)
        self.assertEqual(walk.addr_of(lines[-1]), 0x63A0473)
        self.assertEqual(
            sum(1 for line in lines
                if walk.mnemonic_of(line) == "call"), 5)

    def test_banner_and_continuation_lines_allowed(self):
        text = ("\n/path/hl-node:     file format elf64-x86-64\n\n"
                "Disassembly of section .text:\n\n"
                "00000000063a01c0 <sym+0x1>:\n"
                + GOOD + "\n 63a01d7:\t00 00 \n" + NEXT + "\n")
        self.assertEqual(walk.strict_lines(text), [GOOD, NEXT])

    def test_malformed_extra_instruction_refused(self):
        # Regression: the old filter silently dropped each of these, so
        # the exhibit still passed strict/call/EXPECT checks.
        for bogus in (
                " 63a0478:\tE8 00 00 00 00\tcall   63bf680 <lock-wait>",
                " 63a0478: call 63bf680",
                " 63a0478:\tzz zz\tcall   63bf680",
                "63a0478 call 63bf680",
                " 63a0478:\te8 00\tCALL   63bf680"):
            with self.subTest(bogus=bogus):
                with self.assertRaisesRegex(
                        ValueError, "malformed objdump exhibit line"):
                    walk.strict_lines(packet_text().rstrip("\n")
                                      + "\n" + bogus + "\n")

    def test_duplicate_and_shuffled_addresses_refused(self):
        for text in (GOOD + "\n" + GOOD + "\n",
                     NEXT + "\n" + GOOD + "\n"):
            with self.assertRaisesRegex(
                    ValueError, "not strictly increasing"):
                walk.strict_lines(text)

    def test_non_str_text_refused(self):
        for bad in (b"", None, 185, [GOOD]):
            with self.assertRaisesRegex(
                    ValueError, "strict_lines requires exact str"):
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
        self.assertEqual(rec["window"]["range"],
                         "0x63a01c0..0x63a0478")
        self.assertEqual(len((PACKET / (NAME + ".hex")).read_bytes()),
                         696)

    def test_merged_check_and_toff_guards_preserved(self):
        before = (walk.PASS, walk.FAIL)
        walk.check("strict-lines positive control", True)
        self.assertEqual(walk.PASS, before[0] + 1)
        for call in (lambda: walk.check(123, True),
                     lambda: walk.check("x", 1),
                     lambda: walk.toff(True),
                     lambda: walk.toff(4096.0)):
            with self.assertRaises(TypeError):
                call()
        self.assertEqual(walk.toff(0x63A01C0), 0x63A01C0 - 0x1000)


if __name__ == "__main__":
    unittest.main()

import hashlib
from pathlib import Path
import re
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_lu_miss_caller_1site_lookup as walk  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-miss-caller-1site-lookup")
NAME = "lu_miss_caller_1site_lookup"
PREAMBLE = ["", "artifacts/node/115/hl-node:     file format elf64-x86-64",
            "", "", "Disassembly of section .text:", "",
            "0000000000001000 <sym>:"]
WRAPPED = " 1000:\t48 89 d0 00 00 00 00 \tmov    %rdx,%rax"
RET = " 1008:\tc3                   \tret"


def packet_lines():
    text = (PACKET / (NAME + ".objdump.txt")).read_text(encoding="utf-8")
    return text, text.split("\n")


def exhibit(*body):
    return "\n".join(PREAMBLE + list(body) + [""])


class StrictLinesTest(unittest.TestCase):
    def test_real_packet_positive_control(self):
        text, _raw = packet_lines()
        lines = walk.strict_lines(text)
        self.assertEqual(len(lines), 75)
        self.assertEqual(walk.addr_of(lines[0]), 0x63D3F0E)
        self.assertEqual(walk.addr_of(lines[-1]), 0x63D4047)
        self.assertEqual((walk.START, walk.END), (0x63D3F0E, 0x63D4048))
        self.assertEqual(walk.END - walk.START, 314)
        shown = sum(len(re.match(r" *[0-9a-f]+:\t([0-9a-f ]+?) *\t",
                                 line).group(1).split(" "))
                    for line in lines)
        cont = [line for line in text.split("\n")
                if walk._CONT_RE.match(line)]
        self.assertEqual(len(cont), 1)
        self.assertEqual(cont[0], " 63d3f8a:\t00 ")
        cont_bytes = sum(len(line.split("\t")[1].strip().split(" "))
                         for line in cont)
        self.assertEqual(shown + cont_bytes, 314)

    def test_call_and_ret_positive_controls(self):
        text, _raw = packet_lines()
        lines = walk.strict_lines(text)
        calls = [line for line in lines
                 if walk.mnemonic_of(line) == "call"]
        self.assertEqual([walk.addr_of(line) for line in calls],
                         [0x63D4003])
        targets = {}
        for line in calls:
            target = int(re.search(r"\tcall\s+([0-9a-f]+)", line).group(1),
                         16)
            targets[target] = targets.get(target, 0) + 1
        self.assertEqual(targets, {0x63D9700: 1})
        rets = [line for line in lines if walk.mnemonic_of(line) == "ret"]
        self.assertEqual([walk.addr_of(line) for line in rets], [0x63D4047])

    def test_manifest_positive_control(self):
        man = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8")
        entries = [line.split("  ", 1) for line in man.strip().split("\n")]
        self.assertEqual(len(entries), 5)
        self.assertEqual(
            sorted(name for _digest, name in entries),
            ["EVIDENCE.md", "README.md", NAME + ".hex",
             NAME + ".objdump.txt", "records.json"])
        for digest, name in entries:
            data = (PACKET / name).read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), digest)
        self.assertEqual(len((PACKET / (NAME + ".hex")).read_bytes()), 314)

    def test_wrapped_continuation_positive_control(self):
        text = exhibit(WRAPPED, " 1007:\t00 ", RET)
        self.assertEqual(walk.strict_lines(text), [WRAPPED, RET])

    def test_preamble_malformed_refused(self):
        _text, raw = packet_lines()
        fmt, section, label = raw[1], raw[4], raw[6]
        mid = 7 + 30
        variants = [
            raw[:-1] + [fmt, ""],
            raw[:-1] + [section, ""],
            raw[:-1] + [label, ""],
            raw[:2] + [fmt] + raw[2:],
            raw[:5] + [section] + raw[5:],
            raw[:7] + [label] + raw[7:],
            [raw[0], section, "", fmt, "", label] + raw[7:],
            [raw[0], fmt, "", label, section, ""] + raw[7:],
            raw[:mid] + [label] + raw[mid:],
            raw[:mid] + [section] + raw[mid:],
            raw[:6] + [label.replace("63d3f0e", "63d3f0f")] + raw[7:],
            raw[:6] + raw[7:],
            raw[:1] + raw[2:],
            raw[:4] + raw[5:],
            raw[:mid] + [""] + raw[mid:],
        ]
        for variant in variants:
            with self.subTest(variant=variant[:8]):
                with self.assertRaises(ValueError):
                    walk.strict_lines("\n".join(variant))

    def test_continuation_malformed_refused(self):
        _text, raw = packet_lines()
        cont_at = next(i for i, line in enumerate(raw)
                       if walk._CONT_RE.match(line))
        variants = [
            raw[:-1] + [" 63d4048:\t00 ", ""],
            raw[:cont_at] + [" 63d3f8a:\t00 00 00 00 00 00 00 00 "]
            + raw[cont_at + 1:],
            raw[:cont_at] + [raw[4]] + raw[cont_at:],
            raw[:cont_at] + [""] + raw[cont_at:],
        ]
        for variant in variants:
            with self.subTest(variant=variant[cont_at - 1:cont_at + 2]):
                with self.assertRaises(ValueError):
                    walk.strict_lines("\n".join(variant))
        for body in (
                (WRAPPED, " 1007:\t00 ", " 1008:\t00 ",
                 " 1009:\tc3                   \tret"),
                (WRAPPED, " 1003:\t00 ", RET),
                (" 1000:\t49 89 d0             \tmov    %rdx,%r8",
                 " 1003:\t00 ",
                 " 1004:\tc3                   \tret")):
            with self.subTest(body=body):
                with self.assertRaises(ValueError):
                    walk.strict_lines(exhibit(*body))

    def test_tiling_malformed_refused(self):
        _text, raw = packet_lines()
        mid = 7 + 30
        wide = raw[7].replace("49 89 d0", "49 89 d0 00 00 00 00 00")
        variants = [
            raw[:mid] + raw[mid + 1:],
            raw[:7] + [wide] + raw[8:],
            raw[:mid] + [raw[mid]] + raw[mid:],
        ]
        for variant in variants:
            with self.subTest(variant=variant[mid - 1:mid + 2]):
                with self.assertRaises(ValueError):
                    walk.strict_lines("\n".join(variant))

    def test_incomplete_or_non_text_refused(self):
        for bad in (b"", None, 75, [WRAPPED]):
            with self.assertRaises(ValueError):
                walk.strict_lines(bad)
        for text in ("", "\n", exhibit(), "\n".join(PREAMBLE) + "\n"):
            with self.assertRaises(ValueError):
                walk.strict_lines(text)

    def test_check_guard_preserved(self):
        before = (walk.PASS, walk.FAIL)
        walk.check("strict-lines positive control", True)
        self.assertEqual(walk.PASS, before[0] + 1)
        self.assertEqual(walk.FAIL, before[1])
        with self.assertRaises(ValueError):
            walk.check("strict-lines bad verdict", 1)


if __name__ == "__main__":
    unittest.main()

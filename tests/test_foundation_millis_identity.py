"""decode_export attests bytes and instruction boundaries through one
validated objdump-row reader: row-like lines are never silently skipped
or merged, and the extent/body identity is exact."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from foundation_millis import decode_export

GOOD = (
    "\nnode115:     file format elf64-x86-64\n\n\n"
    "Disassembly of section .text:\n\n"
    "0000000000001000 <_start>:\n"
    " 1000:\t55                   \tpush   rbp\n"
    " 1001:\t48 89 e5             \tmov    rbp,rsp\n"
    " 1004:\tc3                   \tret\n"
)
BODY = b"\x55\x48\x89\xe5\xc3"
# A 10-byte instruction as default-width objdump wraps it: a seven-byte
# chunk carrying the mnemonic, then an empty-mnemonic continuation row
# ending in the space after its last byte pair.
WRAPPED = (
    " 1000:\t48 b8 01 02 03 04 05 \tmovabs rax,0x807060504030201\n"
    " 1007:\t06 07 08 \n"
    " 100a:\tc3                   \tret\n"
)
WRAPPED_BODY = bytes.fromhex("48b80102030405060708c3")


class DecodeExportIdentity(unittest.TestCase):
    def test_canonical_output_attests(self):
        self.assertEqual(
            decode_export(GOOD, 0x1000, 0x1005, BODY),
            {0x1000: b"\x55", 0x1001: b"\x48\x89\xe5", 0x1004: b"\xc3"})
        # CRLF endings, a missing final newline, an interleaved source
        # line, a mid-extent label, a trailing label at the end, an
        # in-extent relocation row and a (bad)/.byte row keep meaning.
        variants = [
            GOOD.replace("\n", "\r\n"),
            GOOD.rstrip("\n"),
            GOOD.replace(" 1004:", "src/main.rs:42\n 1004:"),
            GOOD.replace(" 1004:", "0000000000001004 <_start+0x4>:\n 1004:"),
            GOOD + "0000000000001005 <next>:\n",
            GOOD.replace(" 1004:", " 1002: R_X86_64_PC32\tsymbol-0x4\n 1004:"),
        ]
        for text in variants:
            with self.subTest(text=text[:40]):
                self.assertEqual(len(decode_export(text, 0x1000, 0x1005, BODY)), 3)
        bad = " 1000:\tff                   \t(bad)\n 1001:\tfe                   \t.byte 0xfe\n"
        self.assertEqual(decode_export(bad, 0x1000, 0x1002, b"\xff\xfe"),
                         {0x1000: b"\xff", 0x1001: b"\xfe"})
        # Empty extent with only headers attests the empty dict.
        self.assertEqual(decode_export(GOOD.split(" 1000:")[0], 0x1000, 0x1000, b""), {})

    def test_wrapped_instruction_is_one_boundary(self):
        rows = decode_export(WRAPPED, 0x1000, 0x100B, WRAPPED_BODY)
        self.assertEqual(rows, {0x1000: WRAPPED_BODY[:10], 0x100A: b"\xc3"})
        # The same bytes on one wide row (--insn-width=16) agree.
        wide = (" 1000:\t48 b8 01 02 03 04 05 06 07 08"
                "                   \tmovabs rax,0x807060504030201\n"
                " 100a:\tc3                   \tret\n")
        self.assertEqual(decode_export(wide, 0x1000, 0x100B, WRAPPED_BODY), rows)
        # A 15-byte instruction wraps 7+7+1.
        body15 = bytes(range(15))
        text15 = (" 1000:\t00 01 02 03 04 05 06 \tnop\n"
                  " 1007:\t07 08 09 0a 0b 0c 0d \n"
                  " 100e:\t0e \n")
        self.assertEqual(decode_export(text15, 0x1000, 0x100F, body15),
                         {0x1000: body15})

    def test_row_like_lines_are_refused_not_skipped(self):
        foreign = [
            " 1005:\tFF\t.byte 0xff\n",          # uppercase byte pair
            " 1005:\tff\n",                       # truncated, no trailing space
            " 1005:\tfff \t.byte 0xff\n",         # three-hex run
            " 1005:\tf \t.byte 0x0f\n",           # single nibble
            " 1005:\t0xff \t.byte 0xff\n",        # 0x-prefixed byte
            " 01005:\tff \t.byte 0xff\n",         # leading-zero address
            " 1005 :\tff \t.byte 0xff\n",         # space before colon
            " 0x1005:\tff \t.byte 0xff\n",        # 0x-prefixed address
            " 1005:\tff\u00a0.byte 0xff\n",       # NBSP separator
            " 1005:\tff \t.byte\x07 0xff\n",      # control in mnemonic
        ]
        for line in foreign:
            with self.subTest(line=line):
                with self.assertRaises(ValueError):
                    decode_export(GOOD + line, 0x1000, 0x1005, BODY)
        # Even with an empty extent, garbage rows attest nothing.
        with self.assertRaises(ValueError):
            decode_export(" 1000:\tFF\tpush rbp\n", 0x1000, 0x1000, b"")
        # A form feed does not split one output into two rows.
        with self.assertRaises(ValueError):
            decode_export(GOOD.replace("\n 1004:", "\x0c 1004:"),
                          0x1000, 0x1005, BODY)

    def test_continuation_needs_a_wrapped_instruction(self):
        cases = [
            # Empty mnemonic after a one-byte instruction would silently
            # move the boundary; objdump only wraps a seven-byte chunk.
            " 1000:\t55 \n 1001:\tc3 \n",
            # Empty mnemonic as the first row is a truncated row.
            " 1000:\t55 \n",
            # Continuation without the canonical trailing space.
            WRAPPED.replace("06 07 08 \n", "06 07 08\n"),
            # Continuation at the wrong address.
            WRAPPED.replace(" 1007:", " 1008:"),
            # A second continuation after a short tail chunk.
            WRAPPED.replace(" 100a:\tc3                   \tret\n",
                            " 100a:\tc3 \n"),
            # Sixteen bytes cannot be one x86 instruction, wrapped or not.
            " 1000:\t" + " ".join(["90"] * 16) + " \tnop\n",
            (" 1000:\t90 90 90 90 90 90 90 \tnop\n"
             " 1007:\t90 90 90 90 90 90 90 \n"
             " 100e:\t90 90 \n"),
        ]
        extents = [(0x1000, 0x1002, b"\x55\xc3"), (0x1000, 0x1001, b"\x55"),
                   (0x1000, 0x100B, WRAPPED_BODY), (0x1000, 0x100B, WRAPPED_BODY),
                   (0x1000, 0x100B, WRAPPED_BODY), (0x1000, 0x1010, b"\x90" * 16),
                   (0x1000, 0x1010, b"\x90" * 16)]
        for text, (start, end, body) in zip(cases, extents):
            with self.subTest(text=text[:40]):
                with self.assertRaises(ValueError):
                    decode_export(text, start, end, body)

    def test_labels_and_relocations_name_the_extent(self):
        cases = [
            GOOD.replace("<_start>", "<_start>").replace(
                "0000000000001000", "0000000000000fff"),   # label before start
            GOOD + "0000000000001006 <next>:\n",           # label past end
            GOOD.replace(" 1004:", "0000000000001002 <mid>:\n 1004:"),
            GOOD.replace("0000000000001000 <_start>:",
                         "000000000000100A <_start>:"),    # uppercase label
            GOOD.replace(" 1004:", " 1005: R_X86_64_PC32\tsymbol-0x4\n 1004:"),
            GOOD.replace(" 1004:", " 01002: R_X86_64_PC32\tsymbol-0x4\n 1004:"),
        ]
        for text in cases:
            with self.subTest(text=text[:40]):
                with self.assertRaises(ValueError):
                    decode_export(text, 0x1000, 0x1005, BODY)

    def test_extent_and_body_identity_is_exact(self):
        cases = [
            (GOOD.encode(), 0x1000, 0x1005, BODY),        # bytes output
            (GOOD, True, 0x1005, BODY),                  # bool start
            (GOOD, 0x1000, 0x1005, bytearray(BODY)),      # bytearray body
            (GOOD, 0x1000, 0x1005, BODY.decode("latin-1")),
            (GOOD, 0x1005, 0x1000, b""),                  # inverted extent
            ("", -2, -2, b""),                            # negative extent
            (GOOD, 0x1000, 0x1004, BODY),                 # body longer than extent
            (GOOD, 0x1000, 0x1005, BODY[:-1] + b"\x00"),  # byte disagreement
            (GOOD + GOOD.split("Disassembly")[1], 0x1000, 0x1005, BODY),
        ]
        for args in cases:
            with self.subTest(args=args[1:]):
                with self.assertRaises(ValueError):
                    decode_export(*args)


if __name__ == "__main__":
    unittest.main()

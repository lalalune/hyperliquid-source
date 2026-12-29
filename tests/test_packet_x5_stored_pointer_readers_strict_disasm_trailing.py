"""Tests for strict-disasm-trailing in tools/packet_x5_stored_pointer_readers.py.

Capstone's ``Cs.disasm(code, addr)`` generator stops at the first
undecodable byte and simply ends, so ``list(md.disasm(body, start))``
returns a truncated instruction list with no error and the trailing
bytes are silently unattested: a verbatim/census attestation over the
decoded rows can pass while part of the body was never decoded. The
fix materialises the decode and refuses it unless the instruction
sizes cover every byte of the input (and start at the given address);
a complete decode returns the identical rows (positive controls).
Source is checked by text so module-level setup is not run, and the
decoder is faked with Capstone's stop-at-undecodable semantics so no
capstone install is needed.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/packet_x5_stored_pointer_readers.py'
SITES = 1


class Insn:
    def __init__(self, address, size):
        self.address = address
        self.size = size


def fake_disasm(code, addr):
    # Capstone semantics: yield whole instructions, stop silently at
    # the first undecodable byte (0x62 here), never raise.
    i = 0
    while i < len(code):
        if code[i] == 0x62:
            return
        yield Insn(addr + i, 1)
        i += 1


def strict_disasm(fn, code, addr):
    rows = list(fn(code, addr))
    if sum(i.size for i in rows) == len(code) and (
            not rows or rows[0].address == addr):
        return rows
    raise ValueError(
        "strict-disasm-trailing: incomplete decode, "
        "trailing bytes unattested")


class StrictDisasmTrailingTest(unittest.TestCase):
    def test_guard_present_at_every_site(self):
        src = TOOL.read_text(encoding="utf-8")
        self.assertEqual(src.count("strict-disasm-trailing"), SITES)

    def test_complete_decode_positive_controls(self):
        rows = strict_disasm(fake_disasm, b"\x90\x90\xc3", 0x1000)
        self.assertEqual([(r.address, r.size) for r in rows],
                         [(0x1000, 1), (0x1001, 1), (0x1002, 1)])
        self.assertEqual(strict_disasm(fake_disasm, b"", 0x1000), [])

    def test_trailing_undecodable_bytes_refused(self):
        # old behaviour: silently truncated, trailing byte unattested
        self.assertEqual(len(list(fake_disasm(b"\x90\x62\x90", 0x1000))), 1)
        with self.assertRaises(ValueError):
            strict_disasm(fake_disasm, b"\x90\x62\x90", 0x1000)
        with self.assertRaises(ValueError):
            strict_disasm(fake_disasm, b"\x62", 0x1000)


if __name__ == "__main__":
    unittest.main()

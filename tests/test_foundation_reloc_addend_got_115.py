import importlib.util
from pathlib import Path
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-001-node115-agy-foundation-relocation-fields"
spec = importlib.util.spec_from_file_location("reloc_verify_foundation_reloc_addend_got", PKT / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)

SECTIONS = {
    ".rodata": (0x0FF000, 0x101000),
    ".text": (0x101000, 0x200000),
    ".data.rel.ro": (0x400000, 0x400100),
    ".got": (0x400100, 0x400200),
    ".data": (0x500000, 0x510000),
    ".bss": (0x510000, 0x520000),
    ".plt": (0x600000, 0x601000),
}


class Img:
    tls_size = 0x20
    tls_memsz = 0x18
    fde_starts = {0x101000}
    rela_dyn = {0x400100: (8, 0x0FF100), 0x400108: (8, 0x101000)}

    def section_of(self, va):
        for name, (lo, hi) in SECTIONS.items():
            if lo <= va < hi:
                return name
        return "NONE"


START = 0x101100
OFF = 16
P = START + OFF


def field(kind, addend, disp, prefix):
    sb = bytearray(64)
    sb[OFF - len(prefix):OFF] = prefix
    tb = bytearray(sb)
    struct.pack_into("<i", tb, OFF, disp)
    rel = {"offset": OFF, "kind": kind, "addend": addend, "width": 4}
    return verify.validate_operand_and_dest(Img(), START, bytes(sb), bytes(tb), rel)[0]


class RelocAddendGotTests(unittest.TestCase):
    def test_pc32_addend_zero_first_got_slot(self):
        # Addend-0 records fold the -4 into disp, so the symbol decodes to
        # slot - 4 in .data.rel.ro; the slot itself is at P + 4 + disp.
        out = field(2, 0, 0x400100 - P - 4, b"\x48\x8d\x05")
        self.assertEqual(out["destination"], "0x400100")
        self.assertEqual(out["section"], ".got")
        self.assertEqual(out["got_rela_type"], 8)

    def test_pc32_addend_zero_got_slot(self):
        out = field(2, 0, 0x400108 - P - 4, b"\x48\x8d\x05")
        self.assertEqual(out["destination"], "0x400108")
        self.assertEqual(out["section"], ".got")

    def test_call_addend_zero_at_text_start(self):
        # Symbol decodes to .text - 4 (in .rodata here); the FDE start is
        # at P + 4 + disp and the recorded section must follow it.
        out = field(4, 0, 0x101000 - P - 4, b"\xe8")
        self.assertEqual(out["destination"], "0x101000")
        self.assertEqual(out["section"], ".text")


if __name__ == "__main__":
    unittest.main()

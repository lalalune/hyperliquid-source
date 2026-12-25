import importlib.util
from pathlib import Path
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-001-node115-agy-dex-registry-relocation-fields"
spec = importlib.util.spec_from_file_location("reloc_verify_dex_registry_reloc_addend", PKT / "verify.py")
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


class RelocAddendTests(unittest.TestCase):
    def test_pc32_interior_reference_names_symbol(self):
        # disp = S + addend - P for an interior reference (addend 20) to the
        # FDE start S; decoding P + 4 + disp names S + 24 and rejects it.
        out = field(2, 20, 0x101000 + 20 - P, b"\x48\x8d\x05")
        self.assertEqual(out["destination"], "0x101000")
        self.assertEqual(out["section"], ".text")

    def test_pc32_symbol_outside_sections_rejected(self):
        # Symbol just below .rodata, interior byte inside it: the old
        # trailing-immediate guess accepted the interior candidate.
        with self.assertRaises(SystemExit):
            field(2, 0x20, 0x0FEFF0 + 0x20 - P, b"\x48\x8d\x05")

    def test_tpoff_uses_aligned_tls_size(self):
        # Variant II: a variable at offset 0 of a 0x18-byte PT_TLS block with
        # 0x20 alignment has tpoff -0x20, outside [-memsz, 0).
        sb = bytearray(64)
        sb[OFF - 3:OFF] = b"\x48\x8b\x05"
        tb = bytearray(sb)
        tb[OFF - 3:OFF] = b"\x48\xc7\xc0"
        struct.pack_into("<i", tb, OFF, -0x20)
        rel = {"offset": OFF, "kind": 22, "addend": -4, "width": 4}
        out = verify.validate_operand_and_dest(Img(), START, bytes(sb), bytes(tb), rel)[0]
        self.assertEqual(out["destination"], "-0x20")

    def test_plt32_addend_zero_still_names_fde(self):
        out = field(4, 0, 0x101000 - P - 4, b"\xe8")
        self.assertEqual(out["destination"], "0x101000")
        self.assertEqual(out["section"], ".text")


if __name__ == "__main__":
    unittest.main()

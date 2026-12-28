"""A compiled-record row must not name one field twice.

compiled_frame folded cie_relocations/lsda_relocations into dicts, so a
repeated field offset resolved last-wins: the same ambiguous row
attested the personality (or type) name that happened to come last,
and could still digest-match the node as `equal`.
"""
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_registry as ur


def row(cie_relocations, lsda_relocations=(), lsda=None):
    # CIE: version 1, zPLR, personality pointer field at offset 19.
    cie_body = (b"\1zPLR\0" + bytes([1, 0x78, 16])
                + bytes([7, 0x9b]) + struct.pack("<i", 0)
                + bytes([0x1b, 0x1b]) + b"\x0c\x07\x08\0")
    cie = struct.pack("<II", len(cie_body) + 4, 0) + cie_body
    # FDE: range at offset 12, augmentation length 4, LSDA pointer.
    fde_body = (struct.pack("<I", 0) + struct.pack("<i", 0)
                + struct.pack("<I", 0x10) + b"\4" + struct.pack("<i", 0)
                + b"\0\0\0")
    fde = struct.pack("<I", len(fde_body)) + fde_body
    return {"fde": fde.hex(), "cie": cie.hex(),
            "cie_relocations": cie_relocations,
            "lsda": lsda, "lsda_relocations": list(lsda_relocations)}


class CompiledRelocationTests(unittest.TestCase):
    def test_single_personality_relocation_still_names_it(self):
        frame = ur.compiled_frame(row(
            [[19, 0, "DW.ref.rust_eh_personality", 0]]))
        self.assertEqual(frame["personality"], "rust_eh_personality")

    def test_duplicate_personality_offset_is_refused_either_order(self):
        real = [19, 0, "DW.ref.rust_eh_personality", 0]
        bogus = [19, 0, "bogus_personality", 0]
        for relocations in ([bogus, real], [real, bogus]):
            with self.subTest(first=relocations[0][2]):
                with self.assertRaisesRegex(
                        ValueError, "duplicate CIE relocation offset"):
                    ur.compiled_frame(row(relocations))

    def test_duplicate_lsda_offset_is_refused(self):
        with self.assertRaisesRegex(
                ValueError, "duplicate LSDA relocation offset"):
            ur.compiled_frame(row(
                [[19, 0, "DW.ref.rust_eh_personality", 0]],
                lsda_relocations=[[4, 0, "TypeA", 0], [4, 0, "TypeB", 0]],
                lsda=b"\xff\xff\x01\x00".hex()))


if __name__ == "__main__":
    unittest.main()

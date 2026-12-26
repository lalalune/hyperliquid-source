import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_amount_scale as mod  # noqa: E402


def image(entries):
    # Bare Image with synthetic section table: .rela.dyn holds the given
    # (where, type, addend) entries; .got covers 0x1000..0x1100.
    rela = b"".join(struct.pack("<QQq", w, t, a) for w, t, a in entries)
    img = object.__new__(mod.Image)
    img.data = rela + b"\0" * 64
    img.sec = {".rela.dyn": (0, 0, len(rela)),
               ".dynsym": (0, len(rela), 0),
               ".dynstr": (0, len(rela), 0),
               ".got": (0x1000, len(rela), 0x100)}
    return img


class SlotsDuplicateTests(unittest.TestCase):
    def test_duplicate_relative_slot_refused(self):
        # Two RELATIVE records for one GOT slot: the later addend used to
        # silently shadow the earlier one, while relative_relocs() in the
        # same module already refuses exactly this.
        img = image([(0x1000, 8, 0x1111), (0x1000, 8, 0x2222)])
        with self.assertRaises(mod.EvidenceError):
            img.slots()

    def test_distinct_slots_unchanged(self):
        img = image([(0x1000, 8, 0x1111), (0x1008, 8, 0x2222)])
        self.assertEqual(img.slots(), {0x1000: 0x1111, 0x1008: 0x2222})


if __name__ == "__main__":
    unittest.main()

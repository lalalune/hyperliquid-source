"""A write to rdi ends its life as the pointer-array base in the entry-table walk."""
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import abci_hash_slots_115 as mod  # noqa: E402


LO = 0x1000
RAX_VTABLE = "488d0500010000"            # lea rax, [rip+0x100]
STORE_VT0, STORE_VT1 = "4889442418", "4889442428"
ARRAY = "48897c2410"                     # mov [rsp+0x10], rdi
LOAD_RAX, STORE_P1 = "488b8780000000", "4889442420"   # mov rax, [rdi+0x80] ; mov [rsp+0x20], rax


class RdiClobber(unittest.TestCase):
    def table(self, code):
        raw = bytes.fromhex(code)
        def read_va(data, va, size):
            # The previous double ignored va/size and always returned
            # the whole blob, so a walk reading at the wrong address
            # or with the wrong size still saw the intended bytes.
            offset = va - LO
            if offset < 0 or size < 0 or offset + size > len(raw):
                raise AssertionError(
                    f"read outside image: va={va:#x} size={size} "
                    f"image=[{LO:#x}, {LO + len(raw):#x})")
            return raw[offset:offset + size]

        with mock.patch.object(mod, "ENTRY_TABLE", (LO, LO + len(raw))), mock.patch.object(mod, "SLOTS", 2), \
                mock.patch.object(mod, "read_va", read_va):
            return mod.entry_table(b"")

    def refused(self, code):
        with self.assertRaises(ValueError):
            self.table(code)

    def test_load_through_overwritten_rdi_is_refused(self):
        # mov rdi, [rdi+8] makes the following [rdi+0x80] a different object
        self.refused(RAX_VTABLE + STORE_VT0 + STORE_VT1 + ARRAY + "488b7f08" + LOAD_RAX + STORE_P1)

    def test_store_of_overwritten_rdi_is_not_the_array(self):
        self.refused(RAX_VTABLE + STORE_VT0 + STORE_VT1 + LOAD_RAX + STORE_P1 + "488b7f08" + ARRAY)

    def test_intact_rdi_table_decodes(self):
        rows = self.table(RAX_VTABLE + STORE_VT0 + STORE_VT1 + ARRAY + LOAD_RAX + STORE_P1)
        self.assertEqual(rows, [(None, LO + 7 + 0x100), (16, LO + 7 + 0x100)])

    def test_rdi_as_the_last_pointer_register_still_works(self):
        # mov rdi, [rdi+0x80] ; mov [rsp+0x20], rdi
        rows = self.table(RAX_VTABLE + STORE_VT0 + STORE_VT1 + ARRAY + "488bbf80000000" + "48897c2420")
        self.assertEqual(rows[1], (16, LO + 7 + 0x100))


if __name__ == "__main__":
    unittest.main()

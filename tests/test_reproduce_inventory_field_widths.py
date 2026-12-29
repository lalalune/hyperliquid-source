"""Regression: reproduce must refuse fields wider than the writer's ELF fields.

tools/legacy/inv.py emits eh_frame_hdr_encodings as exactly the three
encoding bytes at .eh_frame_hdr+1..3 and entry as hex() of the ELF64
e_entry u64. The validator accepted a two/four-entry encoding list, an
encoding above 0xFF, and an entry at 2**64 -- spellings the writer
cannot emit, so a mutated inventory still validated as writer-made.
"""
import copy
import importlib.util
import pathlib
import unittest

_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / "reproduce.py"
_spec = importlib.util.spec_from_file_location("reproduce", _path)
m = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(m)


def _valid():
    return {
        "file_size": 1, "elf_type": "EXEC", "machine": "x86-64",
        "entry": "0x1419300", "sections": {}, "has_symtab": False,
        "debug_sections": [], "git_build_stamps": [], "rustc_commits": [],
        "source_roots": [], "first_party_crates": {},
        "first_party_files": {}, "vendored_crates": {},
        "forked_crates": {}, "std_deps": {}, "registry_crates": {},
        "eh_frame_hdr_encodings": ["0x1b", "0x3", "0x3b"],
    }


class FieldWidthTests(unittest.TestCase):
    def test_well_formed_control(self):
        value = _valid()
        self.assertIs(m.validate_inventory(value, "test"), value)

    def test_encoding_list_must_be_three_bytes(self):
        for bad in (["0x1b", "0x3"], ["0x1b", "0x3", "0x3b", "0x0"],
                    ["0x100", "0x3", "0x3b"], []):
            value = _valid()
            value["eh_frame_hdr_encodings"] = bad
            with self.assertRaises(ValueError, msg=repr(bad)):
                m.validate_inventory(value, "test")

    def test_entry_must_fit_u64(self):
        value = _valid()
        value["entry"] = hex(1 << 64)
        with self.assertRaises(ValueError):
            m.validate_inventory(value, "test")
        value = _valid()
        value["entry"] = hex((1 << 64) - 1)
        self.assertIs(m.validate_inventory(value, "test"), value)


if __name__ == "__main__":
    unittest.main()

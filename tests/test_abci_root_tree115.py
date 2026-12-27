#!/usr/bin/env python3
"""Regression tests for dropped lsda field in render_fdes."""
import hashlib, importlib.util, os, sys, types, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _name, _attrs in {
        "elf_index": {"sections": lambda d: [], "unwind_index": lambda d: ([], [])},
        "fde_extents": {"eh_frame_records": lambda d, s: (None, []),
                        "uleb": lambda d, p, l: (0, p)}}.items():
    _m = types.ModuleType(_name)
    for _k, _v in _attrs.items():
        setattr(_m, _k, _v)
    sys.modules.setdefault(_name, _m)
_spec = importlib.util.spec_from_file_location(
    "abci_root_tree115", os.path.join(ROOT, "tools", "abci_root_tree115.py"))
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)

BODY = b"\x90\x90"
FDE = dict(role="r", start=0x1000, end=0x1002, fde=0x2000, cie=0x3000,
           file_offset=0x800, body_sha256=hashlib.sha256(BODY).hexdigest(),
           body_hex=BODY.hex())


class DroppedLsdaTest(unittest.TestCase):
    def test_missing_lsda_renders_null(self):
        # _exact_fde_list treats lsda as optional; render must not KeyError.
        self.assertIsNone(mod.render_fdes([dict(FDE)])[0]["lsda_va"])

    def test_present_lsda_unchanged(self):
        self.assertEqual(mod.render_fdes([dict(FDE, lsda=0x4000)])[0]["lsda_va"],
                         "0x4000")
        self.assertIsNone(mod.render_fdes([dict(FDE, lsda=None)])[0]["lsda_va"])

    def test_missing_cie_is_value_error(self):
        fde = dict(FDE, lsda=None)
        del fde["cie"]
        with self.assertRaises(ValueError):
            mod.render_fdes([fde])


if __name__ == "__main__":
    unittest.main()

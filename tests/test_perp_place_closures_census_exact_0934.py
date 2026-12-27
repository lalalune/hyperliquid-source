"""Regression: perp-place-closures verification must refuse a census/records set that is not exact."""
import hashlib, importlib.util, json, sys, tempfile, types, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-006-i3915-perp-place-closures-match"

# Stub import-time-only dependencies so the packet module loads without the node binary.
for name in ("byte_progress", "elf_index", "fde_extents"):
    sys.modules.setdefault(name, types.SimpleNamespace(compare=lambda *a: {"relocation_qualified": True, "raw_equal_bytes": 0},
                                                     sections=lambda d: [], fde_extents=lambda d: (None, [])))
elftools = types.ModuleType("elftools"); elffile = types.ModuleType("elftools.elf.elffile")
elffile.ELFFile = object; elftools.elf = types.SimpleNamespace(elffile=elffile)
sys.modules.setdefault("elftools", elftools); sys.modules.setdefault("elftools.elf", elftools.elf)
sys.modules.setdefault("elftools.elf.elffile", elffile)

spec = importlib.util.spec_from_file_location("perp_place_closures_mod", PACKET / "check.py")
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)

class CensusExact(unittest.TestCase):
    def test_empty_records_refused(self):
        with tempfile.TemporaryDirectory() as t:
            here = Path(t)
            (here / "build.json").write_text(json.dumps({"cases": [{"address": "0x1000", "symbol": "f"}]}))
            (here / "records.json").write_text(json.dumps({"target_sha256": mod.SHA, "records": []}))
            (here / "bodies.bin").write_bytes(b"")
            (here / "placed.bin").write_bytes(b"")
            old_here, old_node = mod.HERE, mod.Node
            mod.HERE, mod.Node = here, object
            try:
                with self.assertRaises(AssertionError):
                    mod.verify()
            finally:
                mod.HERE, mod.Node = old_here, old_node


if __name__ == "__main__":
    unittest.main()

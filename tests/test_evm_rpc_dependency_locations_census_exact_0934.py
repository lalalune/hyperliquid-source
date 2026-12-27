"""Regression: evm-rpc-dependency-locations verification must refuse a census/records set that is not exact."""
import hashlib, importlib.util, json, sys, tempfile, types, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-i3922-evm-rpc-dependency-locations"

# Stub import-time-only dependencies so the packet module loads without the node binary.
for name in ("byte_progress", "elf_index", "fde_extents"):
    sys.modules.setdefault(name, types.SimpleNamespace(compare=lambda *a: {"relocation_qualified": True, "raw_equal_bytes": 0},
                                                     sections=lambda d: [], fde_extents=lambda d: (None, [])))
elftools = types.ModuleType("elftools"); elffile = types.ModuleType("elftools.elf.elffile")
elffile.ELFFile = object; elftools.elf = types.SimpleNamespace(elffile=elffile)
sys.modules.setdefault("elftools", elftools); sys.modules.setdefault("elftools.elf", elftools.elf)
sys.modules.setdefault("elftools.elf.elffile", elffile)

spec = importlib.util.spec_from_file_location("evm_rpc_dependency_locations_mod", PACKET / "locations.py")
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)

class CensusExact(unittest.TestCase):
    def test_empty_records_refused(self):
        with tempfile.TemporaryDirectory() as t:
            here = Path(t)
            target = {"target_sha256": mod.SHA, "records": [{"address": "0x1000", "file": "a.rs", "line": 1,
                      "column": 2, "name_address": "0x2000", "target_body_sha256": "0" * 64}]}
            (here / "target.json").write_text(json.dumps(target))
            (here / "records.json").write_text(json.dumps({"target_sha256": mod.SHA,
                "probe_sha256": hashlib.sha256(b"").hexdigest(), "probe_records": 0, "records": []}))
            (here / "probe.bin").write_bytes(b"")
            old_here, old_node = mod.HERE, mod.Node
            mod.HERE, mod.Node = here, object
            try:
                with self.assertRaises(ValueError):
                    mod.verify()
            finally:
                mod.HERE, mod.Node = old_here, old_node


if __name__ == "__main__":
    unittest.main()

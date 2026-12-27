"""Regression: orderbook-ref-rows-map verification must refuse a census/records set that is not exact."""
import hashlib, importlib.util, json, sys, tempfile, types, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-006-node115-orderbook-ref-rows-map-2cfddf0"

# Stub import-time-only dependencies so the packet module loads without the node binary.
for name in ("byte_progress", "elf_index", "fde_extents"):
    sys.modules.setdefault(name, types.SimpleNamespace(compare=lambda *a: {"relocation_qualified": True, "raw_equal_bytes": 0, "equal_non_relocation_bytes": 0, "non_relocation_bytes": 0},
                                                     sections=lambda d: [], fde_extents=lambda d: (None, [])))
elftools = types.ModuleType("elftools"); elffile = types.ModuleType("elftools.elf.elffile")
elffile.ELFFile = object; elftools.elf = types.SimpleNamespace(elffile=elffile)
sys.modules.setdefault("elftools", elftools); sys.modules.setdefault("elftools.elf", elftools.elf)
sys.modules.setdefault("elftools.elf.elffile", elffile)

spec = importlib.util.spec_from_file_location("orderbook_ref_rows_map_mod", PACKET / "verify.py")
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)

class CensusExact(unittest.TestCase):
    def test_wrong_window_refused(self):
        body = b"\x90\xc3"
        with tempfile.TemporaryDirectory() as t:
            here = Path(t)
            (here / "specs.json").write_text(json.dumps({"windows": [{"start": "0x1000", "role": "wanted"}], "operands": {}}))
            rec = {"start": 0x2000, "end": 0x2000 + len(body), "role": "wanted", "source_offset": 0,
                   "source_body_sha256": hashlib.sha256(body).hexdigest(),
                   "target_body_sha256": hashlib.sha256(body).hexdigest(), "relocations": [{"offset": 0, "width": len(body)}], "referents": []}
            (here / "census.json").write_text(json.dumps({"node_sha256": mod.SHA, "records": [rec]}))
            (here / "bodies.bin").write_bytes(body)
            class FakeNode:
                def end(self, start): return start + len(body)
                def read(self, va, n): return body[:n]
            old_here, old_node, old_argv = mod.HERE, mod.Node, sys.argv
            mod.HERE, mod.Node, sys.argv = here, FakeNode, ["verify.py"]
            try:
                with self.assertRaises(SystemExit):
                    mod.main()
            finally:
                mod.HERE, mod.Node, sys.argv = old_here, old_node, old_argv


if __name__ == "__main__":
    unittest.main()

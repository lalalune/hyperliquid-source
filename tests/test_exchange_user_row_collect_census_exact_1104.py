"""Regression: exchange-user-row-collect census must be exactly the specs.json windows."""
import hashlib, importlib.util, json, sys, tempfile, types, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-exchange-user-row-collect-235f5f0"
elftools = types.ModuleType("elftools"); elffile = types.ModuleType("elftools.elf.elffile")
elffile.ELFFile = object; elftools.elf = types.SimpleNamespace(elffile=elffile)
for n, m in (("elftools", elftools), ("elftools.elf", elftools.elf), ("elftools.elf.elffile", elffile)):
    sys.modules.setdefault(n, m)
def _compare(code, target, masks):
    masked = {m["offset"] + i for m in masks for i in range(m["width"])}
    return {"relocation_qualified": len(code) == len(target) and all(a == b for i, (a, b) in enumerate(zip(code, target)) if i not in masked),
             "raw_equal_bytes": sum(a == b for a, b in zip(code, target)),
             "equal_non_relocation_bytes": len(code), "non_relocation_bytes": len(code)}
sys.modules.setdefault("byte_progress", types.SimpleNamespace(compare=_compare))
spec = importlib.util.spec_from_file_location("exchange_user_row_collect_mod", PACKET / "verify.py")
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
class CensusExact(unittest.TestCase):
    def test_duplicated_record_refused(self):
        code = b"ab"; digest = hashlib.sha256(code).hexdigest()
        rec = {"start": 0x1000, "end": 0x1002, "role": "a", "symbol": "f", "source_offset": 0,
                "source_body_sha256": digest, "target_body_sha256": digest, "relocations": [], "referents": []}
        with tempfile.TemporaryDirectory() as t:
            here = Path(t)
            (here / "specs.json").write_text(json.dumps({"windows": [{"start": "0x1000", "role": "a"},
                                                                      {"start": "0x2000", "role": "b"}]}))
            (here / "census.json").write_text(json.dumps({"node_sha256": mod.SHA, "records": [rec, dict(rec, source_offset=2)]}))
            (here / "bodies.bin").write_bytes(code + code)
            old = (mod.HERE, mod.Node, sys.argv)
            mod.HERE = here
            mod.Node = lambda: types.SimpleNamespace(end=lambda va: va + 2, read=lambda va, n: code)
            sys.argv = ["verify.py"]
            try:
                with self.assertRaises(SystemExit):
                    mod.main()
            finally:
                mod.HERE, mod.Node, sys.argv = old
if __name__ == "__main__":
    unittest.main()

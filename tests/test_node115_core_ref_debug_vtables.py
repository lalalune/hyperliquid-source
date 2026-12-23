"""RE-002 #11390: dyn Debug vtables of reference types (Debug for &T) registered as data windows."""
import hashlib
import io
import json
import runpy
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-002-node115-core-ref-debug-vtables"
SHARD = "research/data-windows/dep-core-ref-debug-vtables.json"
NODE = ROOT / "artifacts/node/115/hl-node"
P = runpy.run_path(str(HERE / "refvt.py"))


class CoreRefDebugVtables115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rec = json.loads((HERE / "records.json").read_text())
        cls.shard = json.loads((ROOT / SHARD).read_text())
        data = NODE.read_bytes()
        cls.elf = ELFFile(io.BytesIO(data))
        rr = cls.elf.get_section_by_name(".data.rel.ro")
        cls.rel = (rr["sh_addr"], data[rr["sh_offset"]:rr["sh_offset"] + rr["sh_size"]])
        cls.dyn = {r["r_offset"]: r["r_addend"] for r in cls.elf.get_section_by_name(".rela.dyn").iter_relocations()}

    def test_summary(self):
        s = self.rec["summary"]
        self.assertEqual((s["new_windows"], s["new_bytes"]), (235, 7520))

    def test_windows_equal_probe(self):
        pbytes, poff, _ = P["probe"]()
        self.assertEqual(pbytes[:24], (0).to_bytes(8, "little") + (8).to_bytes(8, "little") + (8).to_bytes(8, "little"))
        ra, rel = self.rel
        ws = self.shard["data_windows"]
        self.assertEqual(len(ws), len(self.rec["data"]))
        for w, d in zip(ws, self.rec["data"]):
            a = w["address"]
            self.assertEqual(rel[a - ra:a - ra + 32], pbytes)
            self.assertEqual(self.dyn[a + 24], int(d["method"], 16))
            self.assertTrue(all(a + o not in self.dyn for o in (0, 8, 16)))
        self.assertEqual(len({w["address"] for w in ws}), len(ws))

    def test_registry_pins(self):
        reg = json.loads((ROOT / "research/data-windows.json").read_bytes())
        self.assertEqual(reg["shards"].count(SHARD), 1)
        for name in ("probe.o", "records.json"):
            path = HERE / name
            self.assertEqual(reg["evidence_sha256"][path.relative_to(ROOT).as_posix()],
                             hashlib.sha256(path.read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()

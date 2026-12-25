"""RE-002 #11390: published Rust 1.95.0 rlib .data.rel.ro sections matched in node #115 as data windows."""
import hashlib
import io
import json
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-002-node115-sysroot-data-sections"
SHARD = "research/data-windows/dep-sysroot-data-sections.json"
NODE = ROOT / "artifacts/node/115/hl-node"


class SysrootDataSections115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rec = json.loads((HERE / "records.json").read_text())
        cls.shard = json.loads((ROOT / SHARD).read_text())
        cls.blob = (HERE / "sections.bin").read_bytes()
        cls.node = NODE.read_bytes()
        cls.elf = ELFFile(io.BytesIO(cls.node))
        cls.dyn = {r["r_offset"]: (r["r_info_type"], r["r_addend"])
                   for r in cls.elf.get_section_by_name(".rela.dyn").iter_relocations()}

    def read(self, va, n):
        s = self.elf.get_section_by_name(".data.rel.ro")
        o = s["sh_offset"] + va - s["sh_addr"]
        return self.node[o:o + n]

    def test_summary(self):
        s = self.rec["summary"]
        self.assertEqual((s["new_windows"], s["new_bytes"]), (220, 6080))
        self.assertEqual(s["already_registered"], s["already_registered_same_extent"])

    def test_sections_digest(self):
        doc = json.loads((HERE / "sections.json").read_text())
        self.assertEqual(hashlib.sha256(self.blob).hexdigest(), doc["sections_sha256"])

    def test_windows_raw_equal_and_relocations(self):
        ws = self.shard["data_windows"]
        self.assertEqual(len(ws), len(self.rec["data"]))
        for w, d in zip(ws, self.rec["data"]):
            a, n = w["address"], w["size"]
            src = self.blob[w["source"]["offset"]:w["source"]["offset"] + n]
            self.assertEqual(src, self.read(a, n))
            self.assertEqual(hashlib.sha256(src).hexdigest(), w["target_body_sha256"])
            self.assertEqual([o for o in range(0, n, 8) if a + o in self.dyn], [s["offset"] for s in d["slots"]])
            for s in d["slots"]:
                self.assertEqual(self.dyn[a + s["offset"]], (8, int(s["addend"], 16)))
                self.assertTrue(s["basis"])
        self.assertEqual(len({w["address"] for w in ws}), len(ws))

    def test_registry_pins(self):
        reg = json.loads((ROOT / "research/data-windows.json").read_bytes())
        self.assertEqual(reg["shards"].count(SHARD), 1)
        for name in ("sections.bin", "sections.json", "records.json"):
            path = HERE / name
            self.assertEqual(reg["evidence_sha256"][path.relative_to(ROOT).as_posix()],
                             hashlib.sha256(path.read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()

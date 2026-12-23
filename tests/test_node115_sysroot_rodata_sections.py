"""RE-002 #11390: constant .rodata sections of the published Rust 1.95.0 rlibs found in node #115."""
import hashlib
import io
import json
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-002-node115-sysroot-rodata-sections"
SHARD = "research/data-windows/dep-sysroot-rodata-sections.json"
NODE = ROOT / "artifacts/node/115/hl-node"


class SysrootRodataSections115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rec = json.loads((HERE / "records.json").read_text())
        cls.shard = json.loads((ROOT / SHARD).read_text())
        cls.blob = (HERE / "rodata.bin").read_bytes()
        data = NODE.read_bytes()
        q = ELFFile(io.BytesIO(data)).get_section_by_name(".rodata")
        cls.qa, cls.ro = q["sh_addr"], data[q["sh_offset"]:q["sh_offset"] + q["sh_size"]]

    def test_summary(self):
        s = self.rec["summary"]
        self.assertEqual((s["new_windows"], s["new_bytes"]), (40, 3969))

    def test_each_window_unique_and_equal(self):
        ws = self.shard["data_windows"]
        self.assertEqual(len(ws), len(self.rec["data"]))
        for w in ws:
            body = self.blob[w["source"]["offset"]:w["source"]["offset"] + w["size"]]
            self.assertGreaterEqual(len(body), 32)
            p = self.ro.find(body)
            self.assertEqual(self.qa + p, w["address"])
            self.assertEqual(self.ro.find(body, p + 1), -1)
            self.assertEqual(hashlib.sha256(body).hexdigest(), w["target_body_sha256"])

    def test_registry_pins(self):
        reg = json.loads((ROOT / "research/data-windows.json").read_bytes())
        self.assertEqual(reg["shards"].count(SHARD), 1)
        doc = json.loads((HERE / "rodata.json").read_text())
        self.assertEqual(hashlib.sha256(self.blob).hexdigest(), doc["rodata_sha256"])
        for name in ("rodata.bin", "rodata.json", "records.json"):
            path = HERE / name
            self.assertEqual(reg["evidence_sha256"][path.relative_to(ROOT).as_posix()],
                             hashlib.sha256(path.read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()

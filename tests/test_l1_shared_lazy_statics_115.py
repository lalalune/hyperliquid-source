"""RE-001 issue 3914: chain_ext.rs LazyLock statics of node 115 as data windows."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3914-l1-shared-lazy-statics"
sys.path[:0] = [str(PACKET), str(ROOT / "tools")]
import statics
import byte_progress


class L1SharedLazyStatics115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3914-l1-shared-lazy-statics/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'offline.log', 'probe-src/Cargo.lock', 'probe-src/Cargo.toml', 'probe-src/src/lib.rs', 'probe.bin', 'records.json', 'statics.py', 'target.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_records_against_target(self):
        self.assertEqual(statics.verify(), 5)
        self.assertEqual(statics.controls(), 5)

    def test_probe_source(self):
        text = (PACKET / "probe-src/src/lib.rs").read_text()
        self.assertEqual(text, statics.source())
        self.assertEqual(text.count("LazyLock<BTreeSet<Address>> = LazyLock::new("), 5)

    def test_data_windows(self):
        node = statics.Node()
        reg = byte_progress.load_registry(ROOT, "research/data-windows.json")
        mine = [w for w in reg["data_windows"] if w["id"].startswith("node115-l1-shared-lazy-static-")]
        self.assertEqual(len(mine), 5)
        doc = json.loads((PACKET / "records.json").read_text())
        blob = (PACKET / "probe.bin").read_bytes()
        pins = json.loads((ROOT / "research/data-windows.json").read_text())["evidence_sha256"]
        for name in ("probe.bin", "records.json"):
            self.assertEqual(pins[statics.REL + "/" + name], hashlib.sha256((PACKET / name).read_bytes()).hexdigest())
        for w, r in zip(mine, doc["records"]):
            self.assertEqual((w["component"], w["section"], w["size"]), ("l1-shared", ".data", 32))
            self.assertFalse(w.get("dependency"))
            src = blob[w["source"]["offset"]:w["source"]["offset"] + 32]
            out = byte_progress.compare_data(src, node.read(w["address"], 32), r["relocations"],
                                             {k: (8, v) for k, v in node.relative.items()}, w["address"])
            self.assertTrue(out["raw_equal"])
            self.assertEqual(out["relocation_bytes"], 8)


if __name__ == "__main__":
    unittest.main()

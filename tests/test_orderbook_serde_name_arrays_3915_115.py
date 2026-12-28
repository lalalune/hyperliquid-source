"""RE-006 issue 3915: serde name arrays (FIELDS / VARIANTS) referenced only by orderbook code windows."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-006-i3915-orderbook-serde-name-arrays"
sys.path[:0] = [str(PACKET), str(ROOT / "tools")]
import names  # noqa: E402
import byte_progress  # noqa: E402


class OrderbookSerdeNameArrays115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-i3915-orderbook-serde-name-arrays/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'names.py', 'offline.log', 'probe-src/Cargo.lock', 'probe-src/Cargo.toml', 'probe-src/src/lib.rs', 'probe.bin', 'records.json', 'target.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_records_against_target(self):
        names.verify()
        doc = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(len(doc["records"]), 21)
        self.assertEqual(doc["probe_records"], 11)
        self.assertEqual(sum(r["count"] for r in doc["records"]), 139)
        self.assertTrue(all(r["count"] == len(r["names"]) <= r["run"] for r in doc["records"]))

    def test_probe_source_has_each_array(self):
        src = (PACKET / "probe-src/src/lib.rs").read_text()
        for r in json.loads((PACKET / "records.json").read_text())["records"]:
            self.assertIn("&[" + ", ".join(json.dumps(x) for x in r["names"]) + "] }", src)

    def test_owner_rule_snapshot(self):
        windows = {}
        for path in sorted((ROOT / "research/byte-windows").glob("*.json")):
            for w in json.loads(path.read_text()).get("windows", []):
                if w.get("target") == "node115":
                    windows.setdefault(w["id"], (w["component"], w.get("dependency")))
        for r in json.loads((PACKET / "target.json").read_text())["records"]:
            self.assertEqual(len(r["functions"]), len(r["function_windows"]))
            for w in r["function_windows"]:
                self.assertEqual(windows.get(w), ("orderbook", None), (r["address"], w))

    def test_data_windows(self):
        components = json.loads((ROOT / "research/components.json").read_text())["components"]
        coverage = byte_progress.load_coverage(ROOT, "research/byte-windows.json", components)
        mine = [r for r in coverage["data_windows"] if r["id"].startswith("node115-ob-serde-names-")]
        self.assertEqual(len(mine), 21)
        self.assertEqual(sum(r["bytes"] for r in mine), 2224)
        self.assertTrue(all(r["raw_equal"] and r["component"] == "orderbook" and not r.get("dependency")
                            and r["section"] == ".data.rel.ro" for r in mine))
        self.assertEqual(sum(r["relocation_bytes"] for r in mine), 8 * 139)


if __name__ == "__main__":
    unittest.main()

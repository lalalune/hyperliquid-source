"""RE-006 issue 3915: serde invalid-length &str constants referenced only by orderbook code windows."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-006-i3915-orderbook-expected-strs"
sys.path[:0] = [str(PACKET), str(ROOT / "tools")]
import strs  # noqa: E402
import byte_progress  # noqa: E402


class OrderbookExpectedStrs115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-i3915-orderbook-expected-strs/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'offline.log', 'probe-src/Cargo.lock', 'probe-src/Cargo.toml', 'probe-src/src/lib.rs', 'probe.bin', 'records.json', 'strs.py', 'target.json', 'withdrawn.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_records_against_target(self):
        strs.verify()
        doc = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(len(doc["records"]), 103)
        self.assertEqual(doc["probe_records"], 25)
        self.assertTrue(all(strs.TEXT.match(r["text"]) for r in doc["records"]))

    def test_probe_source_has_each_text(self):
        src = (PACKET / "probe-src/src/lib.rs").read_text()
        for r in json.loads((PACKET / "records.json").read_text())["records"]:
            self.assertIn("&" + json.dumps(r["text"]) + " }", src)

    def test_owner_rule_snapshot(self):
        windows = {}
        for path in sorted((ROOT / "research/byte-windows").glob("*.json")):
            for w in json.loads(path.read_text()).get("windows", []):
                if w.get("target") == "node115":
                    windows.setdefault(w["id"], w["component"])
        for r in json.loads((PACKET / "target.json").read_text())["records"]:
            self.assertEqual(len(r["functions"]), len(r["function_windows"]))
            for w in r["function_windows"]:
                self.assertEqual(windows.get(w), r.get("component", "orderbook"), (r["address"], w))

    def test_data_windows(self):
        components = json.loads((ROOT / "research/components.json").read_text())["components"]
        coverage = byte_progress.load_coverage(ROOT, "research/byte-windows.json", components)
        mine = [r for r in coverage["data_windows"] if r["id"].startswith("node115-ob-expected-str-")]
        self.assertEqual(len(mine), 103)
        self.assertEqual(sum(r["bytes"] for r in mine), 1648)
        self.assertTrue(all(r["raw_equal"] and r["relocation_bytes"] == 8 and r["section"] == ".data.rel.ro" for r in mine))
        self.assertTrue(all(r["component"] == "orderbook" and not r.get("dependency") for r in mine))


if __name__ == "__main__":
    unittest.main()

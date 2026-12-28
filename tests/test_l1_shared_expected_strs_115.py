"""RE-001 issue 3914: serde invalid-length &str constants referenced only by l1-shared code windows."""
import hashlib
import json
from pathlib import Path
import runpy
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
before = runpy.run_path(str(ROOT / "research/work-items/RE-001-node115-four-list-owner-moves/owner_moves.py"))["before"]  # owners of that packet"s rows before it moved them
PACKET = ROOT / "research/work-items/RE-001-i3914-l1-shared-expected-strs"
sys.path[:0] = [str(PACKET), str(ROOT / "tools")]
import strs  # noqa: E402
import byte_progress  # noqa: E402


class L1SharedExpectedStrs115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3914-l1-shared-expected-strs/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'offline.log', 'probe-src/Cargo.lock', 'probe-src/Cargo.toml', 'probe-src/src/lib.rs', 'probe.bin', 'records.json', 'strs.py', 'target.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_records_against_target(self):
        strs.verify()
        doc = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(len(doc["records"]), 42)
        self.assertEqual(doc["probe_records"], 9)
        self.assertTrue(all(strs.TEXT.match(r["text"]) for r in doc["records"]))

    def test_probe_source_has_each_text(self):
        src = (PACKET / "probe-src/src/lib.rs").read_text()
        for r in json.loads((PACKET / "records.json").read_text())["records"]:
            self.assertIn("&" + json.dumps(r["text"]) + " }", src)

    def test_owner_rule_snapshot(self):
        windows = {}
        for path in sorted((ROOT / "research/byte-windows").glob("*.json")):
            for w in before(json.loads(path.read_text()).get("windows", [])):
                if w.get("target") == "node115":
                    windows.setdefault(w["id"], w["component"] if not w.get("dependency") else "dependency")
        for r in json.loads((PACKET / "target.json").read_text())["records"]:
            self.assertEqual(len(r["functions"]), len(r["function_windows"]))
            for w in r["function_windows"]:
                self.assertEqual(windows.get(w), "l1-shared", (r["address"], w))

    def test_data_windows(self):
        components = json.loads((ROOT / "research/components.json").read_text())["components"]
        coverage = byte_progress.load_coverage(ROOT, "research/byte-windows.json", components)
        mine = [r for r in coverage["data_windows"] if r["id"].startswith("node115-l1-shared-expected-str-")]
        self.assertEqual(len(mine), 42)
        self.assertEqual(sum(r["bytes"] for r in mine), 672)
        self.assertTrue(all(r["raw_equal"] and r["relocation_bytes"] == 8 and r["component"] == "l1-shared"
                            and not r.get("dependency") and r["section"] == ".data.rel.ro" for r in mine))


if __name__ == "__main__":
    unittest.main()

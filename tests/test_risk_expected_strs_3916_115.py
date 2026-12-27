"""RE-007 issue 3916: serde invalid-length &str constants referenced only by risk code windows."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-i3916-risk-expected-strs"
sys.path[:0] = [str(PACKET), str(ROOT / "tools")]
import strs  # noqa: E402
import byte_progress  # noqa: E402


class RiskExpectedStrs115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-i3916-risk-expected-strs/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'offline.log', 'probe-src/Cargo.lock', 'probe-src/Cargo.toml', 'probe-src/src/lib.rs', 'probe.bin', 'records.json', 'strs.py', 'target.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_records_against_target(self):
        strs.verify()
        doc = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(len(doc["records"]), 32)
        self.assertEqual(doc["probe_records"], 12)
        self.assertTrue(all(strs.TEXT.match(r["text"]) for r in doc["records"]))

    def test_probe_source_has_each_text(self):
        src = (PACKET / "probe-src/src/lib.rs").read_text()
        for r in json.loads((PACKET / "records.json").read_text())["records"]:
            self.assertIn("&" + json.dumps(r["text"]) + " }", src)

    def test_owner_rule_snapshot(self):
        windows = {}
        for w in byte_progress.load_registry(ROOT)["windows"]:
            if w.get("target") == "node115":
                windows.setdefault(w["id"], w["component"] if not w.get("dependency") else "dependency")
        for r in json.loads((PACKET / "target.json").read_text())["records"]:
            self.assertEqual(len(r["functions"]), len(r["function_windows"]))
            for w in r["function_windows"]:
                self.assertEqual(windows.get(w), "risk", (r["address"], w))

    def test_data_windows(self):
        components = json.loads((ROOT / "research/components.json").read_text())["components"]
        coverage = byte_progress.load_coverage(ROOT, "research/byte-windows.json", components)
        # Another packet may have registered the same extent first; every record is still compared exactly once.
        wanted = {int(r["address"], 16) for r in json.loads((PACKET / "records.json").read_text())["records"]}
        covering = [r for r in coverage["data_windows"] if r["start"] in wanted]
        self.assertEqual((len(wanted), len(covering)), (32, 32))
        self.assertEqual(sum(r["bytes"] for r in covering), 512)
        self.assertTrue(all(r["raw_equal"] for r in covering))
        mine = [r for r in coverage["data_windows"] if r["id"].startswith("node115-risk-expected-str-")]
        self.assertLessEqual({r["start"] for r in mine}, wanted)
        self.assertTrue(all(r["raw_equal"] and r["relocation_bytes"] == 8 and r["component"] == "risk"
                            and not r.get("dependency") and r["section"] == ".data.rel.ro" for r in mine))


if __name__ == "__main__":
    unittest.main()

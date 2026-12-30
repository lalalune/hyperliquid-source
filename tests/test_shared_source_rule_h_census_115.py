"""RE-001-node115-shared-source-rule-h-census: committed output is self-consistent; binary-only spot check holds."""
import hashlib, json, subprocess, sys, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-001-node115-shared-source-rule-h-census"


class SharedSourceRuleHCensus(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PKT / "census.json").read_text())

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-shared-source-rule-h-census/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'breakdown.py', 'census.json', 'census.py', 'offline.log', 'run.sh', 'spot.py'])
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            h, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PKT / name.strip()).read_bytes()).hexdigest(), h, name)

    def test_summary_consistent_with_groups(self):
        s, g = self.doc["summary"], self.doc["groups"]
        self.assertEqual(len(g), s["disagreeing_groups"])
        self.assertEqual([sum(x["members"] for x in g), sum(x["bytes"] for x in g)], s["upper_bound_windows_in_disagreeing_groups"])
        self.assertEqual([sum(len(x["outside_largest_class"]) for x in g), sum(x["bytes_outside_largest_class"] for x in g)],
                         s["lower_bound_windows_outside_largest_class"])
        for x in g:
            self.assertGreaterEqual(x["classes"], 2)
            self.assertEqual(len(x["largest_class"]) + len(x["outside_largest_class"]), x["members"])
            self.assertGreaterEqual(len(x["largest_class"]), 1)
        lo = s["lower_bound_windows_outside_largest_class"]
        self.assertEqual([sum(v[0] for v in s["lower_bound_by_component"].values()), sum(v[1] for v in s["lower_bound_by_component"].values())], lo)
        self.assertEqual([sum(v[0] for v in s["lower_bound_by_source_packet"].values()), sum(v[1] for v in s["lower_bound_by_source_packet"].values())], lo)

    def test_offline_log_pins_census_digest(self):
        digest = hashlib.sha256((PKT / "census.json").read_bytes()).hexdigest()
        self.assertIn(digest, (PKT / "offline.log").read_text())

    def test_spot_check_binary_only(self):
        out = subprocess.run([sys.executable, "-B", str(PKT / "spot.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr[-1500:])
        self.assertIn("sites with different destinations 3 of 3", out.stdout)


if __name__ == "__main__":
    unittest.main()

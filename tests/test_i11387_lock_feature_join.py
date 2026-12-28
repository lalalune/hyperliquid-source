"""RE-002-i11387-lock-feature-join: feature bounds and lock verdicts for node #115 (Part of #11387)."""
import copy, hashlib, json, sys, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11387-lock-feature-join"
sys.path.insert(0, str(PACKET))
import bounds, join  # noqa: E402


class LockFeatureJoin(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.man, _, cls.nodes = bounds.load()

    def test_join_reproduced(self):
        doc = join.join()
        self.assertEqual(join.dump(doc), (PACKET / "join.json").read_text())
        self.assertEqual(doc["problems"], [])
        by = {(p["crate"], p["lock"]): p for p in doc["lock_packages"]}
        self.assertEqual(by["libc", "0.2.186"]["verdict"], "agrees")
        self.assertEqual(by["const-hex", "1.20.0"]["verdict"], "must_change")
        self.assertEqual(by["quote", "1.0.47"]["verdict"], "must_change_host")
        self.assertEqual(by["serde_derive", "1.0.229"]["verdict"], "agrees_host")
        self.assertIn("preserve_order", by["serde_json", "1.0.152"]["features_missing"])

    def test_contradictions_are_reported(self):
        for crate, feature in ((("tokio", (1,)), "signal"), (("serde", (1,)), "derive")):
            changed = copy.deepcopy(self.nodes)
            changed[crate]["proven"].discard(feature)
            self.assertTrue(bounds.bounds(self.man, changed)[3], crate)

    def test_h2_unstable_is_off(self):
        key = ("h2", (0, 3))
        self.assertNotIn("unstable", self.nodes[key]["proven"])   # the TypeId build
        low, out = bounds.bounds(self.man, self.nodes, hide={key})[:2]   # and without it
        self.assertIn("unstable", out[key])
        self.assertNotIn("unstable", low[key])

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11387-lock-feature-join/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bounds.py', 'extract.py', 'hl-node-graph.tsv', 'join.json', 'join.py', 'manifests.json', 'offline.log', 'verify.py', 'witnesses.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(maxsplit=1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()

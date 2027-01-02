"""Offline checks for RE-011-node115-revm-version-locations (#3918)."""

import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-node115-revm-version-locations"
NODE = ROOT / "artifacts/node/115/hl-node"


def load():
    spec = importlib.util.spec_from_file_location("re011_revm_version_locations", PACKET / "check.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@unittest.skipUnless(NODE.exists(), "node #115 binary required")
class RevmVersionLocations115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = load()
        cls.locs = cls.m.target_locations()
        cls.lines = cls.m.excerpts()
        cls.table = cls.m.score(cls.locs, cls.lines)

    def hits(self, tree, crate, version):
        rows = self.table[tree, crate, version]
        return sum(r[0] for r in rows), len(rows)

    def test_release_totals(self):
        want = dict([("40.0.3", [100, 120]), ("41.0.0", [120, 120]), ("43.0.3", [45, 120])])
        self.assertEqual(self.m.totals(self.table), want)

    def test_fork_fits_both_older_releases(self):
        got = [self.hits("z_forks", "revm-precompile", v) for v in ("36.0.3", "41.0.0", "43.0.3")]
        self.assertEqual(got, [(34, 34), (34, 34), (13, 34)])

    def test_eip7702(self):
        got = [self.hits("z_vendor", "alloy-eip7702", v)[0] for v in ("0.6.1", "0.6.3", "0.6.4")]
        self.assertEqual(got, [0, 2, 0])

    def test_alloy_primitives_is_not_decided(self):
        got = [self.hits("z_vendor", "alloy-primitives", v) for v in self.m.VERSIONS["alloy-primitives"]]
        self.assertEqual(got, [(3, 3)] * 7)

    def test_crate_digests_are_the_locked_ones(self):
        locked = set()
        for p in sorted(ROOT.glob("**/Cargo.lock")):
            for line in p.read_text().splitlines():
                if line.startswith("checksum = "):
                    locked.add(line.split(chr(34))[1])
        rows = (PACKET / "crates.sha256").read_text().splitlines()
        self.assertEqual(len(rows), sum(len(v) for v in self.m.VERSIONS.values()))
        self.assertEqual([r for r in rows if r.split()[0] not in locked], [])

    def test_control_shifted_lines_do_not_fit(self):
        shifted = dict(((c, v, f, n + 1), t) for (c, v, f, n), t in self.lines.items())
        self.assertLess(self.m.totals(self.m.score(self.locs, shifted))["41.0.0"][0], 40)

    def test_control_comment_and_mid_token_are_rejected(self):
        self.assertFalse(self.m.fits("    // a.unwrap()", 8))
        self.assertFalse(self.m.fits("    a.unwrap()", 8))
        self.assertTrue(self.m.fits("    a.unwrap()", 7))


if __name__ == "__main__":
    unittest.main()

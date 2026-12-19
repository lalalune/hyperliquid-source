import importlib.util
import json
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-002-node115-small-deps-version-reconciliation"


class SmallDepsVersionReconciliation(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("small_deps_versions", PACKET / "reconcile.py")
        self.packet = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.packet)

    def test_versions_follow_from_binary_and_lockfiles(self):
        stored = self.packet.verify()
        rows = dict((r["package"], r) for r in stored["versions"])
        self.assertEqual(stored["binary"]["zstd"]["number"], 10506)
        self.assertEqual(rows["zstd-sys"]["status"], "differs")
        self.assertEqual(rows["librocksdb-sys"]["status"], "equal")
        self.assertEqual(rows["secp256k1"]["node115"], ["0.29.0", "0.30.0", "0.31.1"])
        self.assertEqual(rows["socket2"]["missing_from_integrated_locks"], ["0.4.10", "0.5.7"])

    def test_lock_key_reads_bundled_versions(self):
        self.assertEqual(self.packet.lock_key("zstd-sys", "2.2.0+zstd.1.6.0"), "1.6.0")
        self.assertEqual(self.packet.lock_key("librocksdb-sys", "0.11.0+8.1.1"), "8.1.1")
        self.assertEqual(self.packet.lock_key("socket2", "0.6.5"), "0.6.5")

    def test_licence_records_are_pinned(self):
        stored = json.loads((PACKET / "results.json").read_text())
        pins = dict(((n, v), s) for n, v, s in self.packet.PINNED)
        for r in stored["licences"]:
            self.assertEqual(pins[(r["package"], r["version"])], r["crate_sha256"])
        self.assertEqual(len(stored["licences"]), len(pins))


if __name__ == "__main__":
    unittest.main()

import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research" / "work-items" / "RE-009-node115-cid-registry-dedup-bulk-push"
BIN = REPO / "artifacts" / "node" / "115" / "hl-node"
EXTENTS = [(0x14FF980, 0x14FFD9C), (0x149C130, 0x149CA27), (0x148A450, 0x148A546)]


class TestCidRegistryDedupBulkPush115(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-node115-cid-registry-dedup-bulk-push/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'build.sh', 'match.json', 'match.py', 'offline.log', 'rebuilt.bin'])
        res = subprocess.run(["sha256sum", "-c", "MANIFEST.sha256"], cwd=PACKET,
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)

    @unittest.skipUnless(BIN.exists(), "captured binary not present")
    def test_verify_static(self) -> None:
        res = subprocess.run([sys.executable, "-B", str(PACKET / "match.py"), "--verify"], cwd=REPO,
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertEqual(res.stdout.count("unmasked equal True"), 3)
        self.assertIn(res.stdout, (PACKET / "offline.log").read_text())

    def test_log_records_object_and_controls(self) -> None:
        log = (PACKET / "offline.log").read_text()
        self.assertGreaterEqual(log.count("equals rebuilt.bin and named relocations: True"), 3)
        self.assertIn("control unmodified: 0x14ff980 [1052]/1; 0x149c130 [2295]/1; 0x148a450 [246]/1", log)
        self.assertIn("control codegen-units-16: 0x14ff980 [1052]/1; 0x149c130 [2220]/0; 0x148a450 [189]/0", log)

    def test_all_relocations_bound(self) -> None:
        for rec in json.loads((PACKET / "match.json").read_text())["records"]:
            self.assertEqual(rec["relocations_bound"], len(rec["relocations"]), msg=rec["name"])

    def test_registered_windows(self) -> None:
        recs = json.loads((PACKET / "match.json").read_text())["records"]
        shard = json.loads((REPO / "research" / "byte-windows" / "storage-p01-rebuilds.json").read_text())
        wins = dict((w["start"], w) for w in shard["windows"] if w["id"].startswith("node115-p01-cid-registry-"))
        self.assertEqual(sorted(wins), sorted(s for s, _ in EXTENTS))
        for rec in recs:
            w = wins[rec["start"]]
            self.assertEqual((w["end"], w["target_body_sha256"], w["component"]),
                             (rec["end"], rec["target_body_sha256"], "bridge"))
            self.assertEqual(w["dependency"], "rust-core" if rec["start"] == 0x148a450 else "rust-alloc")  # drop_in_place glue is rust-core
            self.assertTrue(rec["unmasked_equal"])


if __name__ == "__main__":
    unittest.main()

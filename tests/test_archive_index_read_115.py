import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO / "research" / "work-items" / "RE-009-node115-archive-index-read"
BIN = REPO / "artifacts" / "node" / "115" / "hl-node"


class TestArchiveIndexRead115(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-node115-archive-index-read/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['Cargo.lock', 'Cargo.toml', 'README.md', 'build.sh', 'controls.py', 'match.json', 'match.py', 'offline.log', 'probe.rs', 'read-rebuilt.bin'])
        res = subprocess.run(["sha256sum", "-c", "MANIFEST.sha256"], cwd=PACKET_DIR,
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)

    def test_log_records_build_match_and_controls(self) -> None:
        log = (PACKET_DIR / "offline.log").read_text()
        self.assertIn("equals read-rebuilt.bin and relocations: True", log)
        self.assertIn("950 B, rebuilt 950 B, raw equal 815, masked 140, unmasked equal True, relocations bound 34/35", log)
        self.assertIn("no-module-split: .text._ZN21node115_archive_block5index5Table4read 946 B (target 950 B), raw equal 120", log)
        self.assertIn("err-wildcard: .text._ZN21node115_archive_block5index5table5Table4read 950 B (target 950 B), raw equal 802", log)
        self.assertIn("test hash_lookups_and_height_reader_hold_independent_leases ... ok", log)

    @unittest.skipUnless(BIN.exists(), "captured binary not present")
    def test_verify_static(self) -> None:
        res = subprocess.run([sys.executable, "-B", str(PACKET_DIR / "match.py"), "--verify"], cwd=REPO,
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertIn("unmasked equal True, relocations bound 34/35", res.stdout)
        self.assertIn("match.json reproduces: True", res.stdout)

    def test_registered_window(self) -> None:
        rec = json.loads((PACKET_DIR / "match.json").read_text())
        self.assertTrue(rec["unmasked_equal"])
        self.assertEqual((rec["start"], rec["end"]), (0x2698760, 0x2698B16))
        unbound = [r["offset"] for r in rec["relocations"] if not r["bound"]]
        self.assertEqual(unbound, [0x1AA])
        shard = json.loads((REPO / "research" / "byte-windows" / "fp-storage.json").read_text())
        wins = [w for w in shard["windows"] if w["id"] == "node115-fp-storage-index-read-2698760"]
        self.assertEqual(len(wins), 1)
        self.assertEqual((wins[0]["start"], wins[0]["end"]), (0x2698760, 0x2698B16))
        self.assertEqual(wins[0]["target_body_sha256"], rec["target_body_sha256"])
        self.assertEqual(wins[0]["component"], "storage")


if __name__ == "__main__":
    unittest.main()

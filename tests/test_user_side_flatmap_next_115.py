import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research" / "work-items" / "RE-006-node115-user-side-flatmap-next"
BIN = REPO / "artifacts" / "node" / "115" / "hl-node"
SHARD = REPO / "research" / "byte-windows" / "assets-user-side-flatmap-next.json"


class TestUserSideFlatMapNext115(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-node115-user-side-flatmap-next/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'build.sh', 'crate/Cargo.lock', 'crate/Cargo.toml', 'crate/src/lib.rs', 'match.json', 'match.py', 'offline.log', 'rebuilt.bin'])
        res = subprocess.run(["sha256sum", "-c", "MANIFEST.sha256"], cwd=PACKET,
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)

    @unittest.skipUnless(BIN.exists(), "captured binary not present")
    def test_verify_static(self) -> None:
        res = subprocess.run([sys.executable, "-B", str(PACKET / "match.py"), "--verify"], cwd=REPO,
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertIn("465 B, raw equal 434, masked 40, unmasked equal True, relocations bound 9/10", res.stdout)
        self.assertIn("match.json reproduces: True", res.stdout)

    def test_log_records_object_and_controls(self) -> None:
        log = (PACKET / "offline.log").read_text()
        self.assertIn("equals rebuilt.bin and named relocations: True", log)
        self.assertIn("control unmodified: 0x5acf660 [465]/1; 0x5b838c0 [654]/1; 0x5b293d0 [1261]/0", log)
        self.assertIn("control codegen-units-1: 0x5acf660 [465]/1; 0x5b838c0 [654]/0", log)
        self.assertIn("control codegen-units-16: 0x5acf660 [863]/0", log)

    def test_only_location_unbound(self) -> None:
        (rec,) = json.loads((PACKET / "match.json").read_text())["records"]
        self.assertTrue(rec["unmasked_equal"])
        unbound = [r for r in rec["relocations"] if not r["bound"]]
        self.assertEqual([r["destination"] for r in unbound], ["0x64bc590"])
        self.assertIn("location", unbound[0])

    def test_registered_window(self) -> None:
        (rec,) = json.loads((PACKET / "match.json").read_text())["records"]
        (w,) = json.loads(SHARD.read_text())["windows"]
        self.assertEqual((w["start"], w["end"], w["component"], w["dependency"]),
                         (0x5ACF660, 0x5ACF831, "assets", "rust-core"))
        self.assertEqual(w["target_body_sha256"], rec["target_body_sha256"])
        cur = w
        while cur["source"]["body_sha256"] != rec["source_body_sha256"] and "prior_candidate" in cur:
            cur = cur["prior_candidate"]
        self.assertEqual(cur["source"]["body_sha256"], rec["source_body_sha256"])


if __name__ == "__main__":
    unittest.main()

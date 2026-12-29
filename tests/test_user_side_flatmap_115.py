import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research" / "work-items" / "RE-006-node115-user-side-flatmap"
BIN = REPO / "artifacts" / "node" / "115" / "hl-node"
REGISTERED = {0x5B838C0: (0x5B83B4E, "rust-alloc"), 0x5B293D0: (0x5B298CD, "rust-core"),
              0x5B1B100: (0x5B1B1E6, "rust-core")}
ALREADY = (0x5B0E280, 0x5B0E308)  # registered by RE-001-node115-p08-small-drops; record kept as evidence only


class TestUserSideFlatMap115(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-node115-user-side-flatmap/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'build.sh', 'crate/Cargo.lock', 'crate/Cargo.toml', 'crate/src/lib.rs', 'match.json', 'match.py', 'offline.log', 'rebuilt.bin'])
        res = subprocess.run(["sha256sum", "-c", "MANIFEST.sha256"], cwd=PACKET,
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)

    @unittest.skipUnless(BIN.exists(), "captured binary not present")
    def test_verify_static(self) -> None:
        res = subprocess.run([sys.executable, "-B", str(PACKET / "match.py"), "--verify"], cwd=REPO,
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertEqual(res.stdout.count("unmasked equal True"), 4)
        self.assertIn("match.json reproduces: True", res.stdout)

    def test_log_records_object_and_controls(self) -> None:
        log = (PACKET / "offline.log").read_text()
        self.assertGreaterEqual(log.count("equals rebuilt.bin and named relocations: True"), 4)
        self.assertIn("control unmodified: 0x5b838c0 [654]/1; 0x5b293d0 [1277]/1; 0x5b1b100 [230]/1; 0x5b0e280 [136]/1; 0x5acf660 [473]/0", log)
        self.assertIn("control codegen-units-16: 0x5b838c0 [601]/0; 0x5b293d0 []/0; 0x5b1b100 []/0; 0x5b0e280 [105]/0; 0x5acf660 [863]/0", log)

    def test_only_flatmap_next_calls_unbound(self) -> None:
        for rec in json.loads((PACKET / "match.json").read_text())["records"]:
            self.assertTrue(rec["unmasked_equal"], msg=rec["name"])
            for rel in rec["relocations"]:
                if not rel["bound"]:
                    self.assertEqual((rec["start"], rel["destination"]), (0x5B838C0, "0x5acf660"))

    def test_registered_windows(self) -> None:
        recs = {r["start"]: r for r in json.loads((PACKET / "match.json").read_text())["records"]}
        shard = json.loads((REPO / "research" / "byte-windows" / "storage-p01-rebuilds.json").read_text())
        wins = {w["start"]: w for w in shard["windows"] if w["id"].startswith("node115-p01-user-side-flatmap-")}
        self.assertEqual(sorted(wins), sorted(REGISTERED))
        self.assertNotIn(ALREADY[0], wins)
        for start, (end, dep) in REGISTERED.items():
            w, rec = wins[start], recs[start]
            self.assertEqual((w["end"], w["target_body_sha256"], w["component"], w["dependency"]),
                             (end, rec["target_body_sha256"], "assets", dep))
            cur = w
            while cur["source"]["body_sha256"] != rec["source_body_sha256"] and "prior_candidate" in cur:
                cur = cur["prior_candidate"]
            self.assertEqual(cur["source"]["body_sha256"], rec["source_body_sha256"])


if __name__ == "__main__":
    unittest.main()

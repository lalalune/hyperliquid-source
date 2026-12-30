"""Offline checks of RE-001-node115-foundation-tracker-reload-ring (0x2c7e9d0 and 0x57d27d0, #3906)."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-tracker-reload-ring"
TARGET = ROOT / "artifacts/node/115/hl-node"


class TrackerReloadRingTests(unittest.TestCase):
    def test_manifest_covers_the_packet(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-foundation-tracker-reload-ring/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/app/Cargo.lock', 'harness/app/Cargo.toml', 'harness/app/src/main.rs', 'harness/base/Cargo.toml', 'harness/base/src/boundary.rs', 'harness/base/src/file_mod_time_tracker.rs', 'harness/base/src/l1_map.rs', 'harness/base/src/lib.rs', 'harness/base/src/node_files.rs', 'harness/base/src/prealloc.rs', 'harness/base/src/static_config.rs', 'harness/base/src/u.rs', 'harness/jem_shim/Cargo.toml', 'harness/jem_shim/src/lib.rs', 'offline.log', 'records.json', 'verify.py'])
        rows = [line.split("  ", 1) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines()]
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob("*") if p.is_file() and "__pycache__" not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {"MANIFEST.sha256"})

    def test_rows_use_this_packet(self):
        rec = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(rec["total"], dict(windows=2, bytes=2414, relocations=54))
        shard = json.loads((ROOT / "research/byte-windows/foundation-tracker-reload-candidate.json").read_text())
        rows = {w["start"]: w for w in shard["windows"]}
        self.assertEqual(sorted(rows), [0x2C7E9D0, 0x57D27D0])
        for r, raw in zip(rec["records"], (1099, 1120)):
            w = rows[r["start"]]
            self.assertEqual((r["raw_equal_bytes"], r["non_relocation_bytes"]), (raw, 1099))
            self.assertEqual(w["end"], r["end"])
            self.assertNotIn("comparison_mode", w)
            self.assertNotIn("unmatched", w["label"])
            self.assertEqual((w.get("prior_candidate") or w)["source"]["body_sha256"], r["source_body_sha256"])
            self.assertEqual(w["target_body_sha256"], r["target_body_sha256"])
        self.assertEqual(len({r["source_body_sha256"] for r in rec["records"]}), 1)

    def test_log_names_the_rejected_source_control(self):
        log = (PACKET / "offline.log").read_text()
        self.assertEqual(log.count("NEGATIVE source control"), 2)
        self.assertIn("REBUILD OK: two identical builds", log)

    @unittest.skipUnless(TARGET.exists(), "target binary not present")
    def test_self_test_rejects_corruption(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("SELF-TEST OK: 16 bit controls", out)
        self.assertEqual(out.count("NEGATIVE"), 17)


if __name__ == "__main__":
    unittest.main()

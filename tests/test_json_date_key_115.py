"""Offline checks of RE-002-node115-json-date-key (0x2c7f890, #3906)."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-json-date-key"
TARGET = ROOT / "artifacts/node/115/hl-node"


class JsonDateKeyTests(unittest.TestCase):
    def test_manifest_covers_the_packet(self):
        rows = [line.split("  ", 1) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines()]
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob("*") if p.is_file() and "__pycache__" not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {"MANIFEST.sha256"})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-json-date-key/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/app/Cargo.lock', 'harness/app/Cargo.toml', 'harness/app/src/main.rs', 'harness/jem_alloc/Cargo.toml', 'harness/jem_alloc/src/lib.rs', 'harness/jem_sys/Cargo.toml', 'harness/jem_sys/src/lib.rs', 'offline.log', 'records.json', 'verify.py'])

    def test_rows_use_this_packet(self):
        rec = json.loads((PACKET / "records.json").read_text())
        shard = json.loads((ROOT / "research/byte-windows/five-foundation-match-1225.json").read_text())
        rows = {w["start"]: w for w in shard["windows"]}
        self.assertEqual([(r["start"], r["end"]) for r in rec["records"]], [(0x2C7F890, 0x2C7FA36)])
        for r in rec["records"]:
            w = rows[r["start"]]
            fields = sum(x["width"] for x in r["relocations"])
            self.assertEqual(r["non_relocation_bytes"] + fields, r["end"] - r["start"])
            self.assertEqual(w["end"], r["end"])
            self.assertNotIn("comparison_mode", w)
            self.assertNotIn("unmatched", w["label"])
            self.assertEqual((w.get("prior_candidate") or w)["source"]["body_sha256"], r["source_body_sha256"])
            self.assertEqual(w["target_body_sha256"], r["target_body_sha256"])

    def test_log_names_the_rejected_source_controls(self):
        log = (PACKET / "offline.log").read_text()
        self.assertEqual(log.count("NEGATIVE source control"), 1)
        self.assertIn("REBUILD OK: two identical builds", log)

    @unittest.skipUnless(TARGET.exists(), "target binary not present")
    def test_self_test_rejects_corruption(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("SELF-TEST OK: 8 bit controls", out)
        self.assertEqual(out.count("NEGATIVE"), 9)


if __name__ == "__main__":
    unittest.main()

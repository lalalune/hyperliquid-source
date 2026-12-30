"""Offline checks of RE-015-node115-base-s3-mv-result-retry (0x154a8a0, #3906)."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-015-node115-base-s3-mv-result-retry"
TARGET = ROOT / "artifacts/node/115/hl-node"


class BaseS3MvResultRetryTests(unittest.TestCase):
    def test_manifest_covers_the_packet(self):
        rows = [line.split("  ", 1) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines()]
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob("*") if p.is_file() and "__pycache__" not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {"MANIFEST.sha256"})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-015-node115-base-s3-mv-result-retry/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'harness/base/build_mode.rs', 'harness/base/fu.rs', 'harness/base/lib.rs', 'harness/base/limited.rs', 'harness/base/shell.rs', 'harness/base/sleep_retry.rs', 'harness/base/static_config.rs', 'harness/base/word.rs', 'harness/jem_shim.rs', 'harness/main.rs', 'offline.log', 'records.json', 'verify.py'])

    def test_registered_once_from_this_packet(self):
        rec = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(rec["total"], dict(windows=1, bytes=343, relocations=12))
        r, = rec["records"]
        self.assertEqual((r["start"], r["end"], r["raw_equal_bytes"]), (0x154A8A0, 0x154A9F7, 297))
        rows = [w for w in json.loads((ROOT / "research/byte-windows/fp-foundation.json").read_text())["windows"]
                if w["start"] < r["end"] and w["end"] > r["start"]]
        w, = rows
        self.assertEqual((w["id"], w["start"], w["end"]), ("node115-foundation-shell-s3-mv-154a8a0", r["start"], r["end"]))
        self.assertNotIn("comparison_mode", w)
        self.assertEqual((w.get("prior_candidate") or w)["source"]["body_sha256"], r["source_body_sha256"])
        self.assertEqual(w["target_body_sha256"], r["target_body_sha256"])

    def test_log_names_the_rejected_source_controls(self):
        log = (PACKET / "offline.log").read_text()
        self.assertEqual(log.count("NEGATIVE source control"), 3)
        self.assertIn("REBUILD OK: two identical builds", log)

    @unittest.skipUnless(TARGET.exists(), "target binary not present")
    def test_self_test_rejects_corruption(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("SELF-TEST OK: 8 bit controls", out)
        self.assertEqual(out.count("NEGATIVE"), 9)


if __name__ == "__main__":
    unittest.main()

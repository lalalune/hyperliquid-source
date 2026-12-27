"""Verify RE-009-i3910-storage-reference-fixes against Node #115."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import unittest
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research" / "work-items" / "RE-009-i3910-storage-reference-fixes"
VERIFY = PACKET / "verify.py"
RECORDS = PACKET / "records.json"
MANIFEST = PACKET / "MANIFEST.sha256"
BASELINE = REPO / "research" / "work-items" / "RE-009-i3910-storage-reference-check" / "records.json"

sys.path[:0] = [
    str(REPO / "tools"),
    str(REPO / "research" / "work-items" / "RE-009-i3910-storage-reference-check"),
]

import refs  # noqa: E402
import verify_packets  # noqa: E402


def _has_rustc_195() -> bool:
    for cmd in (["rustc", "+1.95.0", "--version"], ["rustc", "--version"]):
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if res.returncode == 0 and "1.95.0" in res.stdout:
            return True
    return False


class StorageI3910ReferenceFixes115Test(unittest.TestCase):
    def test_manifest_hygiene_and_pinned_records(self) -> None:
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/base/Cargo.toml', 'harness/base/src/build_mode.rs', 'harness/base/src/fu.rs', 'harness/base/src/lib.rs', 'harness/base/src/limited.rs', 'harness/base/src/shell.rs', 'harness/base/src/static_config.rs', 'harness/base/src/word.rs', 'harness/db/src/db_home.rs', 'harness/db/src/db_hub.rs', 'harness/home_main.rs', 'harness/hub_main.rs', 'harness/json_err_main.rs', 'harness/shards/Cargo.toml', 'harness/shards/src/lib.rs', 'offline.log', 'records.json', 'verify.py'])
        entries = verify_packets.parse_manifest(MANIFEST)
        self.assertGreaterEqual(len(entries), 15)
        for expected_digest, rel in entries:
            fp = PACKET / rel
            self.assertTrue(fp.is_file(), f"missing manifest file: {rel}")
            actual = hashlib.sha256(fp.read_bytes()).hexdigest()
            self.assertEqual(actual, expected_digest, f"digest mismatch for {rel}")

        # Every new Rust source file in the harness forbids unsafe code and leaks no host paths
        rs_files = sorted((PACKET / "harness").rglob("*.rs"))
        self.assertGreaterEqual(len(rs_files), 10)
        for rs in rs_files:
            text = rs.read_text()
            if rs.name in ("lib.rs", "home_main.rs", "hub_main.rs", "json_err_main.rs"):
                self.assertIn("#![forbid(unsafe_code)]", text, f"missing forbid(unsafe_code) in {rs}")
            self.assertNotIn("unsafe ", text, f"unexpected unsafe block in {rs}")

        for p in sorted(PACKET.rglob("*")):
            if p.is_file() and p.suffix in {".md", ".py", ".json", ".toml", ".lock", ".rs", ".log", ".sha256"}:
                text = p.read_text()
                for forbidden in ("/home/shaw/", "/srv/work/", "/tmp/probe_"):
                    self.assertNotIn(forbidden, text, f"host path leak {forbidden!r} in {p}")

        res = subprocess.run(
            [sys.executable, "-B", str(VERIFY), "--verify-pinned"],
            cwd=REPO,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertIn("PINNED VERIFY PASS:", res.stdout)

    def test_reference_improvements_over_baseline(self) -> None:
        doc = json.loads(RECORDS.read_text())
        base_rows = {int(r["start"], 16): r for r in json.loads(BASELINE.read_text())}

        self.assertEqual(doc["window_count"], 7)
        self.assertEqual(doc["total_bytes"], 3008)
        self.assertEqual(doc["total_equal_fields"], 136)
        self.assertEqual(doc["total_non_cell_fields"], 140)
        self.assertEqual(doc["total_cell_fields"], 4)
        self.assertEqual(doc["class_totals"].get("position", 0), 0)
        self.assertEqual(doc["class_totals"].get("callees", 0), 0)

        zero_diff_starts = {0x1696B10, 0x1696B90, 0x1696DB0, 0x44699C0, 0x5A007C0}
        pinned_baseline_total = 0
        for w in doc["windows"]:
            start = w["start"]
            pinned_baseline_total += w["baseline_equal_fields"]
            self.assertGreaterEqual(w["equal_fields"], w["baseline_equal_fields"])
            if start in base_rows:
                # Monotone-safe check against live RE-009-i3910-storage-reference-check
                base_c = Counter(f["class"] for f in base_rows[start]["fields"])
                base_eq = sum(v for k, v in base_c.items() if k in refs.SAME)
                self.assertGreaterEqual(
                    w["equal_fields"],
                    min(base_eq, w["non_cell_fields"]),
                    f"{start:#x} regressed below live reference-check ({w['equal_fields']} < {base_eq})",
                )
            if start in zero_diff_starts:
                self.assertEqual(
                    w["equal_fields"],
                    w["non_cell_fields"],
                    f"{start:#x} expected 100% non-cell equality",
                )

        self.assertEqual(pinned_baseline_total, 121)
        self.assertEqual(doc["baseline_equal_fields"], 121)
        self.assertEqual(doc["total_equal_fields"] - pinned_baseline_total, 15)

    @unittest.skipUnless(_has_rustc_195(), "rustc 1.95.0 required for offline harness rebuild")
    def test_offline_rebuild_behavior_and_source_controls(self) -> None:
        res = subprocess.run(
            [sys.executable, "-B", str(VERIFY), "--check"],
            cwd=REPO,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertIn("SOURCE NEGATIVE CONTROL PASS: neg_touch_loc", res.stdout)
        self.assertIn("SOURCE NEGATIVE CONTROL PASS: neg_bundle_msg", res.stdout)
        self.assertIn("SOURCE NEGATIVE CONTROL PASS: neg_savep_msg", res.stdout)
        self.assertIn("CHECK PASS:", res.stdout)


if __name__ == "__main__":
    unittest.main()

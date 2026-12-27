"""Tests for RE-006-i3915-orderbook-relocations-wave1 (Issue #3915, node #115)."""

from __future__ import annotations

import copy
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = ROOT / "research" / "work-items" / "RE-006-i3915-orderbook-relocations-wave1"
REBUILD_PY = PACKET_DIR / "rebuild.py"
COMP_PATH = PACKET_DIR / "comparison.json"
PLACED_PATH = PACKET_DIR / "placed.bin"
MANIFEST_PATH = PACKET_DIR / "MANIFEST.sha256"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402


class TestOrderbookRelocationsWave1115(unittest.TestCase):
    def test_manifest_sha256_and_no_runtime_version_drift(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-i3915-orderbook-relocations-wave1/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'comparison.json', 'placed.bin', 'previous.json', 'rebuild.py'])
        comp = json.loads(COMP_PATH.read_text(encoding="utf-8"))
        self.assertNotIn("python_version", comp)
        self.assertNotIn("capstone_version", comp)
        lines = [ln.strip() for ln in MANIFEST_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertGreaterEqual(len(lines), 5)
        for ln in lines:
            digest, fname = ln.split("  ", 1)
            actual = hashlib.sha256((PACKET_DIR / fname).read_bytes()).hexdigest()
            self.assertEqual(actual, digest, f"MANIFEST mismatch for {fname}")

    def test_placed_bodies_and_staged_byte_progress_load_coverage(self) -> None:
        comp = json.loads(COMP_PATH.read_text(encoding="utf-8"))
        summary = comp["summary"]
        self.assertEqual(summary["windows"], 80)
        self.assertEqual(summary["total_bytes"], 39268)
        self.assertGreaterEqual(summary["placed_relocations"], 200)
        self.assertGreaterEqual(summary["net_raw_equal_gain"], 750)
        self.assertEqual(summary["non_reloc_diffs"], 0)
        self.assertEqual(summary["mismatched_placed"], 0)

        placed_bytes = PLACED_PATH.read_bytes()
        self.assertEqual(hashlib.sha256(placed_bytes).hexdigest(), comp["placed_bin_sha256"])

        reg = bp.load_registry(ROOT)
        sys.path.append(str(ROOT / "research/work-items/RE-001-node115-function-owners"))
        from moved import restore  # one window moved from orderbook to risk since
        by_id = {w["id"]: w for w in restore(reg["windows"])}
        staged_windows = []
        for idx, rec in enumerate(comp["records"]):
            wid = rec["id"]
            self.assertIn(wid, by_id, f"Registered window missing: {wid}")
            w = copy.deepcopy(by_id[wid])
            sz = rec["end"] - rec["start"]
            body = placed_bytes[rec["source_offset"] : rec["source_offset"] + sz]
            self.assertEqual(hashlib.sha256(body).hexdigest(), rec["source_body_sha256"])
            w["evidence"] = "research/work-items/RE-006-i3915-orderbook-relocations-wave1/README.md"
            w["source"] = {
                "path": "research/work-items/RE-006-i3915-orderbook-relocations-wave1/placed.bin",
                "encoding": "binary",
                "offset": rec["source_offset"],
                "body_sha256": rec["source_body_sha256"],
            }
            w["relocations"] = {
                "path": "research/work-items/RE-006-i3915-orderbook-relocations-wave1/comparison.json",
                "pointer": ["records", idx, "relocations"],
            }
            staged_windows.append(w)

        comps = json.loads((ROOT / "research/components.json").read_text(encoding="utf-8"))["components"]
        staged_reg = {k: v for k, v in reg.items() if k not in ("windows", "evidence_sha256", "shards")}
        staged_reg["windows"] = staged_windows
        staged_reg["evidence_sha256"] = {
            f"research/work-items/RE-006-i3915-orderbook-relocations-wave1/{fn}": hashlib.sha256((PACKET_DIR / fn).read_bytes()).hexdigest()
            for fn in ("README.md", "placed.bin", "comparison.json")
        }
        (ROOT / "work").mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / "work", prefix="ob_reloc_w1_stage_") as tmp:
            p = Path(tmp) / "staged.json"
            p.write_text(json.dumps(staged_reg), encoding="utf-8")
            cov = bp.load_coverage(ROOT, p.relative_to(ROOT).as_posix(), comps)
        cc = cov["components"]["orderbook"] if "components" in cov else cov["by_component"]["orderbook"]
        self.assertEqual(cc["windows"], 80)
        self.assertEqual(cc["bytes"], 39268)
        self.assertEqual(cc["raw_equal_bytes"], summary["raw_equal_bytes_after"])

    def test_rebuild_check_and_negative_controls_under_dash_O(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", "-O", str(REBUILD_PY), "--check", "--double-build"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + "\n" + proc.stderr)
        self.assertIn("CHECK_PASS", proc.stdout)
        comp = json.loads(COMP_PATH.read_text(encoding="utf-8"))
        neg = comp["negative_controls"]
        self.assertEqual(neg["shift8_rejected"], neg["shift8_expected"])
        self.assertEqual(neg["bitflip_rejected"], neg["bitflip_expected"])
        self.assertEqual(neg["va_shift1_mismatched_placed"], neg["va_shift1_expected"])
        self.assertEqual(neg["reversibility_ok"], neg["reversibility_expected"])


if __name__ == "__main__":
    unittest.main()

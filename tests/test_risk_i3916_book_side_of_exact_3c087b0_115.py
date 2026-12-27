"""Verification tests for RE-007-i3916-risk-book-side-of-exact-3c087b0 (node #115, Issue #3916)."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-i3916-risk-book-side-of-exact-3c087b0"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402
from elf_index import sections  # noqa: E402
from verify_packets import parse_manifest, resolved  # noqa: E402


class TestRiskBookSideOfExact3c087b0115(unittest.TestCase):
    def test_manifest_sha256_and_no_runtime_version_drift(self) -> None:
        rows = parse_manifest(PACKET / "MANIFEST.sha256")
        self.assertEqual({rel.strip().lstrip('*') for _, rel in rows}, {'research/work-items/RE-007-i3916-risk-book-side-of-exact-3c087b0/Cargo.lock', 'research/work-items/RE-007-i3916-risk-book-side-of-exact-3c087b0/Cargo.toml', 'research/work-items/RE-007-i3916-risk-book-side-of-exact-3c087b0/README.md', 'research/work-items/RE-007-i3916-risk-book-side-of-exact-3c087b0/comparison.json', 'research/work-items/RE-007-i3916-risk-book-side-of-exact-3c087b0/main.rs', 'research/work-items/RE-007-i3916-risk-book-side-of-exact-3c087b0/placed.bin', 'research/work-items/RE-007-i3916-risk-book-side-of-exact-3c087b0/unlinked.bin', 'research/work-items/RE-007-i3916-risk-book-side-of-exact-3c087b0/verify.py'})
        for expected_digest, rel in rows:
            target = resolved(ROOT, PACKET, rel)
            self.assertIsNotNone(target, f"Unresolved manifest row: {rel}")
            actual = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(actual, expected_digest, f"Digest mismatch for {rel}")
        doc = json.loads((PACKET / "comparison.json").read_text(encoding="utf-8"))
        self.assertEqual(doc["target"]["sha256"], TARGET_SHA256)
        self.assertNotIn("python_version", json.dumps(doc))
        self.assertNotIn("capstone_version", json.dumps(doc))

    def test_verify_check_and_negative_controls_under_dash_O(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", "-O", str(PACKET / "verify.py"), "--check"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=True,
        )
        out = json.loads(proc.stdout)
        self.assertEqual(out["status"], "CHECK_PASS")
        sm = out["summary"]
        self.assertEqual(sm["windows"], 1)
        self.assertEqual(sm["total_bytes"], 338)
        self.assertEqual(sm["non_relocation_diffs_total"], 0)
        self.assertEqual(sm["relocation_qualified_windows"], 1)
        self.assertEqual(sm["bitflip_controls_failed"], 1)
        self.assertEqual(sm["va_shift1_controls_failed"], 1)
        self.assertEqual(sm["reloc_shift_controls_failed"], 1)
        self.assertEqual(sm["reversibility_verified"], 1)

    def test_exact_338b_body_and_staged_byte_progress_load_coverage(self) -> None:
        doc = json.loads((PACKET / "comparison.json").read_text(encoding="utf-8"))
        placed_all = (PACKET / "placed.bin").read_bytes()
        target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        ttext = [s for s in sections(target) if s["name"] == ".text"][0]

        rec = doc["records"][0]
        self.assertEqual(rec["start"], 0x3C087B0)
        self.assertEqual(rec["end"], 0x3C08902)
        self.assertEqual(rec["size"], 338)

        tbody = target[
            ttext["offset"] + rec["start"] - ttext["address"] : ttext["offset"] + rec["end"] - ttext["address"]
        ]
        pbody = placed_all[rec["placed_offset"] : rec["placed_offset"] + rec["size"]]
        cmp = bp.compare(tbody, pbody, rec["relocations"])
        self.assertTrue(cmp["relocation_qualified"])
        self.assertEqual(cmp["non_relocation_difference_offsets"], [])

        staged_window = {
            "id": rec["id"],
            "label": rec["label"],
            "component": "risk",
            "target": "node115",
            "start": rec["start"],
            "end": rec["end"],
            "target_body_sha256": rec["target_body_sha256"],
            "source_kind": "first-party clean-room rebuild",
            "boundary_basis": "Exact node #115 .text FDE matched by rustc 1.95.0 clean-room rebuild",
            "source": {
                "path": "research/work-items/RE-007-i3916-risk-book-side-of-exact-3c087b0/placed.bin",
                "encoding": "binary",
                "offset": rec["placed_offset"],
                "body_sha256": rec["placed_body_sha256"],
            },
            "evidence": "research/work-items/RE-007-i3916-risk-book-side-of-exact-3c087b0/comparison.json",
            "relocations": {
                "path": "research/work-items/RE-007-i3916-risk-book-side-of-exact-3c087b0/comparison.json",
                "pointer": ["records", 0, "relocations"],
            },
        }

        comps = json.loads((ROOT / "research/components.json").read_text(encoding="utf-8"))["components"]
        reg = bp.load_registry(ROOT)
        staged_reg = {k: v for k, v in reg.items() if k not in ("windows", "evidence_sha256", "shards")}
        staged_reg["windows"] = [staged_window]
        staged_reg["evidence_sha256"] = {
            "research/work-items/RE-007-i3916-risk-book-side-of-exact-3c087b0/placed.bin": hashlib.sha256(placed_all).hexdigest(),
            "research/work-items/RE-007-i3916-risk-book-side-of-exact-3c087b0/comparison.json": hashlib.sha256(
                (PACKET / "comparison.json").read_bytes()
            ).hexdigest(),
        }
        work_dir = ROOT / "work"
        work_dir.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=work_dir) as td:
            p = Path(td) / "staged.json"
            p.write_text(json.dumps(staged_reg), encoding="utf-8")
            cov = bp.load_coverage(ROOT, p.relative_to(ROOT).as_posix(), comps)
        cc = cov["components"]["risk"] if "components" in cov else cov["by_component"]["risk"]
        self.assertEqual(cc["bytes"], 338)
        self.assertEqual(cc["relocation_qualified_windows"], 1)
        self.assertEqual(cc.get("extent_mismatch_windows", 0), 0)


if __name__ == "__main__":
    unittest.main()

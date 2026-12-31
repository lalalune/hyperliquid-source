"""RE-012 #3911: Verification suite for transport limited_decode wave 2 (+5,563 B)."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3911-transport-limited-decode-wave2"
sys.path.insert(0, str(ROOT / "tools"))

import byte_progress as bp


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class TestTransportLimitedDecodeWave2115(unittest.TestCase):
    def test_manifest_and_schema(self) -> None:
        manifest = PACKET / "MANIFEST.sha256"
        self.assertTrue(manifest.exists(), "missing MANIFEST.sha256")
        entries = [
            line.strip().split("  ", 1)
            for line in manifest.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertEqual(len(entries), 8)
        for expected_sha, rel in entries:
            p = PACKET / rel
            self.assertTrue(p.exists(), f"missing {rel}")
            self.assertEqual(_sha256(p), expected_sha, f"sha mismatch for {rel}")

        comp = json.loads((PACKET / "comparison.json").read_text(encoding="utf-8"))
        self.assertEqual(comp["issue"], 3911)
        self.assertEqual(comp["component"], "transport")
        self.assertEqual(comp["summary"]["matched_windows"], 3)
        self.assertEqual(comp["summary"]["matched_bytes"], 5563)
        self.assertEqual(comp["summary"]["non_relocation_diffs"], 0)
        self.assertEqual(comp["summary"]["placed_relocations"], 149)
        self.assertEqual(comp["summary"]["surviving_relocations"], 24)
        self.assertEqual(len(comp["records"]), 3)

        lock_text = (PACKET / "Cargo.lock").read_text(encoding="utf-8")
        self.assertNotIn("signal-hook-registry", lock_text)

    def test_live_rebuild_double_build_and_rust_tests(self) -> None:
        res = subprocess.run(
            [
                sys.executable,
                "-B",
                "-O",
                str(PACKET / "verify.py"),
                "--verify",
                "--double-build",
                "--test-rust",
            ],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, f"verify.py failed:\n{res.stdout}\n{res.stderr}")
        self.assertIn("3 FDEs, 5563 B, 0 non-reloc diffs", res.stdout)

    def test_post_promotion_safe_disjointness_and_byte_progress_coverage(self) -> None:
        comp = json.loads((PACKET / "comparison.json").read_text(encoding="utf-8"))
        reg = bp.load_registry(ROOT)
        comps = json.loads((ROOT / "research/components.json").read_text(encoding="utf-8"))["components"]

        exact_spans: set[tuple[int, int]] = set()
        existing_spans: list[tuple[int, int, str]] = []
        for w in reg["windows"]:
            s, e = int(w["start"]), int(w["end"])
            exact_spans.add((s, e))
            existing_spans.append((s, e, w.get("id", "")))

        rel_placed = "research/work-items/RE-012-i3911-transport-limited-decode-wave2/placed.bin"
        rel_comp = "research/work-items/RE-012-i3911-transport-limited-decode-wave2/comparison.json"

        windows = []
        for idx, rec in enumerate(comp["records"]):
            s, e = rec["start"], rec["end"]
            if (s, e) not in exact_spans:
                for es, ee, eid in existing_spans:
                    self.assertTrue(
                        e <= es or s >= ee,
                        f"partial overlap between {rec['id']} ({s:#x}..{e:#x}) and {eid} ({es:#x}..{ee:#x})",
                    )
            windows.append(
                {
                    "id": rec["id"],
                    "component": "transport",
                    "target": "node115",
                    "start": s,
                    "end": e,
                    "label": rec["label"],
                    "source_kind": "first-party clean-room rebuild with zero-peeking relocations",
                    "target_body_sha256": rec["target_body_sha256"],
                    "boundary_basis": "Complete node #115 .eh_frame .text FDE matched by rustc 1.95.0 clean-room rebuild (RE-012-i3911-transport-limited-decode-wave2)",
                    "evidence": rel_comp,
                    "source": {
                        "path": rel_placed,
                        "encoding": "binary",
                        "offset": rec["source_offset"],
                        "length": rec["bytes"],
                        "body_sha256": rec["source_body_sha256"],
                    },
                    "relocations": {
                        "path": rel_comp,
                        "pointer": ["records", idx, "relocations"],
                    },
                }
            )

        mini_reg_obj = {
            "schema_version": reg.get("schema_version", 1),
            "targets": reg["targets"],
            "evidence_sha256": {
                rel_placed: _sha256(PACKET / "placed.bin"),
                rel_comp: _sha256(PACKET / "comparison.json"),
            },
            "windows": windows,
        }
        # Stage a mini registry under work/i3911 and validate through canonical bp.load_coverage.
        work_base = ROOT / "work/i3911"
        work_base.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="stage-ldw2-", dir=str(work_base)) as td:
            mini_reg = Path(td) / "mini-registry.json"
            mini_reg.write_text(json.dumps(mini_reg_obj, sort_keys=True), encoding="utf-8")
            cov = bp.load_coverage(ROOT, str(mini_reg.relative_to(ROOT)), comps)
            t_cov = cov["components"]["transport"]
            self.assertEqual(t_cov["windows"], 3)
            self.assertEqual(t_cov["relocation_qualified_windows"], 3)
            self.assertEqual(t_cov["bytes"], 5563)
            self.assertEqual(t_cov["equal_non_relocation_bytes"], t_cov["non_relocation_bytes"])
            self.assertEqual(t_cov["raw_equal_bytes"], comp["summary"]["placed_raw_equal_bytes"])


if __name__ == "__main__":
    unittest.main()

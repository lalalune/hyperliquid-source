#!/usr/bin/env python3
"""Regression tests for RE-001-i3914-utils-rmp-hash (l1-shared, issue #3914)."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

def _load_sharded_registry(root_path, reg_path="research/byte-windows.json"):
    import sys as _sys
    from pathlib import Path as _Path
    _root = _Path(root_path).resolve()
    _tools = str(_root / "tools")
    if _tools not in _sys.path:
        _sys.path.insert(0, _tools)
    import byte_progress as _bp
    return _bp.load_registry(_root, reg_path)


REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research" / "work-items" / "RE-001-i3914-utils-rmp-hash"
TOOLS = REPO / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))
import byte_progress as bp  # noqa: E402


class TestL1SharedI3914UtilsRmpHash115(unittest.TestCase):
    def test_manifest_sha256_and_no_pycache(self) -> None:
        self.assertFalse((PACKET / "__pycache__").exists())
        manifest = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3914-utils-rmp-hash/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'records.json', 'verify.py'])
        self.assertGreaterEqual(len(manifest), 7)
        for line in manifest:
            digest, rel = line.split("  ", 1)
            got = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(got, digest, f"digest mismatch for {rel}")

    def test_verify_self_test_and_summary(self) -> None:
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        res = subprocess.run(
            [sys.executable, str(PACKET / "verify.py"), "--self-test"],
            cwd=REPO,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertIn("PASS: RE-001-i3914-utils-rmp-hash verified 6/6 FDEs", res.stdout)
        self.assertIn("3,040 B", res.stdout)
        self.assertIn("6/6 negative controls rejected", res.stdout)

        doc = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        sm = doc["summary"]
        self.assertEqual(sm["window_count"], 6)
        self.assertEqual(sm["total_bytes"], 3040)
        self.assertEqual(sm["raw_equal_bytes"], 2700)
        self.assertEqual(sm["relocation_count"], 88)
        self.assertEqual(sm["relocation_bytes"], 352)
        self.assertEqual(sm["relocation_qualified_windows"], 6)
        self.assertEqual(sm["non_relocation_diff_bytes"], 0)

    def test_staged_byte_progress_load_coverage(self) -> None:
        components = json.loads((REPO / "research" / "components.json").read_text(encoding="utf-8"))["components"]
        bw = _load_sharded_registry(REPO)
        doc = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))

        bodies_rel = "research/work-items/RE-001-i3914-utils-rmp-hash/bodies.bin"
        records_rel = "research/work-items/RE-001-i3914-utils-rmp-hash/records.json"
        bw["evidence_sha256"][bodies_rel] = hashlib.sha256((REPO / bodies_rel).read_bytes()).hexdigest()
        bw["evidence_sha256"][records_rel] = hashlib.sha256((REPO / records_rel).read_bytes()).hexdigest()

        existing_ids = {w["id"] for w in bw["windows"]}
        for idx, rec in enumerate(doc["records"]):
            if rec["id"] in existing_ids:
                continue
            bw["windows"].append(
                {
                    "id": rec["id"],
                    "label": rec["label"],
                    "component": "l1-shared",
                    "target": "node115",
                    "start": rec["start"],
                    "end": rec["end"],
                    "target_body_sha256": rec["target_body_sha256"],
                    "source": {
                        "path": bodies_rel,
                        "encoding": "binary",
                        "offset": rec["source_offset"],
                        "body_sha256": rec["source_body_sha256"],
                    },
                    "source_kind": "first-party clean-room rebuild",
                    "boundary_basis": (
                        "Exact node #115 .text FDE matched by rustc 1.95.0 "
                        "-C opt-level=3 -C overflow-checks=yes -C lto=thin first-party rebuild"
                    ),
                    "evidence": records_rel,
                    "relocations": {
                        "path": records_rel,
                        "pointer": ["records", idx, "relocations"],
                    },
                }
            )

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", dir=REPO / "work", delete=False, encoding="utf-8"
        ) as fh:
            json.dump(bw, fh)
            tmp_path = Path(fh.name)
        try:
            cov = bp.load_coverage(REPO, tmp_path.relative_to(REPO), components)
            l1s = cov["components"]["l1-shared"]
            self.assertGreaterEqual(l1s["windows"], 85)
            self.assertGreaterEqual(l1s["bytes"], 15206)
            self.assertEqual(l1s["non_relocation_bytes"], l1s["equal_non_relocation_bytes"])
        finally:
            tmp_path.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()

"""Verification tests for RE-012-i3911-lz4-error-and-limited-display (issue #3911, component transport)."""

from __future__ import annotations

import hashlib
import json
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


def _prior_candidates(window):
    """Yield every retained alternative, including older nested alternatives."""
    prior = window.get("prior_candidate")
    while prior is not None:
        yield prior
        prior = prior.get("prior_candidate")


REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / "research/work-items/RE-012-i3911-lz4-error-and-limited-display"
sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress as bp  # noqa: E402
import verify_packets as vp  # noqa: E402


class TestTransportLz4ErrorAndLimitedDisplay115(unittest.TestCase):
    def test_manifest_integrity(self) -> None:
        manifest = PACKET_DIR / "MANIFEST.sha256"
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3911-lz4-error-and-limited-display/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'offline.log', 'rebuild.py', 'records.json', 'src/main.rs'])
        rows = vp.parse_manifest(manifest)
        self.assertGreaterEqual(len(rows), 7)
        for want, rel in rows:
            target = PACKET_DIR / rel
            self.assertTrue(target.is_file(), f"Missing manifest file: {rel}")
            actual = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(actual, want, f"SHA-256 mismatch for {rel}")

    def test_self_test_and_negative_controls(self) -> None:
        res = subprocess.run(
            [sys.executable, "-B", str(PACKET_DIR / "rebuild.py"), "--self-test"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertIn("SELF-TEST PASS: 11/11 FDEs (1549 B = 120 B first-party + 1429 B dep", res.stdout)

        doc = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))
        summary = doc["summary"]
        self.assertEqual(summary["fdes"], 11)
        self.assertEqual(summary["first_party_fdes"], 1)
        self.assertEqual(summary["dependency_fdes"], 10)
        self.assertEqual(summary["total_bytes"], 1549)
        self.assertEqual(summary["first_party_bytes"], 120)
        self.assertEqual(summary["dependency_bytes"], 1429)
        self.assertEqual(summary["equal_non_relocation_bytes"], summary["non_relocation_bytes"])
        self.assertTrue(summary["all_relocation_qualified"])
        self.assertTrue(all(summary["call_graph_proofs"].values()))
        neg = summary["negative_controls"]
        self.assertTrue(neg["bitflips_ok"])
        self.assertTrue(neg["shifts_ok"])
        self.assertTrue(neg["truncations_ok"])

    def test_staged_byte_progress_coverage(self) -> None:
        doc = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))
        bodies_sha = hashlib.sha256((PACKET_DIR / "bodies.bin").read_bytes()).hexdigest()
        records_sha = hashlib.sha256((PACKET_DIR / "records.json").read_bytes()).hexdigest()

        base_reg = _load_sharded_registry(REPO_ROOT)
        comps = json.loads((REPO_ROOT / "research/components.json").read_text(encoding="utf-8"))["components"]
        packet_rel = "research/work-items/RE-012-i3911-lz4-error-and-limited-display"
        existing_ids = {w["id"] for w in base_reg["windows"]}
        new_ids = {r["id"] for r in doc["records"]}
        prior_owners = {
            prior["id"]: (window, prior)
            for window in base_reg["windows"]
            for prior in _prior_candidates(window)
            if "id" in prior
        }

        if not new_ids.issubset(existing_ids):
            base_reg["evidence_sha256"][f"{packet_rel}/bodies.bin"] = bodies_sha
            base_reg["evidence_sha256"][f"{packet_rel}/records.json"] = records_sha
            # Replace only matching FDE twins or the known display copy in this temporary registry.
            # A reviewed prior_candidate stays with its canonical owner and adds no second window.
            twins = {
                (f"node115-fde-twin-{r['start']:x}", r["start"], r["end"], r["target_body_sha256"])
                for r in doc["records"] if r["id"] not in existing_ids
            }
            twins.update(
                ("node115-dcopy-477e770", r["start"], r["end"], r["target_body_sha256"])
                for r in doc["records"] if r["start"] == 0x477e770
                and r["id"] not in existing_ids and r["id"] not in prior_owners
            )
            base_reg["windows"] = [
                w for w in base_reg["windows"]
                if w["target"] != "node115"
                or (w["id"], w["start"], w["end"], w["target_body_sha256"]) not in twins
            ]
            for idx, r in enumerate(doc["records"]):
                if r["id"] in existing_ids:
                    continue
                win = {
                    "id": r["id"],
                    "label": r["label"],
                    "component": r["component"],
                    "target": "node115",
                    "start": r["start"],
                    "end": r["end"],
                    "target_body_sha256": r["target_body_sha256"],
                    "source": {
                        "path": f"{packet_rel}/bodies.bin",
                        "encoding": "binary",
                        "offset": r["source_offset"],
                        "length": r["length"],
                        "body_sha256": r["source_body_sha256"],
                    },
                    "source_kind": r["source_kind"],
                    "boundary_basis": (
                        "Exact node #115 .text FDE matched by rustc 1.95.0 -C opt-level=3 "
                        "-C overflow-checks=yes -C lto=thin offline rebuild (lz4_flex 0.11.6 + anyhow 1.0.86)"
                    ),
                    "evidence": f"{PACKET_REL}/records.json" if False else f"{packet_rel}/records.json",
                    "relocations": {
                        "path": f"{packet_rel}/records.json",
                        "pointer": ["records", idx, "relocations"],
                    },
                }
                if r["dependency"] is not None:
                    win["dependency"] = r["dependency"]
                if r["id"] in prior_owners:
                    owner, prior = prior_owners[r["id"]]
                    self.assertEqual(prior, win, f"Drifted prior_candidate metadata: {r['id']}")
                    for key in ("start", "end", "target_body_sha256"):
                        self.assertEqual(owner[key], win[key], f"Wrong canonical owner: {r['id']}")
                    continue
                base_reg["windows"].append(win)

        staged_dir = REPO_ROOT / "work/i3911"
        staged_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", dir=staged_dir, delete=True, encoding="utf-8"
        ) as tmp:
            json.dump(base_reg, tmp)
            tmp.flush()
            rel_tmp = Path(tmp.name).relative_to(REPO_ROOT)
            cov = bp.load_coverage(REPO_ROOT, str(rel_tmp), comps)

        by_id = {w["id"]: w for w in cov["windows"]}
        for r in doc["records"]:
            row_id = r["id"]
            if row_id not in by_id:
                self.assertIn(row_id, prior_owners, f"Missing candidate and prior_candidate: {row_id}")
                row_id = prior_owners[row_id][0]["id"]
            row = by_id[row_id]
            self.assertTrue(row["relocation_qualified"], f"Failed qualification: {r['id']}")
            self.assertEqual(row["non_relocation_difference_offsets"], [])
            self.assertEqual(row["bytes"], r["length"])


if __name__ == "__main__":
    unittest.main()

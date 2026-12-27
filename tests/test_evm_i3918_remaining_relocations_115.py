"""Tests for RE-011-i3918-evm-remaining-relocations (Node #115 first-party evm, Refs #3918)."""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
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


REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / "research" / "work-items" / "RE-011-i3918-evm-remaining-relocations"

sys.path.insert(0, str(REPO_ROOT / "tools"))
sys.path.insert(0, str(PACKET_DIR))

import byte_progress as bp  # noqa: E402
PROOF_DIR = REPO_ROOT / "research/work-items/RE-001-i3929-w14n34-evm-ancestry"
_spec = importlib.util.spec_from_file_location("i3918_ancestry_proof", PROOF_DIR / "replay.py")
proof = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(proof)
rebuild = proof.load_rebuild()
import verify_packets  # noqa: E402


class TestEvmRemainingRelocations115(unittest.TestCase):
    def test_current_ownership_bytes_and_compact_ancestry(self) -> None:
        result = proof.check_focus()
        self.assertEqual(result["windows_checked"], 64)
        self.assertEqual(result["compact_ancestry_windows"], 6)

    def test_ancestry_identity_mutations(self) -> None:
        window = json.loads((PROOF_DIR / "focus.json").read_text())["windows"][0]
        compact = {k: copy.deepcopy(window[k]) for k in ("source", "evidence", "relocations")}
        promoted = dict(window, prior_candidate=compact)
        self.assertEqual(proof.unwrap_original_census_window(promoted), window)
        self.assertEqual(proof.unwrap_original_census_window(
            dict(promoted, prior_candidate=copy.deepcopy(promoted))), window)
        for field in ("target", "start", "end", "target_body_sha256"):
            bad = copy.deepcopy(promoted)
            value = window[field]
            bad["prior_candidate"][field] = value + 1 if isinstance(value, int) else value + "bad"
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "physical target identity"):
                proof.unwrap_original_census_window(bad)

    def test_focus_rejects_registry_mutations(self) -> None:
        registry = _load_sharded_registry(REPO_ROOT)
        wid = json.loads((PROOF_DIR / "focus.json").read_text())["windows"][0]["id"]
        index = next(i for i, w in enumerate(registry["windows"]) if w["id"] == wid)
        for mutation in ("missing", "overlap", "owner", "target", "source", "relocations"):
            bad = dict(registry, windows=list(registry["windows"]))
            window = copy.deepcopy(bad["windows"][index])
            bad["windows"][index] = window
            if mutation == "missing":
                del bad["windows"][index]
            elif mutation == "overlap":
                bad["windows"].append(dict(window, id="mutant-overlap"))
            elif mutation == "owner":
                window["component"] = "storage"
            elif mutation == "target":
                window["target_body_sha256"] = "0" * 64
            elif mutation == "source":
                window["source"]["body_sha256"] = "0" * 64
            else:
                window["prior_candidate"]["relocations"]["pointer"][1] += 1
            reason = {"missing": "Missing current owner", "overlap": "Overlapping current owner",
                      "owner": "Current ownership/identity", "target": "Current ownership/identity",
                      "source": "Source body changed", "relocations": "Historical census record"}[mutation]
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, reason):
                proof.check_focus(bad)
        with self.assertRaisesRegex(ValueError, "Target node #115 identity"):
            proof.check_focus(registry, b"invalid target")
        altered = bytearray((REPO_ROOT / rebuild.TARGET_REL).read_bytes())
        altered[len(altered) // 2] ^= 1
        with self.assertRaisesRegex(ValueError, "Target node #115 identity"):
            proof.check_focus(registry, bytes(altered))

    def test_manifest_integrity(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3918-evm-remaining-relocations/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'comparison.json', 'offline.log', 'placed.bin', 'previous.json', 'rebuild.py'])
        entries = verify_packets.parse_manifest(PACKET_DIR / "MANIFEST.sha256")
        self.assertGreaterEqual(len(entries), 6)
        for digest, rel_path in entries:
            target = PACKET_DIR / rel_path
            self.assertTrue(target.is_file(), f"Missing manifest entry: {rel_path}")
            actual = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(actual, digest, f"SHA-256 mismatch for {rel_path}")

    def test_deterministic_rebuild_and_negative_controls(self) -> None:
        registry_path = REPO_ROOT / "research" / "byte-windows.json"
        placed_bin, comparison, previous_doc, delta = rebuild.run_placement(
            REPO_ROOT, registry_path
        )
        self.assertEqual((PACKET_DIR / "placed.bin").read_bytes(), placed_bin)
        self.assertEqual(
            (PACKET_DIR / "comparison.json").read_bytes(),
            (json.dumps(comparison, indent=2) + "\n").encode("utf-8"),
        )
        self.assertEqual(
            (PACKET_DIR / "previous.json").read_bytes(),
            (json.dumps(previous_doc, indent=2) + "\n").encode("utf-8"),
        )
        s = comparison["summary"]
        self.assertEqual(s["windows_upgraded"], 58)
        self.assertEqual(s["newly_full_raw_equal_windows"], 25)
        self.assertEqual(s["newly_full_raw_equal_bytes"], 6957)
        self.assertEqual(s["relocations_placed"], 208)
        self.assertEqual(s["raw_equal_gain_bytes"], 815)
        nc = s["negative_controls"]
        self.assertEqual(nc["shift_8_rejected"], 208)
        self.assertEqual(nc["jt_shift_4_rejected"], 4)
        self.assertEqual(nc["bitflip_rejected"], 58)
        self.assertEqual(nc["reversible_verified"], 58)

    def test_staged_byte_progress_and_post_merge_idempotency(self) -> None:
        registry_path = REPO_ROOT / "research" / "byte-windows.json"
        base_reg = _load_sharded_registry(REPO_ROOT, registry_path)
        _placed_bin, _comparison, _previous_doc, delta = rebuild.run_placement(
            REPO_ROOT, registry_path
        )

        staged = copy.deepcopy(base_reg)
        staged["evidence_sha256"].update(delta["evidence_sha256"])
        by_id = {w["id"]: w for w in delta["windows"]}
        replaced = 0
        for i, w in enumerate(staged["windows"]):
            if w["id"] in by_id:
                staged["windows"][i] = by_id[w["id"]]
                replaced += 1
        self.assertEqual(replaced, 58)

        comps = json.loads(
            (REPO_ROOT / "research" / "components.json").read_text(encoding="utf-8")
        )["components"]
        staged_dir = REPO_ROOT / "work" / "i3918"
        staged_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", dir=staged_dir, delete=True, encoding="utf-8"
        ) as tmp:
            json.dump(staged, tmp, indent=2)
            tmp.flush()
            staged_path = Path(tmp.name)
            rel_tmp = staged_path.relative_to(REPO_ROOT)

            # Verify full byte_progress.load_coverage on staged registry
            cov = bp.load_coverage(REPO_ROOT, str(rel_tmp), comps)
            evm_cov = cov["components"]["evm"]
            self.assertGreaterEqual(evm_cov["raw_equal_windows"], 25)

            # Verify post-merge idempotency: running rebuild on already-merged registry reproduces identically
            placed2, comp2, _prev2, _delta2 = rebuild.run_placement(REPO_ROOT, staged_path)
            self.assertEqual((PACKET_DIR / "placed.bin").read_bytes(), placed2)
            self.assertEqual(
                (PACKET_DIR / "comparison.json").read_bytes(),
                (json.dumps(comp2, indent=2) + "\n").encode("utf-8"),
            )


if __name__ == "__main__":
    unittest.main()

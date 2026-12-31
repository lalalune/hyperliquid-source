"""Clean-room verification tests for RE-007-i3920-dex-registry-hip3-subdeployer-wave3 (#3920).

Post-promotion safe: works identically before and after sharded registration
into research/byte-windows/fp-dex-registry.json.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET_DIR = ROOT / "research" / "work-items" / "RE-007-i3920-dex-registry-hip3-subdeployer-wave3"
VERIFY_PY = PACKET_DIR / "verify.py"
RECORDS_JSON = PACKET_DIR / "records.json"
BODIES_BIN = PACKET_DIR / "bodies.bin"
EXPECTED_NODE_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def _load_verifier():
    spec = importlib.util.spec_from_file_location("dex_hip3_w3_verify", VERIFY_PY)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _collect_ev(val, out: set[str]) -> None:
    if isinstance(val, str):
        p = val.split("#", 1)[0]
        if p:
            out.add(p)
    elif isinstance(val, dict):
        p = val.get("path")
        if isinstance(p, str) and p:
            out.add(p.split("#", 1)[0])
        for v in val.values():
            _collect_ev(v, out)
    elif isinstance(val, list):
        for item in val:
            _collect_ev(item, out)


def _overlaps_existing(start: int, end: int, spans: list[tuple[int, int]]) -> bool:
    for a, b in spans:
        if not (end <= a or start >= b):
            return True
    return False


class DexRegistryHip3SubDeployerWave3Tests(unittest.TestCase):
    def test_01_stored_evidence_and_negative_controls(self) -> None:
        mod = _load_verifier()
        res = mod.verify_stored(rebuild=False)
        self.assertEqual(res["window_count"], 9)
        self.assertEqual(res["total_bytes"], 4980)
        self.assertEqual(res["raw_equal_bytes"], 4375)
        self.assertEqual(res["total_relocations"], 153)
        self.assertEqual(len(res["negative_controls"]), 6)
        self.assertTrue(all(res["negative_controls"].values()))

    def test_02_deterministic_clean_room_rebuild_and_rust_tests(self) -> None:
        mod = _load_verifier()
        res = mod.verify_stored(rebuild=True)
        self.assertTrue(res["rebuild_verified"])
        self.assertEqual(res["window_count"], 9)
        self.assertEqual(res["total_bytes"], 4980)

    def test_03_post_promotion_safe_staged_registration(self) -> None:
        sys.path.insert(0, str(ROOT / "tools"))
        import byte_progress as bp

        summary = json.loads(RECORDS_JSON.read_text(encoding="utf-8"))
        self.assertEqual(summary["target_binary_sha256"], EXPECTED_NODE_SHA256)
        recs = summary["records"]
        self.assertEqual(len(recs), 9)

        full_reg = bp.load_registry(ROOT)
        all_windows = full_reg.get("windows", [])
        existing_ids = {w["id"] for w in all_windows}
        existing_by_span = {(int(w["start"]), int(w["end"])): w for w in all_windows}
        existing_spans = list(existing_by_span.keys())

        dex_windows = [w for w in all_windows if w.get("component") == "dex-registry"]
        needed_ev: set[str] = set()
        for w in dex_windows:
            _collect_ev(w.get("source"), needed_ev)
            _collect_ev(w.get("evidence"), needed_ev)
            _collect_ev(w.get("relocations"), needed_ev)
            _collect_ev(w.get("prior_candidate"), needed_ev)

        base_ev = {
            k: v for k, v in full_reg.get("evidence_sha256", {}).items() if k in needed_ev
        }
        base_scoped = dict(full_reg)
        base_scoped.pop("shards", None)
        base_scoped["windows"] = dex_windows
        base_scoped["evidence_sha256"] = base_ev

        net_new = []
        already_registered = []
        for idx, rec in enumerate(recs):
            wid = rec["id"]
            start, end = int(rec["start"]), int(rec["end"])
            if wid in existing_ids or (start, end) in existing_by_span:
                reg_w = existing_by_span.get((start, end))
                if reg_w is not None and reg_w.get("target_body_sha256"):
                    self.assertEqual(
                        reg_w["target_body_sha256"],
                        rec["target_body_sha256"],
                        f"Exact-span match {reg_w['id']} target_body_sha256 mismatch",
                    )
                already_registered.append(rec)
                continue
            self.assertFalse(
                _overlaps_existing(start, end, existing_spans),
                f"Window {wid} [0x{start:x}, 0x{end:x}) partially overlaps an existing window",
            )
            net_new.append({
                "id": wid,
                "label": rec["label"],
                "component": "dex-registry",
                "target": "node115",
                "start": start,
                "end": end,
                "target_body_sha256": rec["target_body_sha256"],
                "source": rec["source"],
                "source_kind": rec["source_kind"],
                "boundary_basis": rec["boundary_basis"],
                "evidence": rec["evidence"],
                "relocations": {
                    "path": "research/work-items/RE-007-i3920-dex-registry-hip3-subdeployer-wave3/records.json",
                    "pointer": ["records", idx, "relocations"],
                },
            })

        self.assertEqual(len(net_new) + len(already_registered), 9)

        comp_doc = json.loads((ROOT / "research" / "components.json").read_text(encoding="utf-8"))
        comps = comp_doc["components"]
        stage_dir = ROOT / "work"
        stage_dir.mkdir(parents=True, exist_ok=True)

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", dir=stage_dir, delete=True, encoding="utf-8"
        ) as tf_base:
            json.dump(base_scoped, tf_base, sort_keys=True)
            tf_base.flush()
            base_cov = bp.load_coverage(ROOT, str(Path(tf_base.name).relative_to(ROOT)), comps)
        base_dex = base_cov["components"]["dex-registry"]

        if not net_new:
            self.assertEqual(len(already_registered), 9)
            self.assertGreaterEqual(base_dex["bytes"], 1578)
            return

        staged = json.loads(json.dumps(base_scoped, sort_keys=True))
        staged["evidence_sha256"][
            "research/work-items/RE-007-i3920-dex-registry-hip3-subdeployer-wave3/records.json"
        ] = _sha256_file(RECORDS_JSON)
        staged["evidence_sha256"][
            "research/work-items/RE-007-i3920-dex-registry-hip3-subdeployer-wave3/bodies.bin"
        ] = _sha256_file(BODIES_BIN)
        staged["windows"].extend(net_new)

        new_bytes = sum(int(w["end"]) - int(w["start"]) for w in net_new)
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", dir=stage_dir, delete=True, encoding="utf-8"
        ) as tf:
            json.dump(staged, tf, sort_keys=True)
            tf.flush()
            cov = bp.load_coverage(ROOT, str(Path(tf.name).relative_to(ROOT)), comps)
            dex_cov = cov["components"]["dex-registry"]
            self.assertEqual(dex_cov["windows"], base_dex["windows"] + len(net_new))
            self.assertEqual(dex_cov["bytes"], base_dex["bytes"] + new_bytes)
            self.assertEqual(
                dex_cov["relocation_qualified_windows"],
                base_dex["relocation_qualified_windows"] + len(net_new),
            )


if __name__ == "__main__":
    unittest.main()

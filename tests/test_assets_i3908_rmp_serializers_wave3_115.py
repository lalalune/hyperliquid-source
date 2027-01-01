"""Clean-room verification tests for RE-004-i3908-assets-rmp-serializers-wave3 (#3908).

Post-promotion safe: works identically before and after sharded registration
into research/byte-windows/fp-assets.json.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from registered_owner import owner  # noqa: E402
from window_coverage import unqualified  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
PACKET_DIR = ROOT / "research" / "work-items" / "RE-004-i3908-assets-rmp-serializers-wave3"
VERIFY_PY = PACKET_DIR / "verify.py"
RECORDS_JSON = PACKET_DIR / "records.json"
BODIES_BIN = PACKET_DIR / "bodies.bin"
EXPECTED_NODE_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def _load_verifier():
    spec = importlib.util.spec_from_file_location("assets_rmp_w3_verify", VERIFY_PY)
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


class AssetsRmpSerializersWave3Tests(unittest.TestCase):
    def test_01_stored_evidence_and_negative_controls(self) -> None:
        mod = _load_verifier()
        res = mod.verify_stored(rebuild=False)
        self.assertEqual(res["window_count"], 22)
        self.assertEqual(res["total_bytes"], 11781)
        self.assertEqual(res["raw_equal_bytes"], 10666)
        self.assertEqual(res["total_relocations"], 299)
        self.assertEqual(len(res["negative_controls"]), 6)
        self.assertTrue(all(res["negative_controls"].values()))

    def test_02_deterministic_clean_room_rebuild_and_rust_tests(self) -> None:
        mod = _load_verifier()
        res = mod.verify_stored(rebuild=True)
        self.assertTrue(res["rebuild_verified"])
        self.assertEqual(res["window_count"], 22)
        self.assertEqual(res["total_bytes"], 11781)

    def test_03_post_promotion_safe_staged_registration(self) -> None:
        sys.path.insert(0, str(ROOT / "tools"))
        import byte_progress as bp

        summary = json.loads(RECORDS_JSON.read_text(encoding="utf-8"))
        self.assertEqual(summary["target_binary_sha256"], EXPECTED_NODE_SHA256)
        recs = summary["records"]
        self.assertEqual(len(recs), 22)

        full_reg = bp.load_registry(ROOT)
        all_windows = full_reg.get("windows", [])
        existing_ids = {w["id"] for w in all_windows}
        existing_spans = [(int(w["start"]), int(w["end"])) for w in all_windows]

        assets_windows = [w for w in all_windows if w.get("component") == "assets"]
        needed_ev: set[str] = set()
        for w in assets_windows:
            _collect_ev(w.get("source"), needed_ev)
            _collect_ev(w.get("evidence"), needed_ev)
            _collect_ev(w.get("relocations"), needed_ev)
            _collect_ev(w.get("prior_candidate"), needed_ev)

        base_ev = {
            k: v for k, v in full_reg.get("evidence_sha256", {}).items() if k in needed_ev
        }
        base_scoped = dict(full_reg)
        base_scoped.pop("shards", None)
        base_scoped["windows"] = assets_windows
        base_scoped["evidence_sha256"] = base_ev

        retired_path = ROOT / "research/work-items/RE-004-node115-rule-h-retire/retired.json"
        retired_ids = {r["id"] for r in json.loads(retired_path.read_text(encoding="utf-8"))["retired"]}
        net_new = []
        net_new_bytes = 0
        for idx, rec in enumerate(recs):
            wid = rec["id"]
            start, end = int(rec["start"]), int(rec["end"])
            if wid in existing_ids or wid in retired_ids:
                continue
            self.assertFalse(
                _overlaps_existing(start, end, existing_spans),
                f"Window {wid} [0x{start:x}, 0x{end:x}) overlaps an existing window",
            )
            net_new.append({
                "id": wid,
                "label": rec["label"],
                "component": "assets",
                "target": "node115",
                "start": start,
                "end": end,
                "target_body_sha256": rec["target_body_sha256"],
                "source": rec["source"],
                "source_kind": rec["source_kind"],
                "boundary_basis": rec["boundary_basis"],
                "evidence": rec["evidence"],
                "relocations": {
                    "path": "research/work-items/RE-004-i3908-assets-rmp-serializers-wave3/records.json",
                    "pointer": ["records", idx, "relocations"],
                },
            })
            net_new_bytes += end - start

        self.assertIn(len(net_new), (0, 22))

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
        base_assets = base_cov["components"]["assets"]

        if not net_new:
            self.assertGreaterEqual(base_assets["bytes"], 11781)
            # Assets also holds other packets' recorded near misses, and some of these
            # functions moved to another packet or component. Each must still have one
            # owner over the same extent and target body, and that owner is qualified.
            node = [w for w in all_windows if w["target"] == "node115"]
            owners = [owner(node, int(r["start"]), int(r["end"]), r["target_body_sha256"]) for r in recs]
            self.assertEqual(unqualified(ROOT, full_reg, owners), [])
            return

        staged = json.loads(json.dumps(base_scoped, sort_keys=True))
        staged["evidence_sha256"][
            "research/work-items/RE-004-i3908-assets-rmp-serializers-wave3/records.json"
        ] = _sha256_file(RECORDS_JSON)
        staged["evidence_sha256"][
            "research/work-items/RE-004-i3908-assets-rmp-serializers-wave3/bodies.bin"
        ] = _sha256_file(BODIES_BIN)
        staged["windows"].extend(net_new)

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", dir=stage_dir, delete=True, encoding="utf-8"
        ) as tf:
            json.dump(staged, tf, sort_keys=True)
            tf.flush()
            cov = bp.load_coverage(ROOT, str(Path(tf.name).relative_to(ROOT)), comps)
            assets_cov = cov["components"]["assets"]
            self.assertEqual(assets_cov["windows"], base_assets["windows"] + 22)
            self.assertEqual(assets_cov["bytes"], base_assets["bytes"] + 11781)
            self.assertEqual(assets_cov["relocation_qualified_windows"],
                             base_assets["relocation_qualified_windows"] + 22)


if __name__ == "__main__":
    unittest.main()

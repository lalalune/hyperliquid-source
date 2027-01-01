"""Clean-room verification tests for RE-001-i3925-vaults-rmp-serializers-wave1 (#3925).

Post-promotion safe: works identically before and after sharded registration
into research/byte-windows/fp-vaults.json.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import platform
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET_DIR = ROOT / "research" / "work-items" / "RE-001-i3925-vaults-rmp-serializers-wave1"
VERIFY_PY = PACKET_DIR / "verify.py"
RECORDS_JSON = PACKET_DIR / "records.json"
BODIES_BIN = PACKET_DIR / "bodies.bin"
EXPECTED_NODE_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def _load_verifier():
    spec = importlib.util.spec_from_file_location("vaults_rmp_w1_verify", VERIFY_PY)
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


class VaultsRmpSerializersWave1Tests(unittest.TestCase):
    def test_01_stored_evidence_and_negative_controls(self) -> None:
        mod = _load_verifier()
        res = mod.verify_stored(rebuild=False)
        self.assertEqual(res["window_count"], 11)
        self.assertEqual(res["total_bytes"], 5810)
        self.assertEqual(res["raw_equal_bytes"], 5204)
        self.assertEqual(res["total_relocations"], 165)
        self.assertEqual(len(res["negative_controls"]), 6)
        self.assertTrue(all(res["negative_controls"].values()))

    def test_02_deterministic_clean_room_rebuild_and_rust_tests(self) -> None:
        mod = _load_verifier()
        res = mod.verify_stored(rebuild=True)
        self.assertTrue(res["rebuild_verified"])
        self.assertEqual(res["window_count"], 11)
        self.assertEqual(res["total_bytes"], 5810)

    def test_03_post_promotion_safe_staged_registration(self) -> None:
        sys.path.insert(0, str(ROOT / "tools"))
        import byte_progress as bp

        summary = json.loads(RECORDS_JSON.read_text(encoding="utf-8"))
        self.assertEqual(summary["target_binary_sha256"], EXPECTED_NODE_SHA256)
        recs = summary["records"]
        self.assertEqual(len(recs), 11)

        full_reg = bp.load_registry(ROOT)
        all_windows = full_reg.get("windows", [])
        existing_ids = {w["id"] for w in all_windows}
        existing_spans = [(int(w["start"]), int(w["end"])) for w in all_windows]

        vaults_windows = [w for w in all_windows if w.get("component") == "vaults"]
        needed_ev: set[str] = set()
        for w in vaults_windows:
            _collect_ev(w.get("source"), needed_ev)
            _collect_ev(w.get("evidence"), needed_ev)
            _collect_ev(w.get("relocations"), needed_ev)
            _collect_ev(w.get("prior_candidate"), needed_ev)

        base_ev = {
            k: v for k, v in full_reg.get("evidence_sha256", {}).items() if k in needed_ev
        }
        base_scoped = dict(full_reg)
        base_scoped.pop("shards", None)
        base_scoped["windows"] = vaults_windows
        base_scoped["evidence_sha256"] = base_ev

        net_new = []
        net_new_bytes = 0
        for idx, rec in enumerate(recs):
            wid = rec["id"]
            start, end = int(rec["start"]), int(rec["end"])
            if wid in existing_ids:
                continue
            if (start, end) in existing_spans:
                # Same FDE already registered by another packet (0x46d80d0 by RE-005-i3912, action-wire).
                continue
            self.assertFalse(
                _overlaps_existing(start, end, existing_spans),
                f"Window {wid} [0x{start:x}, 0x{end:x}) overlaps an existing window",
            )
            net_new.append({
                "id": wid,
                "label": rec["label"],
                "component": "vaults",
                "target": "node115",
                "start": start,
                "end": end,
                "target_body_sha256": rec["target_body_sha256"],
                "source": rec["source"],
                "source_kind": rec["source_kind"],
                "boundary_basis": rec["boundary_basis"],
                "evidence": rec["evidence"],
                "relocations": {
                    "path": "research/work-items/RE-001-i3925-vaults-rmp-serializers-wave1/records.json",
                    "pointer": ["records", idx, "relocations"],
                },
            })
            net_new_bytes += end - start

        self.assertIn(len(net_new), (0, 11))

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
        base_vaults = base_cov["components"]["vaults"]

        if not net_new:
            self.assertGreaterEqual(base_vaults["bytes"], 5810)
            self.assertEqual(
                base_vaults["relocation_qualified_windows"], base_vaults["windows"]
            )
            return

        staged = json.loads(json.dumps(base_scoped, sort_keys=True))
        staged["evidence_sha256"][
            "research/work-items/RE-001-i3925-vaults-rmp-serializers-wave1/records.json"
        ] = _sha256_file(RECORDS_JSON)
        staged["evidence_sha256"][
            "research/work-items/RE-001-i3925-vaults-rmp-serializers-wave1/bodies.bin"
        ] = _sha256_file(BODIES_BIN)
        staged["windows"].extend(net_new)

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", dir=stage_dir, delete=True, encoding="utf-8"
        ) as tf:
            json.dump(staged, tf, sort_keys=True)
            tf.flush()
            cov = bp.load_coverage(ROOT, str(Path(tf.name).relative_to(ROOT)), comps)
            vaults_cov = cov["components"]["vaults"]
            self.assertEqual(vaults_cov["windows"], base_vaults["windows"] + 11)
            self.assertEqual(vaults_cov["bytes"], base_vaults["bytes"] + 5810)
            self.assertEqual(
                vaults_cov["relocation_qualified_windows"], vaults_cov["windows"]
            )

    def test_04_rebuild_names_linux_target_off_linux_host(self) -> None:
        orig_platform, orig_machine = sys.platform, platform.machine
        sys.platform = "darwin"
        platform.machine = lambda: "arm64"
        try:
            mod = _load_verifier()
        finally:
            sys.platform, platform.machine = orig_platform, orig_machine
        self.assertEqual(mod.CROSS_FLAGS, ["--target=x86_64-unknown-linux-gnu"])
        host = _load_verifier()
        expected = [] if (sys.platform, platform.machine()) == ("linux", "x86_64") else ["--target=x86_64-unknown-linux-gnu"]
        self.assertEqual(host.CROSS_FLAGS, expected)


if __name__ == "__main__":
    unittest.main()

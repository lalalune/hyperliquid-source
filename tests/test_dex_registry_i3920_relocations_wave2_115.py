"""Verification and negative controls for RE-001-i3920-dex-registry-relocations-wave2 (Issue #3920)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3920-dex-registry-relocations-wave2"
PACKET_REL = "research/work-items/RE-001-i3920-dex-registry-relocations-wave2"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402


def _load_rebuilder():
    spec = importlib.util.spec_from_file_location("dex_registry_i3920_reloc_wave2", PACKET / "rebuild.py")
    if spec is None or spec.loader is None:
        raise RuntimeError("Failed to load rebuild.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _same_extent_candidates(registry):
    """dex-registry windows that are labelled unmatched same-extent candidates: these are not relocation-qualified by design."""
    return sum(
        1
        for w in registry["windows"]
        if w.get("target") == "node115"
        and w.get("component") == "dex-registry"
        and "unmatched same-extent candidate" in w.get("label", "")
    )


class DexRegistryI3920RelocationsWave2Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_rebuilder()
        cls.doc = json.loads((PACKET / "comparison.json").read_text(encoding="utf-8"))
        cls.placed = (PACKET / "placed.bin").read_bytes()
        cls.rejected = (PACKET / "rejected.bin").read_bytes()

    def test_manifest_sha256_integrity(self) -> None:
        manifest = PACKET / "MANIFEST.sha256"
        lines = [ln.strip() for ln in manifest.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual({ln.split(None, 1)[1].strip().lstrip("*") for ln in lines}, {'README.md', 'comparison.json', 'inputs.json', 'offline.log', 'placed.bin', 'rebuild.py', 'rejected.bin'})
        for line in lines:
            want, rel = line.split("  ", 1)
            actual = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, want, f"MANIFEST mismatch for {rel}")

    def test_deterministic_zero_peeking_rebuild_and_controls(self) -> None:
        placed, rejected, doc = self.mod.run_rebuild(ROOT, write=False, self_test=True)
        self.assertEqual(placed, self.placed)
        self.assertEqual(rejected, self.rejected)
        self.assertEqual(doc, self.doc)
        s = doc["summary"]
        self.assertEqual(s["upgraded_windows"], 48)
        self.assertEqual(s["upgraded_bytes"], 42110)
        self.assertEqual(s["placed_relocations"], 336)
        self.assertEqual(s["rejected_relocations"], 0)
        self.assertEqual(s["raw_equal_bytes_gain"], 1223)
        self.assertEqual(s["newly_raw_equal_windows"], 7)

    def test_disjoint_from_prior_waves_and_staged_coverage(self) -> None:
        prior_ids = set()
        for pkt in ['RE-001-i3920-dex-registry-relocations', 'RE-001-i3920-dex-registry-serialize-relocations']:
            pdir = ROOT / "research/work-items" / pkt
            if not pdir.exists():
                continue
            for fp in pdir.glob("*.json"):
                try:
                    d = json.loads(fp.read_text(encoding="utf-8"))
                except Exception:
                    continue
                if isinstance(d, dict):
                    for k in ("windows", "records", "targets", "placed", "upgraded"):
                        v = d.get(k)
                        if isinstance(v, list):
                            for item in v:
                                if isinstance(item, dict) and "id" in item:
                                    prior_ids.add(item["id"])
        rec_by_id = {r["id"]: r for r in self.doc["records"]}
        self.assertEqual(set(rec_by_id) & prior_ids, set())

        comps = json.loads((ROOT / "research/components.json").read_text(encoding="utf-8"))["components"]
        reg = bp.load_registry(ROOT, "research/byte-windows.json")
        # Deduplicate component slice in case upstream shards carry transient overlap
        seen_spans = set()
        comp_windows = []
        for w in reg["windows"]:
            if w.get("component") != "dex-registry":
                continue
            sp = (w["start"], w["end"])
            if sp in seen_spans:
                continue
            seen_spans.add(sp)
            comp_windows.append(w)

        pinned = reg["evidence_sha256"]
        base_ev = {}
        def _collect_ev(obj):
            if isinstance(obj, str) and obj in pinned:
                base_ev[obj] = pinned[obj]
            elif isinstance(obj, dict):
                for v in obj.values():
                    _collect_ev(v)
            elif isinstance(obj, list):
                for v in obj:
                    _collect_ev(v)
        for w in comp_windows:
            _collect_ev(w)

        staged = dict(reg)
        staged.pop("shards", None)
        staged["evidence_sha256"] = dict(base_ev)
        staged["evidence_sha256"][f"{PACKET_REL}/placed.bin"] = hashlib.sha256(self.placed).hexdigest()
        staged["evidence_sha256"][f"{PACKET_REL}/comparison.json"] = hashlib.sha256(
            (PACKET / "comparison.json").read_bytes()
        ).hexdigest()

        idx_by_id = {r["id"]: i for i, r in enumerate(self.doc["records"])}
        new_windows = []
        upgraded_count = 0
        for w in comp_windows:
            w2 = json.loads(json.dumps(w))
            if w2["id"] in rec_by_id:
                rec = rec_by_id[w2["id"]]
                w2["source"] = {
                    "path": f"{PACKET_REL}/placed.bin",
                    "encoding": "binary",
                    "offset": rec["source_offset"],
                    "body_sha256": rec["source_body_sha256"],
                }
                if rec["relocations"]:
                    w2["relocations"] = {
                        "path": f"{PACKET_REL}/comparison.json",
                        "pointer": ["records", idx_by_id[w2["id"]], "relocations"],
                    }
                else:
                    w2["relocations"] = None
                upgraded_count += 1
            new_windows.append(w2)
        staged["windows"] = new_windows
        self.assertEqual(upgraded_count, len(rec_by_id))

        stage_dir = ROOT / "work/s6-reloc"
        stage_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", dir=stage_dir, delete=True, encoding="utf-8"
        ) as tf:
            json.dump(staged, tf)
            tf.flush()
            cov = bp.load_coverage(ROOT, str(Path(tf.name).relative_to(ROOT)), comps)
            c = cov["components"]["dex-registry"]
            self.assertEqual(c["windows"] - c["relocation_qualified_windows"], _same_extent_candidates(staged))
            self.assertGreaterEqual(c["raw_equal_windows"], 7)


if __name__ == "__main__":
    unittest.main()

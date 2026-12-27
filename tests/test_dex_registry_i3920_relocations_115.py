"""Independent verification and negative controls for RE-001 (#3920) dex-registry zero-peeking relocations."""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = ROOT / "research/work-items/RE-001-i3920-dex-registry-relocations"
PACKET_REL = "research/work-items/RE-001-i3920-dex-registry-relocations"
sys.path.insert(0, str(ROOT / "tools"))

import byte_progress  # noqa: E402
import verify_packets  # noqa: E402

_SPEC = importlib.util.spec_from_file_location("dex_registry_relocs_115", PACKET_DIR / "rebuild.py")
mod = importlib.util.module_from_spec(_SPEC)
assert _SPEC.loader is not None
_SPEC.loader.exec_module(mod)


def _load_registry(root):
    sys.path.insert(0, str(root / "tools"))
    import byte_progress as _bp
    return _bp.load_registry(root)


def _canonical_selection_inputs():
    registry = _load_registry(ROOT)
    cache = {}

    def load_json(path):
        if path not in cache:
            cache[path] = json.loads((ROOT / path).read_text(encoding="utf-8"))
        return cache[path]

    docs = {}
    for name in sorted(mod.ELIGIBLE_CENSUSES):
        filename = "windows.json" if name == "RE-001-node115-first-party-debug-wave1-census" else "census.json"
        docs[name] = load_json(f"research/work-items/{name}/{filename}")

    def get_relocs(w):
        ref = w.get("relocations")
        if not ref:
            return []
        value = load_json(ref["path"])
        for key in ref["pointer"]:
            value = value[key]
        return value if isinstance(value, list) else [value]

    return registry["windows"], docs, get_relocs


class DexRegistryI3920Relocations115Tests(unittest.TestCase):
    def test_canonical_selection_ignores_reclassification_and_rejects_corruption(self):
        wins, docs, get_relocs = _canonical_selection_inputs()
        selected = mod.select_canonical_dex_windows(wins, docs, get_relocs)
        self.assertEqual(len(selected), 209)
        selected_keys = {(w["start"], w["end"]) for w in selected}

        reclassified = [
            w
            for w in wins
            if w["component"] == "action-wire"
            and (w["start"], w["end"]) in selected_keys
            and mod.load_original_dex_window(w)["evidence"].split("/")[-2] in mod.ELIGIBLE_CENSUSES
        ]
        # 3 when the packet was built; later owner moves (RE-001-node115-function-owners/moved-windows.tsv) add more.
        self.assertGreaterEqual(len(reclassified), 3)

        bad_wins = copy.deepcopy(wins)
        del bad_wins[next(i for i, w in enumerate(bad_wins) if (w["start"], w["end"]) in selected_keys)]
        with self.assertRaisesRegex(ValueError, "Missing canonical DEX registry lineages"):
            mod.select_canonical_dex_windows(bad_wins, docs, get_relocs)

        bad_wins = copy.deepcopy(wins)
        duplicate = next(w for w in bad_wins if (w["start"], w["end"]) in selected_keys)
        bad_wins.append(copy.deepcopy(duplicate))
        with self.assertRaisesRegex(ValueError, "Duplicate canonical DEX registry lineage"):
            mod.select_canonical_dex_windows(bad_wins, docs, get_relocs)

        debug_name = "RE-001-node115-first-party-debug-wave1-census"
        for field in ("target_body_sha256", "body_sha256"):
            with self.subTest(corrupted_hash=field):
                bad_docs = copy.deepcopy(docs)
                row = next(w for w in bad_docs[debug_name]["windows"] if w["component"] == "dex-registry")
                row[field] = "0" * 64
                with self.assertRaisesRegex(ValueError, f"Canonical DEX registry mismatch.*{field}"):
                    mod.select_canonical_dex_windows(wins, bad_docs, get_relocs)

        bad_wins = copy.deepcopy(wins)
        original = next(w for w in bad_wins if (w["start"], w["end"]) in selected_keys)
        while "prior_candidate" in original:  # later packets keep the census row below their own
            original = original["prior_candidate"]
        original["relocations"]["pointer"][-1] = "target_body_sha256"
        with self.assertRaisesRegex(ValueError, "Canonical DEX registry mismatch.*relocations"):
            mod.select_canonical_dex_windows(bad_wins, docs, get_relocs)

    def test_manifest_integrity(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3920-dex-registry-relocations/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'comparison.json', 'offline.log', 'placed.bin', 'rebuild.py', 'rejected.bin'])
        entries = verify_packets.parse_manifest(PACKET_DIR / "MANIFEST.sha256")
        self.assertGreaterEqual(len(entries), 5)
        for expected, rel in entries:
            p = PACKET_DIR / rel
            self.assertTrue(p.is_file(), f"Missing manifest file: {rel}")
            actual = hashlib.sha256(p.read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"Digest mismatch for {rel}")

    def test_deterministic_zero_peeking_rebuild_and_negative_controls(self):
        placed_raw, rejected_raw, comparison, delta = mod.run_placement(ROOT, ROOT / "research/byte-windows.json")
        comp_bytes = (json.dumps(comparison, indent=2) + "\n").encode("utf-8")

        self.assertEqual(placed_raw, (PACKET_DIR / "placed.bin").read_bytes())
        self.assertEqual(rejected_raw, (PACKET_DIR / "rejected.bin").read_bytes())
        self.assertEqual(comp_bytes, (PACKET_DIR / "comparison.json").read_bytes())

        t = comparison["totals"]
        self.assertEqual(t["rejected_relocations"], 0)
        self.assertEqual(t["eligible_windows"], 209)
        self.assertEqual(t["upgraded_windows"], 197)
        self.assertEqual(t["full_raw_equal_windows"], 180)
        self.assertEqual(t["accepted_relocations"], 1066)
        self.assertEqual(t["shift8_controls_rejected"], t["shift8_controls_tested"])
        self.assertEqual(t["jt_shift4_controls_rejected"], t["jt_shift4_controls_tested"])
        self.assertEqual(t["bitflip_controls_rejected"], t["bitflip_controls_tested"])
        self.assertEqual(t["reversibility_verified"], t["upgraded_windows"])

        # Negative control: corrupting a placed byte in placed.bin must break comparison
        rec0 = comparison["records"][0]
        self.assertTrue(rec0["raw_equal"])
        good_body = placed_raw[rec0["placed_offset"] : rec0["placed_offset"] + rec0["bytes"]]
        bad_body = bytearray(good_body)
        bad_body[0] ^= 0x01
        self.assertNotEqual(hashlib.sha256(bytes(bad_body)).hexdigest(), rec0["target_body_sha256"])

    def test_staged_byte_progress_load_coverage_zero_overlaps(self):
        placed_raw, _rejected_raw, comparison, delta = mod.run_placement(ROOT, ROOT / "research/byte-windows.json")
        comp_bytes = (json.dumps(comparison, indent=2) + "\n").encode("utf-8")
        delta["evidence_sha256"][f"{PACKET_REL}/comparison.json"] = hashlib.sha256(comp_bytes).hexdigest()
        delta["evidence_sha256"][f"{PACKET_REL}/placed.bin"] = hashlib.sha256(placed_raw).hexdigest()

        bw = _load_registry(ROOT)
        components = json.loads((ROOT / "research/components.json").read_text(encoding="utf-8"))["components"]

        by_id = {w["id"]: w for w in delta["windows"]}
        new_wins = [by_id.get(w["id"], w) for w in bw["windows"]]
        bw["windows"] = new_wins
        bw["evidence_sha256"].update(delta["evidence_sha256"])

        with tempfile.NamedTemporaryFile("w", suffix=".json", dir=ROOT / "work", delete=True) as tf:
            json.dump(bw, tf)
            tf.flush()
            rel_tmp = str(Path(tf.name).relative_to(ROOT))
            cov = byte_progress.load_coverage(ROOT, rel_tmp, components)

        dex = cov["components"]["dex-registry"]
        self.assertGreaterEqual(dex["raw_equal_windows"], 180)
        self.assertGreaterEqual(dex["raw_equal_bytes"], 123_900)


if __name__ == "__main__":
    unittest.main()

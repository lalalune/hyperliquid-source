"""Pure-stdlib verification tests for research/work-items/RE-010-node115-agy-action-wire-relocation-fields."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-010-node115-agy-action-wire-relocation-fields"
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import byte_progress  # noqa: E402
import replaced_rows  # noqa: E402


class AgyActionWireRelocationFields115Tests(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-node115-agy-action-wire-relocation-fields/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'placed.bin', 'pre_promotion.json', 'prior_exact_copy_inputs.json', 'records.json', 'verify.py'])
        lines = [l.strip() for l in (PKT / "MANIFEST.sha256").read_text().splitlines() if l.strip()]
        self.assertGreaterEqual(len(lines), 6)
        for line in lines:
            digest, rel = line.split("  ", 1)
            actual = hashlib.sha256((PKT / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, digest, f"MANIFEST mismatch for {rel}")

    def test_verify_self_test(self) -> None:
        r = subprocess.run(
            [sys.executable, "-B", str(PKT / "verify.py"), "--self-test"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("SELF-TEST PASS:", r.stdout)
        self.assertIn("8/8 controls rejected", r.stdout)

    def test_registry_subset_promoted_raw_equal_with_prior_candidate(self) -> None:
        recs = json.loads((PKT / "records.json").read_text())["records"]
        rec_by_id = {r["id"]: r for r in recs}
        idx = json.loads((ROOT / "research/byte-windows.json").read_text())
        ev_pins = idx["evidence_sha256"]
        self.assertIn("research/work-items/RE-010-node115-agy-action-wire-relocation-fields/records.json", ev_pins)
        self.assertIn("research/work-items/RE-010-node115-agy-action-wire-relocation-fields/placed.bin", ev_pins)
        self.assertEqual(
            ev_pins["research/work-items/RE-010-node115-agy-action-wire-relocation-fields/records.json"],
            hashlib.sha256((PKT / "records.json").read_bytes()).hexdigest(),
        )
        self.assertEqual(
            ev_pins["research/work-items/RE-010-node115-agy-action-wire-relocation-fields/placed.bin"],
            hashlib.sha256((PKT / "placed.bin").read_bytes()).hexdigest(),
        )

        found = {}
        for w in idx.get("windows", []):
            if w["id"] in rec_by_id:
                found[w["id"]] = w
        for sp in idx.get("shards", []):
            sp_rel = sp["path"] if isinstance(sp, dict) else sp
            sd = json.loads((ROOT / sp_rel).read_text())
            for w in sd.get("windows", []):
                if w["id"] in rec_by_id:
                    found[w["id"]] = w

        self.assertEqual(len(found), len(rec_by_id))
        # rows that a later packet replaced: the row of this packet is kept in the chain of prior candidates
        layers = replaced_rows.placed_rows(ROOT, [found[k] for k in rec_by_id], PKT.name)
        for w in layers:  # a key that the stored row does not have was taken over from the row above it
            stored = found[w["id"]]
            while stored["source"]["path"] != w["source"]["path"]:
                stored = stored["prior_candidate"]
            self.assertNotIn("relocations", stored)
            w.pop("relocations", None)
        found = dict(zip(rec_by_id, layers))
        placed = (PKT / "placed.bin").read_bytes()
        for wid, rec in rec_by_id.items():
            w = found[wid]
            self.assertEqual(w["component"], "action-wire")
            self.assertEqual(w["start"], rec["start"])
            self.assertEqual(w["end"], rec["end"])
            self.assertIsNone(w.get("relocations"))
            self.assertIn("prior_candidate", w)
            self.assertEqual(
                w["source"]["path"],
                "research/work-items/RE-010-node115-agy-action-wire-relocation-fields/placed.bin",
            )
            self.assertEqual(w["source"]["offset"], rec["placed_offset"])
            self.assertEqual(w["source"]["length"], rec["size"])
            body = placed[rec["placed_offset"]:rec["placed_offset"] + rec["size"]]
            self.assertEqual(hashlib.sha256(body).hexdigest(), w["target_body_sha256"])

    def test_byte_progress_load_coverage_raw_equal(self) -> None:
        recs = json.loads((PKT / "records.json").read_text())["records"]
        rec_ids = {r["id"] for r in recs}
        idx = json.loads((ROOT / "research/byte-windows.json").read_text())
        subset_windows = []
        for w in idx.get("windows", []):
            if w["id"] in rec_ids:
                subset_windows.append(w)
        for sp in idx.get("shards", []):
            sp_rel = sp["path"] if isinstance(sp, dict) else sp
            sd = json.loads((ROOT / sp_rel).read_text())
            for w in sd.get("windows", []):
                if w["id"] in rec_ids:
                    subset_windows.append(w)
        self.assertEqual(len(subset_windows), len(rec_ids))

        needed_ev = set()
        def _collect(obj):
            if isinstance(obj, dict):
                if "source" in obj and isinstance(obj["source"], dict) and "path" in obj["source"]:
                    needed_ev.add(obj["source"]["path"])
                ev = obj.get("evidence")
                if isinstance(ev, str):
                    needed_ev.add(ev)
                elif isinstance(ev, list):
                    for e in ev:
                        if isinstance(e, str):
                            needed_ev.add(e)
                if "prior_candidate" in obj:
                    _collect(obj["prior_candidate"])
        for w in subset_windows:
            _collect(w)
        ev_pins = {k: idx["evidence_sha256"][k] for k in needed_ev if k in idx["evidence_sha256"]}
        subset_doc = {k: v for k, v in idx.items() if k not in ("windows", "shards", "evidence_sha256")}
        subset_doc["evidence_sha256"] = ev_pins
        subset_doc["windows"] = subset_windows
        components = json.loads((ROOT / "research/catalogue/components.json").read_text())["components"]
        (ROOT / "work").mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as td:
            sub_path = Path(td) / "subset-byte-windows.json"
            sub_path.write_text(json.dumps(subset_doc))
            cov = byte_progress.load_coverage(ROOT, sub_path, components)
        matched = [w for w in cov["windows"] if w["id"] in rec_ids]
        self.assertEqual(len(matched), len(rec_ids))
        total_raw = 0
        for w in matched:
            self.assertTrue(w["raw_equal"], f"{w['id']} not raw_equal")
            self.assertEqual(w["relocation_bytes"], 0, f"{w['id']} has nonzero relocation_bytes")
            total_raw += w["bytes"]
        self.assertEqual(total_raw, 557687)
        self.assertEqual(cov["components"]["action-wire"]["raw_equal_bytes"], 557687)


if __name__ == "__main__":
    unittest.main()

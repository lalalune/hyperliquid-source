"""Subset-scoped verification tests for RE-001-node115-agy-vaults-relocation-fields."""
import csv
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-001-node115-agy-vaults-relocation-fields"
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests"))
import byte_progress  # noqa: E402
sys.path.append(str(ROOT / "research/work-items/RE-001-node115-function-owners"))
from moved import TABLE, _restore  # noqa: E402

from replaced_rows import ReplacedRows  # noqa: E402


class VaultsRelocationFieldsTest(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        lines = [l.strip() for l in (PKT / "MANIFEST.sha256").read_text(encoding='utf-8').splitlines() if l.strip()]
        self.assertGreaterEqual(len(lines), 6)
        for line in lines:
            expected, fname = line.split("  ", 1)
            actual = hashlib.sha256((PKT / fname).read_bytes()).hexdigest()
            self.assertEqual(actual, expected, fname)

    def test_verify_self_test_pure_stdlib(self) -> None:
        code = (
            "import sys, runpy;"
            "sys.modules['elftools']=None; sys.modules['capstone']=None; sys.modules['numpy']=None;"
            "sys.argv=['verify.py', '--self-test'];"
            f"runpy.run_path({str(PKT / 'verify.py')!r}, run_name='__main__')"
        )
        r = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertIn("SELF-TEST PASS: 83 windows (137728/137728 B raw-equal, 2425 relocations audited, 8/8 controls rejected)", r.stdout)

    def test_promoted_windows_registered_raw_equal_with_prior_candidate(self) -> None:
        doc = json.loads((PKT / "records.json").read_text(encoding='utf-8'))
        recs = doc["records"]
        self.assertEqual(len(recs), 83)
        by_shard = {}
        for r in recs:
            by_shard.setdefault(r["shard"], {})[r["id"]] = r

        chain = ReplacedRows(ROOT, json.loads((ROOT / "research/byte-windows.json").read_text(encoding='utf-8')))
        # Restore just the moves out of vaults. Rolling back the entire
        # ledger also undoes five assignments made before this packet.
        ids = {r["id"] for r in recs}
        moves = {}
        with TABLE.open() as f:
            for row in csv.DictReader(f, delimiter="\t"):
                if row["window_id"] in ids and row["old_component"] == "vaults":
                    self.assertNotIn(row["window_id"], moves)
                    moves[row["window_id"]] = [row]
        self.assertEqual(len(moves), 13)  # 3 action/bridge, 3 exchange, 7 library
        for shard_rel, wanted in by_shard.items():
            data = json.loads((ROOT / shard_rel).read_text(encoding='utf-8'))
            ws = data["windows"] if isinstance(data, dict) else data
            found = {w["id"]: w for w in _restore(ws, moves) if w.get("id") in wanted}
            self.assertEqual(set(found), set(wanted), shard_rel)
            for wid, r in wanted.items():
                # A row that a later packet compiled again keeps this packet's row; the later body must pass the comparison itself.
                w = chain.pinned(found[wid], lambda row: row["source"]["path"] == "research/work-items/RE-001-node115-agy-vaults-relocation-fields/placed.bin")
                self.assertEqual(w["component"], "vaults")
                self.assertNotIn("dependency", w)
                self.assertEqual(w["source"]["path"], "research/work-items/RE-001-node115-agy-vaults-relocation-fields/placed.bin")
                self.assertEqual(w["source"]["offset"], r["placed_offset"])
                self.assertEqual(w["source"]["body_sha256"], r["target_body_sha256"])
                self.assertEqual(w["evidence"], "research/work-items/RE-001-node115-agy-vaults-relocation-fields/records.json")
                self.assertNotIn("relocations", w)
                self.assertIn("prior_candidate", w)
                self.assertEqual(w["prior_candidate"]["id"], wid)

    def test_byte_progress_load_coverage_subset(self) -> None:
        import tempfile
        doc = json.loads((PKT / "records.json").read_text(encoding='utf-8'))
        wanted = {r["id"]: r for r in doc["records"]}
        idx = json.loads((ROOT / "research/byte-windows.json").read_text(encoding='utf-8'))
        ev = idx.get("evidence_sha256", {})
        placed_rel = "research/work-items/RE-001-node115-agy-vaults-relocation-fields/placed.bin"
        recs_rel = "research/work-items/RE-001-node115-agy-vaults-relocation-fields/records.json"
        self.assertEqual(ev[placed_rel], hashlib.sha256((PKT / "placed.bin").read_bytes()).hexdigest())
        self.assertEqual(ev[recs_rel], hashlib.sha256((PKT / "records.json").read_bytes()).hexdigest())
        subset_wins = []
        for w in idx.get("windows", []):
            if w.get("id") in wanted:
                subset_wins.append(w)
        for s in idx.get("shards", []):
            sp = s["path"] if isinstance(s, dict) else s
            sd = json.loads((ROOT / sp).read_text(encoding='utf-8'))
            for w in sd.get("windows", []):
                if w.get("id") in wanted:
                    subset_wins.append(w)
        self.assertEqual(len(subset_wins), 83)
        # Files of the packets that compiled some of these windows again; load_coverage compares their bodies too.
        later = {p for w in subset_wins for p in (w["source"]["path"], w["evidence"])} - {placed_rel, recs_rel}
        staged = {
            "schema_version": idx.get("schema_version", 1),
            "targets": idx.get("targets", {}),
            "evidence_sha256": {placed_rel: ev[placed_rel], recs_rel: ev[recs_rel], **{p: ev[p] for p in later}},
            "windows": subset_wins,
        }
        components = json.loads((ROOT / "research/components.json").read_text(encoding='utf-8'))["components"]
        (ROOT / "work").mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as td:
            rp = Path(td) / "subset.json"
            rp.write_text(json.dumps(staged), encoding='utf-8')
            cov = byte_progress.load_coverage(ROOT, rp.relative_to(ROOT), components)
        hits = cov["windows"]
        self.assertEqual(len(hits), 83)
        for w in hits:
            self.assertTrue(w["raw_equal"], w["id"])
            self.assertEqual(w["relocation_bytes"], 0, w["id"])
            self.assertEqual(w["bytes"], wanted[w["id"]]["size"], w["id"])


if __name__ == "__main__":
    unittest.main()

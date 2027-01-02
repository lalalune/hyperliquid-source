"""Subset-scoped pure-stdlib verification tests for RE-004-node115-agy-fees-relocation-fields."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-004-node115-agy-fees-relocation-fields"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


def _read_elf_text(va: int, size: int) -> bytes:
    raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    e_phoff, = struct.unpack_from("<Q", raw, 32)
    e_phentsize, e_phnum = struct.unpack_from("<HH", raw, 54)
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        pt, _, po, pv, _, pfs, _, _ = struct.unpack_from("<IIQQQQQQ", raw, off)
        if pt == 1 and pv <= va and va + size <= pv + pfs:
            return raw[po + (va - pv):po + (va - pv) + size]
    raise AssertionError(f"VA {va:#x}+{size} outside PT_LOAD")


class FeesRelocationFieldsTest(unittest.TestCase):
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
        self.assertIn("SELF-TEST PASS: 11 windows (3522/3522 B raw-equal, 46 relocations audited, 8/8 controls rejected)", r.stdout)

    def test_promoted_windows_registered_raw_equal_with_prior_candidate(self) -> None:
        doc = json.loads((PKT / "records.json").read_text(encoding='utf-8'))
        recs = doc["records"]
        self.assertEqual(len(recs), 11)
        by_shard = {}
        for r in recs:
            by_shard.setdefault(r["shard"], {})[r["id"]] = r

        for shard_rel, wanted in by_shard.items():
            data = json.loads((ROOT / shard_rel).read_text(encoding='utf-8'))
            ws = data["windows"] if isinstance(data, dict) else data
            found = {w["id"]: w for w in ws if w.get("id") in wanted}
            self.assertEqual(set(found), set(wanted), shard_rel)
            for wid, r in wanted.items():
                w = found[wid]
                self.assertEqual(w["component"], "fees")
                self.assertNotIn("dependency", w)
                if w["evidence"].endswith("/RE-004-i3913-fees-transport-compiled-instances/rows.json"):
                    self.assertEqual(w["target_body_sha256"], w["source"]["body_sha256"])  # replaced: the older body was compiled for another type
                    w = w["prior_candidate"]
                while w["evidence"].endswith("/RE-004-i3913-fees-more-names-relocations-final/comparison.json"):
                    self.assertEqual(w["target_body_sha256"], w["source"]["body_sha256"])  # filled again with a body compiled for the right type
                    w = w["prior_candidate"]["prior_candidate"]
                self.assertEqual(w["source"]["path"], "research/work-items/RE-004-node115-agy-fees-relocation-fields/placed.bin")
                self.assertEqual(w["source"]["offset"], r["placed_offset"])
                self.assertEqual(w["source"]["body_sha256"], r["target_body_sha256"])
                self.assertEqual(w["evidence"], "research/work-items/RE-004-node115-agy-fees-relocation-fields/records.json")
                self.assertNotIn("relocations", w)
                self.assertIn("prior_candidate", w)
                self.assertEqual(w["prior_candidate"]["id"], wid)

    def test_byte_progress_compare_and_summarize_subset(self) -> None:
        doc = json.loads((PKT / "records.json").read_text(encoding='utf-8'))
        wanted = {r["id"]: r for r in doc["records"]}
        idx = json.loads((ROOT / "research/byte-windows.json").read_text(encoding='utf-8'))
        ev = idx.get("evidence_sha256", {})
        placed_rel = "research/work-items/RE-004-node115-agy-fees-relocation-fields/placed.bin"
        recs_rel = "research/work-items/RE-004-node115-agy-fees-relocation-fields/records.json"
        placed = (PKT / "placed.bin").read_bytes()
        self.assertEqual(ev[placed_rel], hashlib.sha256(placed).hexdigest())
        self.assertEqual(ev[recs_rel], hashlib.sha256((PKT / "records.json").read_bytes()).hexdigest())
        for r in doc["records"]:
            self.assertEqual(ev[r["shard"]], hashlib.sha256((ROOT / r["shard"]).read_bytes()).hexdigest())
        rows = []
        for wid, r in wanted.items():
            src = placed[r["placed_offset"]:r["placed_offset"] + r["size"]]
            tgt = _read_elf_text(r["start"], r["size"])
            cmp = byte_progress.compare(src, tgt, [])
            self.assertTrue(cmp["raw_equal"], wid)
            self.assertEqual(cmp["relocation_bytes"], 0, wid)
            self.assertEqual(cmp["bytes"], r["size"], wid)
            rows.append({
                "id": wid,
                "component": "fees",
                "target": "node115",
                "start": r["start"],
                "end": r["end"],
                "bytes": r["size"],
                "raw_equal": cmp["raw_equal"],
                "relocation_qualified": cmp["relocation_qualified"],
                "relocation_bytes": cmp["relocation_bytes"],
                "dependency": False,
            })
        self.assertEqual(len(rows), 11)
        self.assertEqual(sum(r["bytes"] for r in rows), 3522)


if __name__ == "__main__":
    unittest.main()

"""Pure-stdlib verification tests for research/work-items/RE-010-node115-agy-exchange-relocation-fields."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import unittest

from replaced_rows import owner_moved

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-010-node115-agy-exchange-relocation-fields"
PKT_REL = "research/work-items/RE-010-node115-agy-exchange-relocation-fields"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


class AgyExchangeRelocationFields115Tests(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        lines = [l.strip() for l in (PKT / "MANIFEST.sha256").read_text(encoding='utf-8').splitlines() if l.strip()]
        self.assertGreaterEqual(len(lines), 5)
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
        recs = json.loads((PKT / "records.json").read_text(encoding='utf-8'))["records"]
        rec_by_id = {r["id"]: r for r in recs}
        idx = json.loads((ROOT / "research/byte-windows.json").read_text(encoding='utf-8'))
        ev_pins = idx["evidence_sha256"]
        self.assertEqual(
            ev_pins[f"{PKT_REL}/records.json"],
            hashlib.sha256((PKT / "records.json").read_bytes()).hexdigest(),
        )
        self.assertEqual(
            ev_pins[f"{PKT_REL}/placed.bin"],
            hashlib.sha256((PKT / "placed.bin").read_bytes()).hexdigest(),
        )

        found = {}
        for w in idx.get("windows", []):
            if w["id"] in rec_by_id:
                found[w["id"]] = w
        for sp in idx.get("shards", []):
            sp_rel = sp["path"] if isinstance(sp, dict) else sp
            sd = json.loads((ROOT / sp_rel).read_text(encoding='utf-8'))
            for w in sd.get("windows", []):
                if w["id"] in rec_by_id:
                    found[w["id"]] = w

        self.assertEqual(len(found), len(rec_by_id))
        placed = (PKT / "placed.bin").read_bytes()
        for wid, rec in rec_by_id.items():
            w = found[wid]
            if w["component"] != "exchange":  # a recorded owner move
                self.assertTrue(owner_moved({**w, "component": "exchange"}, w), wid)
            self.assertEqual(w["start"], rec["start"])
            self.assertEqual(w["end"], rec["end"])
            self.assertIsNone(w.get("relocations"))
            self.assertIn("prior_candidate", w)
            self.assertEqual(w["source"]["path"], f"{PKT_REL}/placed.bin")
            self.assertEqual(w["source"]["offset"], rec["placed_offset"])
            self.assertEqual(w["source"]["length"], rec["size"])
            body = placed[rec["placed_offset"]:rec["placed_offset"] + rec["size"]]
            self.assertEqual(hashlib.sha256(body).hexdigest(), w["target_body_sha256"])

    def test_byte_progress_compare_raw_equal(self) -> None:
        recs = json.loads((PKT / "records.json").read_text(encoding='utf-8'))["records"]
        rec_ids = {r["id"] for r in recs}
        reg = byte_progress.load_registry(ROOT, "research/byte-windows.json")
        subset_windows = [w for w in reg["windows"] if w["id"] in rec_ids]
        self.assertEqual(len(subset_windows), len(rec_ids))

        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        e_shoff = struct.unpack_from("<Q", node, 40)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", node, 58)
        shstr_off = struct.unpack_from("<Q", node, e_shoff + e_shstrndx * e_shentsize + 24)[0]
        ta = to = None
        for i in range(e_shnum):
            sh_name, _t, _f, sh_addr, sh_offset, _sz = struct.unpack_from("<IIQQQQ", node, e_shoff + i * e_shentsize)
            nm = node[shstr_off + sh_name:node.index(b"\x00", shstr_off + sh_name)].decode("ascii", "replace")
            if nm == ".text":
                ta, to = sh_addr, sh_offset
                break
        self.assertIsNotNone(ta)

        placed = (PKT / "placed.bin").read_bytes()
        self.assertEqual(reg["evidence_sha256"][f"{PKT_REL}/placed.bin"], hashlib.sha256(placed).hexdigest())
        rows = []
        for w in subset_windows:
            s, e = w["start"], w["end"]
            sz = e - s
            tgt = node[to + s - ta:to + e - ta]
            src = placed[w["source"]["offset"]:w["source"]["offset"] + sz]
            self.assertEqual(hashlib.sha256(tgt).hexdigest(), w["target_body_sha256"])
            self.assertEqual(hashlib.sha256(src).hexdigest(), w["source"]["body_sha256"])
            self.assertNotIn("relocations", w)
            cmp = byte_progress.compare(src, tgt, [])
            self.assertTrue(cmp["raw_equal"], f"{w['id']} not raw_equal")
            self.assertEqual(cmp["relocation_bytes"], 0, f"{w['id']} has nonzero relocation_bytes")
            rows.append(cmp)
        summary = byte_progress.summarize(rows)
        self.assertEqual(summary["windows"], 902)
        self.assertEqual(summary["raw_equal_windows"], 902)
        self.assertEqual(summary["raw_equal_bytes"], 2108580)
        self.assertEqual(summary["relocation_bytes"], 0)


if __name__ == "__main__":
    unittest.main()

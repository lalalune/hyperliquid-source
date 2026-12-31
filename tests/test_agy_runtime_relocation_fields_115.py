"""Tests for RE-012 node #115 node-runtime audited relocation-field placement (679 windows)."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-012-node115-agy-runtime-relocation-fields"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


class TestAgyRuntimeRelocationFields115(unittest.TestCase):
    def test_manifest_and_verify_self_test(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-agy-runtime-relocation-fields/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'placed.bin', 'pre_promotion.json', 'records.json', 'verify.py'])
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            h, fn = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PKT / fn).read_bytes()).hexdigest(), h, fn)
        r = subprocess.run(
            [sys.executable, "-B", str(PKT / "verify.py"), "--self-test"],
            cwd=ROOT, capture_output=True, text=True, check=False,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("SELF-TEST PASS: 679 windows (602778/602778 B raw-equal", r.stdout)

    def test_direct_branches_use_the_end_of_the_displacement(self) -> None:
        doc = json.loads((PKT / "records.json").read_text())
        blob = (PKT / "placed.bin").read_bytes()
        checked = 0
        for rec in doc["records"]:
            for field in rec["fields"]:
                if field["encoding"] != "call_jmp":
                    continue
                off = field["offset"]
                pos = rec["placed_offset"] + off
                disp = int.from_bytes(blob[pos:pos + 4], "little", signed=True)
                self.assertEqual(int(field["destination"], 16), rec["start"] + off + 4 + disp,
                                 (rec["id"], off))
                checked += 1
        self.assertEqual(checked, 4867)

    def test_registry_subset_raw_equal_and_zero_overlaps(self) -> None:
        doc = json.loads((PKT / "records.json").read_text())
        promoted_ids = {rec["id"]: rec for rec in doc["records"]}
        self.assertEqual(len(promoted_ids), 679)

        reg = byte_progress.load_registry(ROOT)
        by_id = {w["id"]: w for w in reg["windows"]}
        for wid, rec in promoted_ids.items():
            self.assertIn(wid, by_id, f"missing promoted window {wid}")
            w = by_id[wid]
            self.assertEqual(w.get("component"), "node-runtime")
            self.assertNotIn("dependency", w)
            self.assertIsNone(w.get("relocations"))
            self.assertIn("prior_candidate", w)
            self.assertEqual(w["source"]["path"], "research/work-items/RE-012-node115-agy-runtime-relocation-fields/placed.bin")
            self.assertEqual(w["source"]["body_sha256"], rec["placed_body_sha256"])

        all_ranges = []
        for w in reg["windows"]:
            st = int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"])
            en = int(w["end"], 16) if isinstance(w["end"], str) else int(w["end"])
            all_ranges.append((st, en, w["id"]))
        all_ranges.sort()
        for (a0, a1, id0), (b0, b1, id1) in zip(all_ranges, all_ranges[1:]):
            if id0 in promoted_ids or id1 in promoted_ids:
                self.assertLessEqual(a1, b0, f"overlap {id0} [{a0:#x},{a1:#x}) vs {id1} [{b0:#x},{b1:#x})")

        raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        text_sec = next(s for s in byte_progress.sections(raw) if s["name"] == ".text")
        placed_blob = (PKT / "placed.bin").read_bytes()
        for wid, rec in promoted_ids.items():
            sb = placed_blob[rec["placed_offset"]:rec["placed_offset"] + rec["size"]]
            fo = text_sec["offset"] + rec["start"] - text_sec["address"]
            tb = raw[fo:fo + rec["size"]]
            res = byte_progress.compare(sb, tb, [])
            self.assertTrue(res["raw_equal"], f"{wid} not raw_equal")
            self.assertEqual(res["bytes"], rec["size"])

    def test_registry_compact_single_line_and_pinned(self) -> None:
        raw = (ROOT / "research/byte-windows.json").read_text()
        self.assertEqual(len(raw.splitlines()), 1, "research/byte-windows.json must stay compact single-line")
        reg = json.loads(raw)
        ev = reg["evidence_sha256"]
        for fn in ("placed.bin", "records.json"):
            rel = f"research/work-items/RE-012-node115-agy-runtime-relocation-fields/{fn}"
            self.assertEqual(ev.get(rel), hashlib.sha256((PKT / fn).read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()

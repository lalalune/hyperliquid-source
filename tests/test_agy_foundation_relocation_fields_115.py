"""Tests for RE-001 node #115 foundation audited relocation-field placement (6263 windows)."""
import hashlib
import json
import runpy
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-001-node115-agy-foundation-relocation-fields"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


class TestAgyFoundationRelocationFields115(unittest.TestCase):
    def test_manifest_and_verify_self_test(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-agy-foundation-relocation-fields/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'placed.bin', 'pre_promotion.json', 'records.json', 'verify.py'])
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            h, fn = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PKT / fn).read_bytes()).hexdigest(), h, fn)
        r = subprocess.run(
            [sys.executable, "-B", str(PKT / "verify.py"), "--self-test"],
            cwd=ROOT, capture_output=True, text=True, check=False,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("SELF-TEST PASS: 6263 windows (4718704/4718704 B raw-equal", r.stdout)

    def test_linked_code_references(self) -> None:
        doc = json.loads((PKT / "records.json").read_bytes())
        placed = (PKT / "placed.bin").read_bytes()
        checked = 0
        for row in doc["records"]:
            for field in row["fields"]:
                if field["section"] != ".text":
                    continue
                off = field["offset"]
                pos = row["placed_offset"] + off
                disp = int.from_bytes(placed[pos:pos + 4], "little", signed=True)
                self.assertEqual(int(field["destination"], 16), row["start"] + off + 4 + disp,
                                 (row["id"], off))
                checked += 1
        self.assertEqual(checked, 33131)

    def test_code_reference_requires_the_actual_function_start(self) -> None:
        validate = runpy.run_path(str(PKT / "verify.py"))["validate_operand_and_dest"]

        class Image:
            fde_starts = {0x2000}
            rela_dyn = {}

            def section_of(self, address):
                return ".text"

        # The symbol is at 0x2000, but the linked instruction reaches 0x2010.
        for kind, prefix in ((2, b"\x48\x8d\x05"), (2, b"\xe9"), (4, b"\xe8")):
            with self.subTest(kind=kind, prefix=prefix):
                rel = {"offset": len(prefix), "kind": kind, "addend": 12}
                disp = 0x2010 - (0x1000 + len(prefix) + 4)
                body = prefix + disp.to_bytes(4, "little", signed=True)
                with self.assertRaisesRegex(SystemExit, "0x2010 not an FDE start"):
                    validate(Image(), 0x1000, body, body, rel)

    def test_registry_subset_raw_equal_and_zero_overlaps(self) -> None:
        doc = json.loads((PKT / "records.json").read_text())
        promoted_ids = {rec["id"]: rec for rec in doc["records"]}
        self.assertEqual(len(promoted_ids), 6263)

        reg = byte_progress.load_registry(ROOT)
        # Replay the promotion before the subsequent owner moves: those of the L1 list, then later ones in moved-windows.tsv.
        moves = ROOT / "research/work-items/RE-001-node115-l1-shared-binary-inventory/l1_shared_moves.py"
        before = runpy.run_path(str(moves))["before"]
        restore = runpy.run_path(str(ROOT / "research/work-items/RE-001-node115-function-owners/moved.py"))["restore"]
        by_id = {w["id"]: w for w in before(w for w in reg["windows"] if w["id"] in promoted_ids)}
        by_id.update((w["id"], w) for w in restore([w for w in by_id.values() if w["component"] != "foundation"]))
        for wid, rec in promoted_ids.items():
            self.assertIn(wid, by_id, f"missing promoted window {wid}")
            w = by_id[wid]
            self.assertEqual(w.get("component"), "foundation")
            self.assertNotIn("dependency", w)
            self.assertIsNone(w.get("relocations"))
            self.assertIn("prior_candidate", w)
            self.assertEqual(w["source"]["path"], "research/work-items/RE-001-node115-agy-foundation-relocation-fields/placed.bin")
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
            rel = f"research/work-items/RE-001-node115-agy-foundation-relocation-fields/{fn}"
            self.assertEqual(ev.get(rel), hashlib.sha256((PKT / fn).read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()

"""Tests for RE-001 node #115 clean-room Liner::push (0x50e4180, 1,351 B)."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-001-node115-agy-foundation-line-push-50e4180"
SHARD = ROOT / "research/byte-windows/agy-foundation-line-push-50e4180.json"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


class TestAgyFoundationLinePush50e4180(unittest.TestCase):
    def test_manifest_hygiene_and_self_test(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-agy-foundation-line-push-50e4180/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/b/Cargo.toml', 'harness/b/src/fill.rs', 'harness/b/src/main.rs', 'harness/b/src/more.rs', 'harness/b/src/report.rs', 'harness/base/Cargo.toml', 'harness/base/src/lib.rs', 'placed.bin', 'rebuilt.bin', 'records.json', 'verify.py'])
        manifest_lines = (PKT / "MANIFEST.sha256").read_text().splitlines()
        listed = {}
        for line in manifest_lines:
            h, fn = line.split("  ", 1)
            listed[fn] = h
            self.assertEqual(hashlib.sha256((PKT / fn).read_bytes()).hexdigest(), h, fn)
        present = {
            p.relative_to(PKT).as_posix()
            for p in PKT.rglob("*")
            if p.is_file() and p.name != "MANIFEST.sha256" and "__pycache__" not in p.parts
        }
        self.assertEqual(set(listed), present)
        lock = (PKT / "harness/Cargo.lock").read_text()
        self.assertNotIn("registry+", lock)
        self.assertNotIn("source = ", lock)
        for rs in (PKT / "harness").rglob("*.rs"):
            txt = rs.read_text()
            for bad in ("asm!", "global_asm!", "include_bytes!", "unsafe "):
                self.assertNotIn(bad, txt, str(rs))
        r = subprocess.run(
            [sys.executable, "-B", str(PKT / "verify.py"), "--self-test"],
            cwd=ROOT, capture_output=True, text=True, check=False,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("SELF-TEST PASS: 1 window (1351/1351 B raw-equal, 27 relocations audited, cfi=True, lsda=True, 7/7 static controls rejected)", r.stdout)

    def test_registry_raw_equal_prior_candidate_and_zero_overlaps(self) -> None:
        raw_reg = (ROOT / "research/byte-windows.json").read_text()
        self.assertEqual(len(raw_reg.splitlines()), 1)
        idx = json.loads(raw_reg)
        ev = idx["evidence_sha256"]
        self.assertEqual(ev.get("research/byte-windows/agy-foundation-line-push-50e4180.json"), hashlib.sha256(SHARD.read_bytes()).hexdigest())
        for fn in ("rebuilt.bin", "placed.bin", "records.json"):
            self.assertEqual(ev.get(f"research/work-items/RE-001-node115-agy-foundation-line-push-50e4180/{fn}"), hashlib.sha256((PKT / fn).read_bytes()).hexdigest())

        reg = byte_progress.load_registry(ROOT)
        hits = [w for w in reg["windows"] if w["id"] == "node115-agy-foundation-line-push-50e4180"]
        self.assertEqual(len(hits), 1)
        w = hits[0]
        self.assertEqual((w["component"], w["start"], w["end"]), ("foundation", 0x50E4180, 0x50E46C7))
        self.assertNotIn("dependency", w)
        self.assertIsNone(w.get("relocations"))
        self.assertIn("prior_candidate", w)
        self.assertEqual(w["source"]["path"], "research/work-items/RE-001-node115-agy-foundation-line-push-50e4180/placed.bin")
        self.assertEqual(w["prior_candidate"]["source"]["path"], "research/work-items/RE-001-node115-agy-foundation-line-push-50e4180/rebuilt.bin")

        raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        text_sec = next(s for s in byte_progress.sections(raw) if s["name"] == ".text")
        tb = raw[text_sec["offset"] + 0x50E4180 - text_sec["address"]:][:1351]
        cmp = byte_progress.compare((PKT / "placed.bin").read_bytes(), tb, [])
        self.assertTrue(cmp["raw_equal"])
        self.assertEqual(cmp["bytes"], 1351)

        ranges = sorted(
            (int(x["start"], 16) if isinstance(x["start"], str) else int(x["start"]),
             int(x["end"], 16) if isinstance(x["end"], str) else int(x["end"]),
             x["id"])
            for x in reg["windows"] if x.get("target") == "node115"
        )
        for (a0, a1, id0), (b0, b1, id1) in zip(ranges, ranges[1:]):
            self.assertLessEqual(a1, b0, f"overlap {id0} vs {id1}")


if __name__ == "__main__":
    unittest.main()

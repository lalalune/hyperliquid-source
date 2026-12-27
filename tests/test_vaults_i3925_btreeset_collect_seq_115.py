"""Tests for RE-001-i3925-vaults-btreeset-collect-seq (node 115, issue 3925)."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3925-vaults-btreeset-collect-seq"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402

CLAIMED = ["0x2219b40", "0x2228ba0", "0x2236530", "0x527bfb0", "0x527eaf0", "0x52808c0"]


class VaultsBTreeSetCollectSeqTests(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3925-vaults-btreeset-collect-seq/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'control.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/sets/Cargo.toml', 'harness/sets/src/lib.rs', 'harness/src/main.rs', 'offline.log', 'records.json', 'register.py', 'verify.py'])
        lines = (PACKET / "MANIFEST.sha256").read_text().split(chr(10))
        entries = [l.split(None, 1) for l in lines if l.strip()]
        self.assertGreaterEqual(len(entries), 11)
        for digest, rel in entries:
            rel = rel.strip().lstrip("*")
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)
        self.assertIn("forbid(unsafe_code)", (PACKET / "harness/src/main.rs").read_text())

    def test_verify_committed(self):
        out = subprocess.run([sys.executable, str(PACKET / "verify.py")], cwd=str(ROOT), capture_output=True,
                             text=True, check=True).stdout
        self.assertIn("6 FDEs relocation-qualified, 4206 B, 312 relocation bytes, 0 non-relocation differences", out)
        self.assertIn(str(CLAIMED).replace(chr(34), chr(39)), out)
        self.assertEqual(out.count("twin group (all 13 relocation destinations equal)"), 2)

    def test_log_has_control_and_rebuild(self):
        log = (PACKET / "offline.log").read_text()
        self.assertIn("rebuild reproduces committed body, relocations and callee checks", log)
        self.assertIn("CONTROL: without the second from user no 701-B instance matches 0x2236530 (min 123", log)
        self.assertIn("node115 window overlaps: 0", log)
        self.assertNotIn("~/", log)

    def test_registered_as_dependency(self):
        reg = bp.load_registry(ROOT)
        recs = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual([r["start_va"] for r in recs], CLAIMED)
        self.assertEqual(sum(r["size"] for r in recs), 4206)
        for rec in recs:
            ws = [w for w in reg["windows"] if w["id"] == rec["id"]]
            self.assertEqual(len(ws), 1)
            w = ws[0]
            self.assertEqual((w["start"], w["end"], w["component"]), (rec["start"], rec["end"], "foundation"))
            self.assertEqual(w["dependency_identity"], "vendored-crates:rmp-serde")
            self.assertEqual(w["target_body_sha256"], rec["target_body_sha256"])
            overlap = [o["id"] for o in reg["windows"]
                       if o["id"] != w["id"] and o["start"] < w["end"] and w["start"] < o["end"]]
            self.assertEqual(overlap, [])
            by_sym = {c["symbol"][-30:]: c["masked_equal"] for c in rec["callee_checks"]}
            self.assertEqual(sorted(by_sym.values()), [False, False, True, True])


if __name__ == "__main__":
    unittest.main()

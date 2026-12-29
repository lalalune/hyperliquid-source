import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

from replaced_rows import packet_rows

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-010-node115-decimal-w2-partial"


class DecimalW2Partial115Test(unittest.TestCase):
    def test_static_replay_and_no_coverage_claim(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", str(PKT / "verify.py")],
            cwd=ROOT, capture_output=True, text=True, check=True,
        )
        self.assertIn("PASS PARTIAL", proc.stdout)
        self.assertIn("candidate 293 B", proc.stdout)
        self.assertIn("extent_match=False", proc.stdout)
        self.assertIn("288 controls rejected", proc.stdout)
        rec = json.loads((PKT / "records.json").read_text())
        self.assertEqual(rec["candidate"]["size"], 293)
        self.assertFalse(rec["comparison"]["extent_match"])
        self.assertFalse(rec["comparison"]["relocation_qualified"])
        self.assertEqual(rec["target_twin_non_relocation_equal_bytes"], 285)
        self.assertEqual(rec["negative_controls_rejected"], 288)
        shard = json.loads((ROOT / "research/byte-windows/fp-l1-shared.json").read_text())
        # The twins may be registered by a later packet (RE-010-node115-decimal-w2-schedules-identity
        # matched them), never by this partial one.
        for w in shard["windows"]:
            if w["start"] in {0x274B760, 0x57C70C0}:
                w, = packet_rows(ROOT, [w], "RE-010-node115-decimal-w2-schedules-identity")
                self.assertTrue(w["evidence"].endswith("/records.json"))
        self.assertFalse(any(PKT.name in w.get("evidence", "") for w in shard["windows"]))

    def test_manifest_and_dependency_closure(self) -> None:
        checked = 0
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-node115-decimal-w2-partial/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'body.bin', 'offline.log', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/dep/Cargo.toml', 'probe/dep/src/lib.rs', 'probe/src/main.rs', 'probe/wrapper/Cargo.toml', 'probe/wrapper/src/lib.rs', 'records.json', 'verify.py'])
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            expected, rel = line.split(None, 1)
            data = (PKT / rel).read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), expected, rel)
            checked += 1
        self.assertGreaterEqual(checked, 10)
        self.assertNotIn("registry+https", (PKT / "probe/Cargo.lock").read_text())


if __name__ == "__main__":
    unittest.main()

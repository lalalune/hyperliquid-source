"""Verify the RE-001-node115-p06-multisig-hash-bytes candidate packet against node #115."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from replaced_rows import ReplacedRows  # noqa: E402
PKT = ROOT / "research/work-items/RE-001-node115-p06-multisig-hash-bytes"
SHARD = ROOT / "research/byte-windows/p06-multisig-hash-bytes.json"


class TestP06MultiSigHashBytes(unittest.TestCase):
    def test_candidate_check(self):
        proc = subprocess.run([sys.executable, "-B", str(PKT / "tools/candidate.py"), str(PKT), "--check"],
                              cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("check: 1 function, 1709 bytes, 1467 raw-equal, 102 bytes differ outside 38 relocation fields", proc.stdout)
        self.assertIn("operands: equal=30, registered=7, stand-in=1", proc.stdout)

    def test_manifest_lockfile_and_shard(self):
        for line in (PKT / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PKT / name).read_bytes()).hexdigest(), digest, name)
        self.assertNotIn("registry+", (PKT / "Cargo.lock").read_text(encoding="utf-8"))
        shard = json.loads(SHARD.read_text(encoding="utf-8"))
        self.assertEqual([(w["start"], w["end"], w["component"]) for w in shard["windows"]], [(0x3D37E80, 0x3D3852D, "action-wire")])
        *_, first = ReplacedRows(ROOT, {"evidence_sha256": {}}).chain(shard["windows"][0])
        self.assertEqual(first["evidence"], PKT.relative_to(ROOT).as_posix() + "/records.json")
        self.assertTrue(first["label"].startswith("unmatched same-extent candidate: "))
        self.assertNotIn("dependency", shard["windows"][0])


if __name__ == "__main__":
    unittest.main()

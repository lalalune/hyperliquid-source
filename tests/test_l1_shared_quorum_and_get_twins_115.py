import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-010-node115-l1-shared-quorum-and-get-twins"


class L1SharedQuorumAndGetTwins115Test(unittest.TestCase):
    def test_manifest_sha256_and_zero_registry(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-node115-l1-shared-quorum-and-get-twins/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'offline.log', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/base/Cargo.toml', 'probe/base/src/lib.rs', 'probe/src/lib.rs', 'records.json', 'verify.py'])
        mf = PKT / "MANIFEST.sha256"
        self.assertTrue(mf.is_file())
        checked = 0
        for line in mf.read_text().splitlines():
            if not line.strip():
                continue
            digest, rel = line.split(None, 1)
            path = PKT / rel
            self.assertTrue(path.is_file(), f"missing {rel}")
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest, rel)
            checked += 1
        self.assertGreaterEqual(checked, 9)
        self.assertNotIn("registry+https", (PKT / "probe/Cargo.lock").read_text())

    def test_rebuild_verify_self_test_and_registry(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PKT / "verify.py"), "--self-test"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("PASS: 5 FDEs (4210 B total, 3978/3978 non-reloc B", proc.stdout)
        self.assertIn("10/10 negative controls rejected", proc.stdout)
        rec = json.loads((PKT / "records.json").read_text())
        self.assertEqual(rec["total_bytes"], 4210)
        self.assertEqual(rec["total_non_reloc_bytes"], 3978)
        shard = json.loads((ROOT / "research/byte-windows/fp-l1-shared.json").read_text())
        ids = {w["id"] for w in shard["windows"]}
        for w in rec["windows"]:
            self.assertIn(w["id"], ids)


if __name__ == "__main__":
    unittest.main()

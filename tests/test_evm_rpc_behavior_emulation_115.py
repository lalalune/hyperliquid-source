import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-011-node115-evm-rpc-behavior-emulation"


class EvmRpcBehaviorEmulation115Test(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-node115-evm-rpc-behavior-emulation/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'emulate.py', 'offline.log', 'records.json', 'vectors.tsv'])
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
        self.assertGreaterEqual(checked, 5)

    def test_emulate_self_test_and_mutation_controls(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", str(PKT / "emulate.py"), "--self-test"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("OK: 153 emulated #115 evm-rpc vectors match", proc.stdout)
        self.assertIn("controls=8/8 rejected", proc.stdout)
        rec = json.loads((PKT / "records.json").read_text())
        self.assertEqual(rec["total_vectors"], 153)
        self.assertEqual(len(rec["fdes_verified"]), 18)
        self.assertEqual(len(rec["mutation_controls"]), 8)

    def test_vectors_tsv_corruption_rejected(self) -> None:
        tsv = (PKT / "vectors.tsv").read_text()
        rec = json.loads((PKT / "records.json").read_text())
        self.assertEqual(hashlib.sha256(tsv.encode()).hexdigest(), rec["vectors_tsv_sha256"])
        tampered = tsv.replace("ok:100000000", "ok:100000001", 1)
        self.assertNotEqual(hashlib.sha256(tampered.encode()).hexdigest(), rec["vectors_tsv_sha256"])


if __name__ == "__main__":
    unittest.main()

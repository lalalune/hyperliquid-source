import hashlib
import json
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / "research" / "work-items" / "RE-009-i3910-storage-exchange-abci-hash-wave3"


class TestStorageExchangeAbciHashWave3(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        manifest = (PACKET_DIR / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in manifest if line.strip()}, {'README.md', 'app.rs', 'base_crate.rs', 'bodies.bin', 'exchange_abci_hash.rs', 'jem_shim.rs', 'offline.log', 'rebuild.py', 'records.json'})
        for line in manifest:
            digest, name = line.split("  ", 1)
            actual = hashlib.sha256((PACKET_DIR / name).read_bytes()).hexdigest()
            self.assertEqual(actual, digest, name)

    def test_rebuild_self_test(self) -> None:
        proc = subprocess.run(
            ["python3", str(PACKET_DIR / "rebuild.py"), "--self-test"],
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertIn("PASS: 3/3 FDEs verified (7473 B,", proc.stdout)
        self.assertIn("0 non-reloc diffs", proc.stdout)

    def test_registered_in_storage_shard(self) -> None:
        records = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))
        shard = json.loads((REPO_ROOT / "research" / "byte-windows" / "fp-storage.json").read_text(encoding="utf-8"))
        by_id = {w["id"]: w for w in shard["windows"]}
        for rec in records["records"]:
            self.assertIn(rec["id"], by_id)
            w = by_id[rec["id"]]
            self.assertEqual(w["start"], rec["start"])
            self.assertEqual(w["end"], rec["end"])
            self.assertEqual(w["target_body_sha256"], rec["target_body_sha256"])


if __name__ == "__main__":
    unittest.main()

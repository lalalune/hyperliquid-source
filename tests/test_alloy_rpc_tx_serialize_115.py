import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-002-node115-alloy-rpc-transaction-serialize"
SHARD = ROOT / "research/byte-windows/dep-vendored-alloy-rpc-tx-serialize.json"


class AlloyRpcTxSerialize115Test(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-alloy-rpc-transaction-serialize/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['Cargo.lock', 'Cargo.toml', 'README.md', 'addresses.txt', 'build.sh', 'extract.py', 'link.py', 'objects.bin', 'objects.json', 'offline.log', 'records.json', 'src/lib.rs', 'src/main.rs', 'target.py', 'verify.py'])
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PKT / name).read_bytes()).hexdigest(), digest, name)

    def test_verifier_and_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PKT / "verify.py")], cwd=ROOT,
                             capture_output=True, text=True, check=True)
        self.assertIn(run.stdout, (PKT / "offline.log").read_text())
        self.assertIn("functions 2 of 2 bytes 1429", run.stdout)
        self.assertNotIn("wrong", run.stdout)

    def test_window_is_the_record(self):
        records = json.loads((PKT / "records.json").read_text())["records"]
        shard = json.loads(SHARD.read_text())
        self.assertEqual(len(shard["windows"]), 2)
        for w in shard["windows"]:
            r = records[w["relocations"]["pointer"][1]]
            self.assertEqual((w["start"], w["end"], w["target_body_sha256"]),
                             (r["start"], r["end"], r["target_body_sha256"]))
            self.assertEqual(w["dependency_identity"], "vendored-crates:alloy_rpc_types_eth")
        registry = json.loads((ROOT / "research/byte-windows.json").read_text())
        self.assertIn(str(SHARD.relative_to(ROOT)), registry["shards"])


if __name__ == "__main__":
    unittest.main()

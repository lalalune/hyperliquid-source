import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-node115-agy-transport-evmrpc-b1"
SHARD = ROOT / "research/byte-windows/agy-transport-evmrpc-b1.json"


class TestAgyTransportEvmRpcB1(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'bodies.bin', 'build.sh', 'libc_stub.rs', 'records.json', 'tikv_jemalloc_sys.rs', 'verify.py'])
        manifest = PACKET / "MANIFEST.sha256"
        for line in manifest.read_text(encoding="utf-8").splitlines():
            digest, name = line.split("  ", 1)
            actual = hashlib.sha256((PACKET / name).read_bytes()).hexdigest()
            self.assertEqual(actual, digest, name)

    def test_verify_offline_and_controls(self) -> None:
        res = subprocess.run(
            [sys.executable, "-B", str(PACKET / "verify.py"), "--check"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("PASS RE-012-node115-agy-transport-evmrpc-b1", res.stdout)

    def test_shard_registered_and_pinned(self) -> None:
        bw = json.loads((ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))
        self.assertIn("research/byte-windows/agy-transport-evmrpc-b1.json", bw["shards"])
        for fn in ("bodies.bin", "records.json"):
            rel = f"research/work-items/RE-012-node115-agy-transport-evmrpc-b1/{fn}"
            self.assertEqual(bw["evidence_sha256"][rel], hashlib.sha256((ROOT / rel).read_bytes()).hexdigest())
        shard = json.loads(SHARD.read_text(encoding="utf-8"))
        self.assertEqual([w["start"] for w in shard["windows"]], [0x2AA96B0, 0x2AAC510, 0x16BFF00])


if __name__ == "__main__":
    unittest.main()

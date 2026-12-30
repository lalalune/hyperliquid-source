"""Pure-stdlib verification tests for node #115 info-api Batch 2 (3 complete FDEs, 3,826 B)."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-node115-agy-infoapi-batch2"
NODE = ROOT / "artifacts/node/115/hl-node"


def load_verify():
    spec = importlib.util.spec_from_file_location("agy_infoapi_b2_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestAgyInfoApiBatch2Node115(unittest.TestCase):
    def test_manifest_and_pins(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-agy-infoapi-batch2/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'cases.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/sampler/Cargo.toml', 'harness/sampler/src/lib.rs', 'harness/src/lock.rs', 'harness/src/main.rs', 'harness/src/model.rs', 'harness/src/reads.rs', 'records.json', 'verify.py'])
        manifest = PACKET / "MANIFEST.sha256"
        listed = set()
        for line in manifest.read_text().splitlines():
            digest, rel = line.split("  ", 1)
            listed.add(rel)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)
        expected = {
            str(p.relative_to(PACKET))
            for p in PACKET.rglob("*")
            if p.is_file() and p.name != "MANIFEST.sha256" and "__pycache__" not in p.parts
        }
        self.assertEqual(listed, expected)

        reg = json.loads((ROOT / "research/byte-windows.json").read_text())
        self.assertIn("research/byte-windows/agy-infoapi-batch2.json", reg["shards"])
        for name in ("bodies.bin", "records.json"):
            key = f"research/work-items/RE-012-node115-agy-infoapi-batch2/{name}"
            self.assertEqual(
                reg["evidence_sha256"][key],
                hashlib.sha256((PACKET / name).read_bytes()).hexdigest(),
            )

    @unittest.skipUnless(NODE.exists(), "node #115 binary unavailable")
    def test_replay_and_controls(self):
        v = load_verify()
        node = v.Node()
        rec, fs = v.load()
        self.assertEqual(len(rec["models"]), 3)
        self.assertEqual(sum(m["bytes"] for m in rec["models"]), 3826)
        v.replay(node, rec, fs)
        v.controls(node)


if __name__ == "__main__":
    unittest.main()

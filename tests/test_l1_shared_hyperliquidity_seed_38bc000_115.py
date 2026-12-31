"""Compare the committed Hyperliquidity seed body with node #115, its registry row and corrupted copies."""
import hashlib
import json
import runpy
import sys
import unittest
from pathlib import Path

from replaced_rows import packet_rows

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402

PACKET = ROOT / "research/work-items/RE-001-node115-hyperliquidity-seed-38bc000"
NODE = ROOT / "artifacts/node/115/hl-node"
START, SIZE = 0x38BC000, 2705


class HyperliquiditySeed(unittest.TestCase):
    def setUp(self):
        self.body = (PACKET / "bodies.bin").read_bytes()
        self.record, = json.loads((PACKET / "census.json").read_text())["records"]

    @unittest.skipUnless(NODE.exists(), "needs the #115 artifact")
    def test_compiled_operands_and_registry_replay(self):
        for script in ("operands.py", "registry.py"):
            with self.subTest(script=script):
                packet = runpy.run_path(str(PACKET / script))
                for name, data in packet["run"]().items():
                    self.assertEqual((PACKET / name).read_text(), data, name)

    def test_registry_row(self):
        shard = json.loads((ROOT / "research/byte-windows/five-l1-tracker-1225.json").read_text())
        row, = packet_rows(ROOT, [w for w in shard["windows"] if w["start"] == START], PACKET.name)
        self.assertEqual((row["end"], len(self.body)), (START + SIZE, SIZE))
        self.assertEqual(row["source"]["body_sha256"], hashlib.sha256(self.body).hexdigest())
        self.assertEqual(row["target_body_sha256"], self.record["target_body_sha256"])
        self.assertNotIn("comparison_mode", row)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-hyperliquidity-seed-38bc000/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['../../../src/l1-shared/src/hyperliquidity/registry.rs', '../../../src/l1-shared/tests/seed_registry_115.rs', 'README.md', 'bodies.bin', 'census.json', 'harness/error.rs', 'harness/main.rs', 'harness/seed.rs', 'offline.log', 'operand-bodies.json', 'operands.py', 'operands.tsv', 'registry-paths.tsv', 'registry.log', 'registry.py', 'registry.tsv', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    @unittest.skipUnless(NODE.exists(), "needs the #115 artifact")
    def test_body_and_corruption(self):
        with NODE.open("rb") as node:
            node.seek(self.record["file_offset"])
            target = node.read(SIZE)
        self.assertEqual(hashlib.sha256(target).hexdigest(), self.record["target_body_sha256"])
        rel = self.record["relocations"]
        good = compare(self.body, target, rel)
        self.assertTrue(good["relocation_qualified"])
        self.assertEqual((good["raw_equal_bytes"], good["non_relocation_bytes"]), (2442, 2429))
        fields = {r["offset"] + i for r in rel for i in range(4)}
        for i in range(0, SIZE, 7):
            if i not in fields:
                bad = bytearray(self.body)
                bad[i] ^= 1
                self.assertFalse(compare(bytes(bad), target, rel)["relocation_qualified"], i)
        with self.assertRaises(Exception):
            compare(self.body[:-1], target, rel)


if __name__ == "__main__":
    unittest.main()

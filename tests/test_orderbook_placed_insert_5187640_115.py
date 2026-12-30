"""Matched placed-order clone + book insert wrappers (node #115 0x5187640 and 0x5187ac0)."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-006-node115-orderbook-placed-insert-5187640"
NODE = ROOT / "artifacts/node/115/hl-node"
SHARD = ROOT / "research/byte-windows/orderbook-placed-insert-candidate.json"
REGISTRY = ROOT / "research/byte-windows.json"

sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests"))
from byte_progress import compare  # noqa: E402
from replaced_rows import ReplacedRows  # noqa: E402


class PlacedInsertMatched115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-node115-orderbook-placed-insert-5187640/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'build.sh', 'harness/main.rs', 'offline.log', 'records.json', 'specs.json', 'verify.py'])
        lines = [ln for ln in (PACKET / "MANIFEST.sha256").read_text().splitlines() if ln.strip()]
        self.assertGreaterEqual(len(lines), 8)
        for line in lines:
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    @unittest.skipUnless(NODE.is_file(), "node #115 is not present")
    def test_verify_and_controls(self):
        run = subprocess.run(
            [sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.count("control rejected"), 9)
        self.assertIn(
            "orderbook: 2 windows, 2288 bytes, 2176 raw-equal, "
            "2168/2168 non-relocation bytes equal, 0 non-relocation diffs, 2168 byte flips rejected",
            run.stdout,
        )
        self.assertIn(run.stdout, (PACKET / "offline.log").read_text())

    def test_corruption_is_rejected(self):
        bodies = (PACKET / "bodies.bin").read_bytes()
        doc = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(len(doc["records"]), 2)
        for rec in doc["records"]:
            self.assertEqual(rec["non_relocation_difference_offsets"], [])
            code = bodies[rec["source_offset"] : rec["source_offset"] + (rec["end"] - rec["start"])]
            self.assertTrue(compare(code, code, rec["relocations"])["relocation_qualified"])
            fields = {m["offset"] + i for m in rec["relocations"] for i in range(m["width"])}
            for at in range(0, len(code), 5):
                bad = bytearray(code)
                bad[at] ^= 0x20
                self.assertEqual(
                    compare(code, bytes(bad), rec["relocations"])["relocation_qualified"],
                    at in fields,
                    f"{rec['id']} offset {at}",
                )

    @unittest.skipUnless(NODE.is_file(), "node #115 is not present")
    def test_replaced_prior_candidate_chain(self):
        reg = json.loads(REGISTRY.read_bytes())
        shard = json.loads(SHARD.read_bytes())
        chain = ReplacedRows(ROOT, reg)
        self.assertEqual(len(shard["windows"]), 2)
        for row in shard["windows"]:
            old = chain.pinned(
                row,
                lambda r: r["evidence"].startswith(
                    "research/work-items/RE-006-node115-orderbook-placed-insert-candidate/"
                ),
            )
            self.assertEqual(old["id"], row["id"])
            self.assertEqual(old["start"], row["start"])
            self.assertEqual(old["end"], row["end"])
            self.assertEqual(old["source"]["body_sha256"], "f69d2f770b3153b0148b5c970afd75c10697f3b11c7d7cbd5fdaa4db4bce2066")


if __name__ == "__main__":
    unittest.main()

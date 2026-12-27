import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-i3922-evm-rpc-result-and-pair-drops-115"
sys.path.insert(0, str(ROOT / "tools"))

from byte_progress import compare
from elf_index import sections
from verify_packets import parse_manifest, resolved


class TestEvmRpcI3922ResultAndPairDrops115(unittest.TestCase):
    def test_manifest_sha256(self):
        manifest = PACKET / "MANIFEST.sha256"
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3922-evm-rpc-result-and-pair-drops-115/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['Cargo.lock', 'Cargo.toml', 'README.md', 'comparison.json', 'placed.bin', 'src/main.rs', 'unlinked.bin', 'verify.py'])
        rows = parse_manifest(manifest)
        self.assertGreaterEqual(len(rows), 8)
        for expected_digest, rel in rows:
            target = resolved(ROOT, PACKET, rel)
            self.assertIsNotNone(target, f"Unresolved manifest row: {rel}")
            actual = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(actual, expected_digest, f"Digest mismatch for {rel}")

    def test_verify_check_and_negative_controls_under_dash_O(self):
        proc = subprocess.run(
            [sys.executable, "-B", "-O", str(PACKET / "verify.py"), "--check"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=True,
        )
        out = json.loads(proc.stdout)
        self.assertEqual(out["status"], "CHECK_PASS")
        sm = out["summary"]
        self.assertEqual(sm["windows"], 17)
        self.assertEqual(sm["total_bytes"], 1688)
        self.assertEqual(sm["relocation_qualified_windows"], 17)
        self.assertEqual(sm["raw_equal_windows_after"], 4)
        self.assertEqual(sm["non_relocation_diffs_total"], 0)
        self.assertEqual(sm["relocations_placed"], 58)
        self.assertEqual(sm["relocations_remaining"], 31)
        self.assertEqual(sm["shift8_controls_failed"], 58)
        self.assertEqual(sm["bitflip_controls_failed"], 17)
        self.assertEqual(sm["reversibility_verified"], 17)

    def test_placed_bodies_match_node115_with_four_100pct_raw_equal(self):
        doc = json.loads((PACKET / "comparison.json").read_text())
        placed_all = (PACKET / "placed.bin").read_bytes()
        target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        ttext = [s for s in sections(target) if s["name"] == ".text"][0]

        self.assertEqual(len(doc["records"]), 17)
        raw_eq = 0
        for rec in doc["records"]:
            s, sz = rec["start"], rec["size"]
            tbody = target[
                ttext["offset"] + s - ttext["address"] : ttext["offset"] + s - ttext["address"] + sz
            ]
            pbody = placed_all[rec["placed_offset"] : rec["placed_offset"] + sz]
            res = compare(pbody, tbody, rec["relocations"])
            self.assertTrue(res["relocation_qualified"], rec["id"])
            self.assertEqual(len(res["non_relocation_difference_offsets"]), 0, rec["id"])
            if not rec["relocations"]:
                self.assertEqual(pbody, tbody, rec["id"])
                raw_eq += 1
        self.assertEqual(raw_eq, 4)


if __name__ == "__main__":
    unittest.main()

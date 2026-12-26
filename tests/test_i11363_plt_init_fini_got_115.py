import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-002-i11363-plt-init-fini-got"
SHARD = ROOT / "research/data-windows/elf-plt-init-fini-got.json"
NODE = ROOT / "artifacts/node/115/hl-node"


class TestPltInitFiniGot115(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        manifest = PKT / "MANIFEST.sha256"
        lines = [ln.strip() for ln in manifest.read_text().splitlines() if ln.strip()]
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in lines if line.strip()}, {'README.md', 'build_and_verify.py', 'emit.rs', 'offline.txt', 'plt_init_fini_got.bin', 'source_shards.json'})
        for ln in lines:
            expected, rel = ln.split(None, 1)
            actual = hashlib.sha256((PKT / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"hash mismatch for {rel}")

    def test_forward_rebuild_and_controls_readonly(self) -> None:
        if not NODE.is_file():
            self.skipTest("Node #115 binary not present")
        tracked = sorted(p for p in PKT.iterdir() if p.is_file()) + [SHARD]
        before = {p: (p.stat().st_mtime_ns, hashlib.sha256(p.read_bytes()).hexdigest()) for p in tracked}
        r = subprocess.run(
            [sys.executable, "-O", "-B", str(PKT / "build_and_verify.py"), "--repo", str(ROOT), "--check"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r.returncode, 0, f"stderr:\n{r.stderr}\nstdout:\n{r.stdout}")
        self.assertIn("payload_bytes: 20840", r.stdout)
        self.assertIn("corruption_controls_rejected: 5/5", r.stdout)
        self.assertIn("exact_match: True", r.stdout)
        after = {p: (p.stat().st_mtime_ns, hashlib.sha256(p.read_bytes()).hexdigest()) for p in tracked}
        self.assertEqual(before, after, "--check mutated checked-in files")

    def test_shard_not_listed_and_no_self_overlaps(self) -> None:
        dw = json.loads((ROOT / "research/data-windows.json").read_text())
        # Every window is one that tools/byte_progress.py refuses (README), so the index must not name the shard.
        self.assertNotIn("research/data-windows/elf-plt-init-fini-got.json", dw["shards"])
        sh = json.loads(SHARD.read_text())
        wins = sh["data_windows"]
        self.assertEqual(len(wins), 311)
        by_sec: dict[str, list[tuple[int, int]]] = {}
        for w in wins:
            by_sec.setdefault(w["section"], []).append((w["address"], w["address"] + w["size"]))
        for sec, ivs in by_sec.items():
            ivs.sort()
            for (a1, b1), (a2, b2) in zip(ivs, ivs[1:]):
                self.assertLessEqual(b1, a2, f"overlap in {sec}: {hex(a1)}..{hex(b1)} vs {hex(a2)}..{hex(b2)}")


if __name__ == "__main__":
    unittest.main()

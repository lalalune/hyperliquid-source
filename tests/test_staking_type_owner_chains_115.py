"""Offline checks for RE-008-i3928-staking-type-owner-chains-115."""
import hashlib
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-i3928-staking-type-owner-chains-115"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

REVIEW_NODES = {
    0x3ef45b0: 23658,
    0x48045b0: 21490,
    0x597a430: 1309,
    0x59a2590: 1055,
}


def expected_log(recorded, reg):
    """Drop recorded non-staking graph-node lines only for review nodes now owned by staking at exact FDE extent."""
    moved_to_staking = set()
    for va, size in REVIEW_NODES.items():
        w = reg.get(va)
        if w is not None and w["component"] == "staking":
            if w["end"] - w["start"] != size:
                raise AssertionError(f"staking window {hex(va)} size {w['end'] - w['start']} != {size}")
            moved_to_staking.add(hex(va))
    out = []
    for line in recorded.splitlines(keepends=True):
        m = re.match(r"^graph node (0x[0-9a-f]+) +(\d+) B ", line)
        if m and m.group(1) in moved_to_staking:
            continue
        out.append(line)
    return "".join(out)


class StakingTypeOwnerChains115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-i3928-staking-type-owner-chains-115/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'graph.tsv', 'move.py', 'offline.log', 'readers.tsv', 'settled.tsv', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    @unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "node #115 binary required")
    def test_graph_and_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        reg = {w["start"]: w for w in byte_progress.load_registry(ROOT)["windows"] if w.get("target") == "node115"}
        recorded = (PACKET / "offline.log").read_text().split(chr(10), 1)[1]
        self.assertEqual(run.stdout, expected_log(recorded, reg))
        # Only verified staking owner moves among the four review nodes may drop their non-staking line;
        # a moved, resized or re-owned node still differs.
        for old, new in (("0x59a2590  1055 B", "0x59a2590  1056 B"), ("0x597a430", "0x597a431"),
                         ("0x376b250  1059 B foundation", "0x376b250  1059 B bridge")):
            self.assertIn(old, run.stdout)
            self.assertNotEqual(run.stdout.replace(old, new), expected_log(recorded, reg))


if __name__ == "__main__":
    unittest.main()

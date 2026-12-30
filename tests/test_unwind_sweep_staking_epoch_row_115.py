"""RE-002-i11364-unwind-sweep-staking-epoch-row: the kept record of 0x5b06790 equals the node, and changed records are refused."""
import hashlib
import importlib.util
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-002-i11364-unwind-sweep-staking-epoch-row"
SPEC = importlib.util.spec_from_file_location("staking_epoch_row_unwind_115", PACKET / "verify.py")
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


class StakingEpochRowUnwind115(unittest.TestCase):
    def test_manifest(self):
        listed = dict(reversed(line.split("  ", 1)) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines())
        self.assertEqual(set(listed), {p.name for p in PACKET.iterdir() if p.is_file()} - {"MANIFEST.sha256"})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11364-unwind-sweep-staking-epoch-row/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'build.py', 'compiled.jsonl', 'offline.log', 'results.tsv', 'verify.py'])
        for name, digest in listed.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_record_equals_the_node(self):
        rows = [line.split("\t") for line in mod.main().splitlines()[1:]]
        self.assertEqual([r[:2] for r in rows], [["0x5b06790", "equal"]])


if __name__ == "__main__":
    unittest.main()

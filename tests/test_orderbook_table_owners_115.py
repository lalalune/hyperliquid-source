"""RE-006 issue 3915: RE-001 jump tables carry the owner of their consumer function."""
import hashlib
import io
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-006-i3915-orderbook-table-owners'
sys.path[:0] = [str(PACKET)]
import owners  # noqa: E402


class OrderbookTableOwners115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-i3915-orderbook-table-owners/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'moves.tsv', 'offline.log', 'owners.py'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_moves_in_place(self):
        out = io.StringIO()
        with redirect_stdout(out):
            owners.check()
        self.assertIn('moves.tsv rows in place 60', out.getvalue())


if __name__ == '__main__':
    unittest.main()

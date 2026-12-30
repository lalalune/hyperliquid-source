"""Check the saved serde decoder packet of node #115: digests, windows, shard and offline lock file."""
import hashlib
import json
import runpy
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
before = runpy.run_path(str(ROOT / 'research/work-items/RE-001-node115-four-list-owner-moves/owner_moves.py'))['before']  # owners of that packet's rows before it moved them
l1_shared_before = runpy.run_path(str(ROOT / "research/work-items/RE-001-node115-l1-shared-binary-inventory/l1_shared_moves.py"))["before"]  # owners before the moves of that packet
PKT = ROOT / 'research/work-items/RE-002-node115-serde-family-b'


class SerdeFamilyB115(unittest.TestCase):
    def test_manifest_and_lock(self):
        rows = [x.split('  ', 1) for x in (PKT / 'MANIFEST.sha256').read_text().splitlines()]
        have = {p.relative_to(PKT).as_posix() for p in PKT.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual({p for _, p in rows}, have - {'MANIFEST.sha256'})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-serde-family-b/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'build.sh', 'builds.txt', 'census.json', 'census.py', 'discover.py', 'extra.tsv', 'functions.tsv', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/b/Cargo.toml', 'harness/b/src/main.rs', 'harness/l/Cargo.toml', 'harness/l/src/action_variants.rs', 'harness/l/src/agents.rs', 'harness/l/src/book.rs', 'harness/l/src/bridge.rs', 'harness/l/src/content.rs', 'harness/l/src/exch.rs', 'harness/l/src/lib.rs', 'harness/l/src/misc.rs', 'harness/l/src/oracle_hip3.rs', 'harness/l/src/records.rs', 'harness/l/src/small.rs', 'harness/l/src/spot_evm.rs', 'harness/l/src/trackers.rs', 'harness/l/src/votes.rs', 'harness/u/Cargo.toml', 'harness/u/src/lib.rs', 'laneb/README.md', 'laneb/laneb.py', 'laneb/offline.log', 'laneb/variants.py', 'offline.log', 'report.py'])
        for want, path in rows:
            self.assertEqual(hashlib.sha256((PKT / path).read_bytes()).hexdigest(), want, path)
        self.assertNotIn('registry+', (PKT / 'harness/Cargo.lock').read_text())

    def test_windows_and_shard(self):
        doc = json.loads((PKT / 'census.json').read_text())
        shard = before(l1_shared_before(json.loads((ROOT / 'research/byte-windows/serde-family-b.json').read_text())['windows']))
        def census_entry(w):
            # A later link packet may re-point a window and keep this packet's entry as prior_candidate.
            while w and 'RE-002-node115-serde-family-b/' not in w['evidence']:
                w = w.get('prior_candidate')
            return w
        self.assertEqual([(w['start'], w['end'], w['component'], w['body_sha256']) for w in doc['windows']],
                         [(w['start'], w['end'], w['component'], census_entry(w)['source']['body_sha256'])
                          for w in shard])
        if (ROOT / 'artifacts/node/115/hl-node').is_file():
            out = subprocess.run([sys.executable, '-B', str(PKT / 'census.py'), '--verify'], capture_output=True, text=True, check=True).stdout
            self.assertIn(f"verified {len(shard)} windows {doc['bytes_total']} bytes", out)


if __name__ == '__main__':
    unittest.main()

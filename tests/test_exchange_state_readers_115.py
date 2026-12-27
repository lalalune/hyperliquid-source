"""Recheck the RE-010-i3919-exchange-state-readers packet against node #115 and the window registry."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / 'research/work-items/RE-010-i3919-exchange-state-readers'


class ExchangeStateReaders(unittest.TestCase):
    def test_manifest_and_vendored_sources(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-i3919-exchange-state-readers/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'build.sh', 'census.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/b/Cargo.toml', 'harness/b/src/main.rs', 'harness/l/Cargo.toml', 'harness/l/src/action_variants.rs', 'harness/l/src/agents.rs', 'harness/l/src/book.rs', 'harness/l/src/bridge.rs', 'harness/l/src/exch.rs', 'harness/l/src/exchange.rs', 'harness/l/src/family.rs', 'harness/l/src/lib.rs', 'harness/l/src/locus.rs', 'harness/l/src/misc.rs', 'harness/l/src/oracle_hip3.rs', 'harness/l/src/records.rs', 'harness/l/src/small.rs', 'harness/l/src/spot_evm.rs', 'harness/l/src/trackers.rs', 'harness/l/src/votes.rs', 'harness/u/Cargo.toml', 'harness/u/src/lib.rs', 'offline.log', 'plan.json', 'replay.py'])
        for line in (PKT / 'MANIFEST.sha256').read_text().splitlines():
            want, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), want, rel)
        self.assertNotIn('registry+', (PKT / 'harness/Cargo.lock').read_text())

    def test_bodies_match_the_target(self):
        out = subprocess.run([sys.executable, '-B', str(PKT / 'replay.py'), '--verify'], capture_output=True, text=True, check=True).stdout
        doc = json.loads((PKT / 'census.json').read_text())
        self.assertIn(f"verified {doc['windows_total']} windows {doc['bytes_total']} bytes", out)

    def test_registry_holds_exactly_the_census(self):
        doc = json.loads((PKT / 'census.json').read_text())
        index = json.loads((ROOT / 'research/byte-windows.json').read_text())
        rows = [w for s in index['shards'] for w in json.loads((ROOT / s).read_text())['windows'] if w['id'].startswith('node115-exchange-statewalk-')]
        self.assertEqual(sorted((w['start'], w['end'], w['component']) for w in rows),
                         [(w['start'], w['end'], w['component']) for w in doc['windows']])


if __name__ == '__main__':
    unittest.main()

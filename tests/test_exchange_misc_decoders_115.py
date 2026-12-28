"""Recheck the RE-010-i3919-exchange-misc-readers packet against node #115 and the window registry."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / 'research/work-items/RE-010-i3919-exchange-misc-readers'


class ExchangeMiscReaders(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-i3919-exchange-misc-readers/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'build.sh', 'census.json', 'offline.log', 'plan.json', 'replay.py', 'stage.py'])
        for line in (PKT / 'MANIFEST.sha256').read_text().splitlines():
            want, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), want, rel)

    def test_bodies_match_the_target(self):
        out = subprocess.run([sys.executable, '-B', str(PKT / 'replay.py'), '--verify'], capture_output=True, text=True, check=True).stdout
        self.assertIn('verified 5 windows 33921 bytes', out)

    def test_extents_are_unwind_extents(self):
        code = ('import runpy, json, sys; m = runpy.run_path(sys.argv[1]); t = m["census"].Target()\n'
                'for w in json.load(open(sys.argv[2]))["windows"]:\n'
                '    assert t.fde[w["start"]] == w["end"] and not {w["start"] - 1, w["start"] + 1} & set(t.fde)')
        subprocess.run([sys.executable, '-B', '-c', code, str(PKT / 'replay.py'), str(PKT / 'census.json')], check=True)

    def test_registry_holds_exactly_the_census(self):
        doc = json.loads((PKT / 'census.json').read_text())
        index = json.loads((ROOT / 'research/byte-windows.json').read_text())
        rows = [w for s in index['shards'] for w in json.loads((ROOT / s).read_text())['windows'] if w['id'].startswith('node115-exchange-miscread-')]
        self.assertEqual(sorted((w['start'], w['end'], w['component']) for w in rows),
                         [(w['start'], w['end'], w['component']) for w in doc['windows']])


if __name__ == '__main__':
    unittest.main()

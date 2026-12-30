"""Node #115, real UrlQuery receiver at the EVM forwarder's query call."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
D = ROOT / 'research/work-items/RE-011-i3922-forward-query'


class ForwardQuery115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3922-forward-query/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'build.sh', 'compiler.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'object.bin', 'offline.log', 'records.json', 'unit.py', 'verify.py', 'witness.json'])
        manifest = (D / 'MANIFEST.sha256').read_text().splitlines()
        self.assertGreaterEqual(len(manifest), 10)
        for line in manifest:
            digest, name = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((D / name).read_bytes()).hexdigest(), digest, name)

    def test_target_and_corruptions(self):
        proc = subprocess.run([sys.executable, '-B', str(D / 'verify.py'), '--self-test'],
                              cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn('299 bytes, 267 raw, 263 equal outside 9 fields', proc.stdout)
        self.assertEqual(proc.stdout.count('rejected '), 5)

    def test_callers_and_actual_receiver(self):
        r, = json.loads((D / 'records.json').read_bytes())['records']
        self.assertEqual((r['start'], r['end']), (0x17094b0, 0x17095db))
        self.assertEqual([(c['call'], c['target']) for c in r['caller_edges']],
                         [(0x17491da, 0x5d02040), (0x17491f6, 0x17094b0),
                          (0x1749247, 0x5d02200), (0x174b8c9, 0x174ed40)])
        self.assertEqual(r['bindings'][0]['source']['size'], 534)
        self.assertEqual(r['bindings'][0]['target_size'], 528)
        self.assertEqual(r['bindings'][5]['target_data']['line'], 3168)
        saved = json.loads((D / 'compiler.json').read_bytes())
        self.assertEqual(saved['control']['size'], 118)
        self.assertIn('Serializer$LT$T$GT$11append_pair', saved['symbol'])
        self.assertIn('two identical links ' + saved['link_sha256'], (D / 'offline.log').read_text())
        self.assertEqual((D / 'object.bin').read_bytes(), bytes.fromhex(saved['source_hex']))


if __name__ == '__main__':
    unittest.main()

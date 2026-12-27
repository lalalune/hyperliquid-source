"""RE-010 #3912. The reader can match even if the diagnostic behind a slice differs."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / 'research/work-items/RE-010-i3912-action-wire-reader-strings'
SHARD = ROOT / 'research/data-windows/fp-action-wire-reader-strings.json'


class ReaderStrings(unittest.TestCase):
    def test_target(self):
        proc = subprocess.run([sys.executable, '-B', str(P / 'strings.py')], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(proc.stdout, (P / 'offline.log').read_text())
        self.assertIn('29 objects, 543 bytes, 72 controls rejected', proc.stdout)

    def test_slice_bindings(self):
        index = json.loads((ROOT / 'research/data-windows.json').read_bytes())
        self.assertEqual(index['shards'].count(SHARD.relative_to(ROOT).as_posix()), 1)
        for path in (SHARD, P / 'strings.json', P / 'strings.bin'):
            self.assertEqual(index['evidence_sha256'][path.relative_to(ROOT).as_posix()], sha256(path.read_bytes()).hexdigest())
        rows = json.loads((P / 'strings.json').read_bytes())['records']
        windows = json.loads(SHARD.read_bytes())['data_windows']
        blob = (P / 'strings.bin').read_bytes()
        texts = {r['address']: r['text'] for r in rows if not r['relocations']}
        self.assertEqual(len(texts), 22)
        self.assertEqual(texts[0x5e78f6], 'struct variant Hip3DeployAction::SetPerpAnnotation with 5 elements')
        self.assertEqual(sum(len(r['users']) for r in rows if not r['relocations']), 64)
        self.assertEqual(len({u[0] for r in rows for u in r['users']}), 14)
        pos = 0
        for i, (r, w) in enumerate(zip(rows, windows, strict=True)):
            self.assertEqual((w['component'], w['address'], w['source']['offset']), ('action-wire', r['address'], pos))
            data = blob[pos:pos+w['size']]
            self.assertEqual(sha256(data).hexdigest(), w['target_body_sha256'])
            if r['relocations']:
                self.assertEqual(w['relocations']['pointer'], ['records', i, 'relocations'])
                dest = r['relocations'][0]['addend']
                self.assertEqual(texts[dest], r['text'])
                self.assertEqual(data, struct.pack('<QQ', 0, len(texts[dest].encode())))
            else:
                self.assertIsNone(w['relocations'])
                self.assertEqual(data, r['text'].encode())
            pos += len(data)
        self.assertEqual(pos, len(blob))

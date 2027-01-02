"""RE-009 issue 3923: remaining &dyn Visit item descriptors of the abci state-root visitors as data windows."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-009-node115-abci-visit-descriptors'
SHARD = ROOT / 'research/data-windows/fp-abci-visit-descriptors.json'
sys.path[:0] = [str(PACKET), str(ROOT / 'tools')]
import visitdesc  # noqa: E402
import byte_progress  # noqa: E402


class AbciVisitDescriptors115(unittest.TestCase):
    def test_manifest(self):
        for line in (PACKET / 'MANIFEST.sha256').read_text(encoding='utf-8').splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_records_against_target_and_model(self):
        doc, kept, model = visitdesc.verify()
        self.assertEqual(len(kept), 1378)
        self.assertEqual(len(model['layouts']), 93)
        self.assertEqual({r['state'] for r in doc['records']}, {'kept', 'covered', 'misframed'})

    def test_shard_rows_compare(self):
        node = visitdesc.Node()
        dyn = dict(node.rela)
        model = (PACKET / 'model.bin').read_bytes()
        doc = json.loads((PACKET / 'candidates.json').read_text(encoding='utf-8'))
        rows = json.loads(SHARD.read_text(encoding='utf-8'))['data_windows']
        self.assertEqual(len(rows), 1378)
        for w in rows:
            r = doc['records'][w['relocations']['pointer'][1]]
            self.assertEqual(int(r['address'], 16), w['address'])
            src = model[w['source']['offset']:w['source']['offset'] + 40]
            out = byte_progress.compare_data(src, node.read(w['address'], 40), r['relocations'], dyn, w['address'])
            self.assertTrue(out['raw_equal'], w['id'])
            self.assertEqual(w['component'], 'abci')
            self.assertNotIn('dependency', w)

    @unittest.skipUnless(shutil.which('rustc') and subprocess.run(['rustc', '+1.95.0', '--version'], capture_output=True).returncode == 0,
                         'rustc 1.95.0 not installed')
    def test_model_rebuild(self):
        with tempfile.TemporaryDirectory() as d:
            subprocess.run(visitdesc.RUSTC + ['-o', d + '/model.o', str(PACKET / 'crate/src/lib.rs')], check=True)
            saved = (PACKET / 'model.bin').read_bytes(), (PACKET / 'model.json').read_text(encoding='utf-8')
            try:
                visitdesc.objects(d)
                self.assertEqual((PACKET / 'model.bin').read_bytes(), saved[0])
                self.assertEqual((PACKET / 'model.json').read_text(encoding='utf-8'), saved[1])
            finally:
                (PACKET / 'model.bin').write_bytes(saved[0])
                (PACKET / 'model.json').write_text(saved[1], encoding='utf-8')


if __name__ == '__main__':
    unittest.main()

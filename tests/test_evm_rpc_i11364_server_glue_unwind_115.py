import hashlib
import json
import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / 'research/work-items/RE-001-i11364-evm-rpc-server-glue-unwind'
TARGET = ROOT / 'artifacts/node/115/hl-node'


class EvmRpcServerGlueUnwind115Test(unittest.TestCase):
    def test_manifest(self):
        for line in (PKT / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PKT / name).read_bytes()).hexdigest(), digest, name)

    def test_measurements(self):
        m = json.loads((PKT / 'measurements.json').read_text())
        rows = m['rows']
        self.assertEqual(m['source_packet'], 'RE-011-i3922-jsonrpsee-server-glue')
        self.assertEqual(len(rows), 19)
        self.assertTrue(all(r['fde']['normalized_equal'] and r['cie']['normalized_equal'] for r in rows))
        self.assertTrue(all(r['copies_equal'] >= 1 for r in rows))
        self.assertEqual({r['cie_va'] for r in rows}, {'0x103d604'})
        lsdas = [r['lsda'] for r in rows if r['lsda']]
        self.assertEqual((len(lsdas), sum(x['raw_equal'] for x in lsdas), sum(x['size'] for x in lsdas)), (19, 19, 1204))
        src = ROOT / 'research/work-items/RE-011-i3922-jsonrpsee-server-glue/records.json'
        recs = json.loads(src.read_text())['records']
        self.assertEqual(sorted(r['start'] for r in rows), sorted(hex(r['start']) for r in recs))

    @unittest.skipUnless(os.environ.get('HL_UNWIND_REBUILD') and TARGET.is_file() and shutil.which('cargo'),
                         'harness rebuild (about three minutes): set HL_UNWIND_REBUILD=1')
    def test_rebuild(self):
        run = subprocess.run([sys.executable, '-B', str(PKT / 'unwind.py')], cwd=ROOT,
                             capture_output=True, text=True, check=True)
        self.assertIn(run.stdout, (PKT / 'offline.log').read_text())


if __name__ == '__main__':
    unittest.main()

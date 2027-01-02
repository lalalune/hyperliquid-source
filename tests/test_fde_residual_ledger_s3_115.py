import importlib.util, json, subprocess, sys, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-fde-residual-ledger-s3'
spec = importlib.util.spec_from_file_location('fde_residual_ledger_s3', PACKET / 'snapshot.py')
snap = importlib.util.module_from_spec(spec)
spec.loader.exec_module(snap)
ledger = snap.ledger


class FdeResidualLedgerSnapshot3(unittest.TestCase):
    def test_output_paths_point_at_this_packet(self):
        self.assertEqual(ledger.HERE, PACKET)
        self.assertEqual(ledger.PROJECTION, PACKET / 'registry-projection.tsv')

    def test_recorded_outputs_reproduce_from_projection(self):
        summary = json.loads((PACKET / 'summary.json').read_text(encoding='utf-8'))
        registry = ledger.load_projection()
        result, tsv = ledger.classify((ROOT / ledger.TARGET).read_bytes(), registry)
        saved = dict(summary)
        saved.pop('registry')
        self.assertEqual(saved, json.loads(json.dumps(result)))
        self.assertEqual((PACKET / 'residual.tsv').read_bytes(), tsv)
        self.assertEqual(ledger.project(registry), (PACKET / 'registry-projection.tsv').read_bytes())

    def test_snapshot2_files_untouched_and_delta_reproduces(self):
        r = subprocess.run([sys.executable, '-B', str(PACKET / 'delta.py')], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        delta = json.loads((PACKET / 'delta.json').read_text(encoding='utf-8'))
        self.assertEqual(delta['registry']['s2'][:9], '669b7cdf0')
        self.assertEqual(delta['classes']['uncompared']['extents']['s3'], 38588)
        self.assertEqual(delta['exact_window_first_party_extents']['s3'], 12966)


if __name__ == '__main__':
    unittest.main()

"""Rule (g)/(h) regression controls for six low-VA Node #115 forwarder FDEs. MIT."""
import copy
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-011-i3922-forwarder-compiler-restoration'
WAVE1 = 'research/work-items/RE-011-i3922-evm-rpc-relocations-wave1-115/comparison.json'
spec = importlib.util.spec_from_file_location('restore_forwarder', PACKET / 'verify.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class ForwarderCompilerRestoration(unittest.TestCase):
    def test_pinned_compiler_bytes_and_destination_negatives(self):
        m.run()

    def test_registry_retains_compiler_candidate(self):
        registry = json.loads((ROOT / 'research/byte-windows/fp-evm-rpc.json').read_text())
        original = m.base.load_records()
        for start in m.STARTS:
            hits = [w for w in registry['windows'] if w['start'] == start]
            self.assertEqual(len(hits), 1)
            row = next(r for r in original['records'] if r['start'] == start)
            # Wave 1 keeps the compiler row as prior_candidate when its placed body is active.
            window = hits[0].get('prior_candidate', hits[0])
            self.assertEqual(window['source']['path'], m.ORIGINAL.relative_to(ROOT).as_posix() + '/bodies.bin')
            self.assertEqual(window['source']['offset'], row['source_offset'])
            self.assertEqual(window['source']['body_sha256'], row['source_body_sha256'])
            self.assertNotIn('prior_candidate', window)
            if window is not hits[0]:
                for key in ('id', 'start', 'end', 'target_body_sha256'):
                    self.assertEqual(hits[0][key], window[key])
                self.assertEqual(hits[0]['evidence'], WAVE1)
            self.assertIn('relocations', window)

    def test_masked_callee_alias_is_rejected(self):
        records = json.loads((PACKET / 'records.json').read_text())['records']
        row = copy.deepcopy(next(r for r in records if r['start'] == 0x174D300))
        maps = row['relocation_map']
        first = maps[0]
        different = next(x for x in maps if x['destination'] != first['destination'])
        different['symbol'] = first['symbol']
        binary = m.base.BINARY.read_bytes()
        body = m.base.va_bytes(binary, m.base.sections(binary), row['start'], row['size'])
        with self.assertRaisesRegex(ValueError, 'non-bijective'):
            m.validate_map(row, body)


if __name__ == '__main__':
    unittest.main()

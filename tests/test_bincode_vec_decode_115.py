"""Target-grounded checks for RE-005-node115-bincode-vec-decode (no compiler needed)."""
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-005-node115-bincode-vec-decode'
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, load_registry  # noqa: E402

# Other packets also have a verify.py, so do not import this one under that shared name.
_SPEC = importlib.util.spec_from_file_location('bincode_vec_decode_verify', PACKET / 'verify.py')
verify = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(verify)


class BincodeVecDecode115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = verify.Image()
        cls.records, cls.totals, cls.linked = verify.check(cls.image)
        cls.rebuilt = bytes.fromhex((PACKET / 'rebuilt.hex').read_text())

    def test_every_window_is_a_complete_fde_with_no_unmasked_difference(self):
        self.assertEqual(len(self.records), 18)
        self.assertEqual(self.totals, {'bytes': 9777, 'raw': 9294, 'raw_windows': 3})
        for rec in self.records:
            self.assertEqual(self.image.fdes[rec['start']], rec['end'])
            self.assertEqual(rec['component'], 'serialization')

    def test_relocated_fields_reach_the_named_functions(self):
        self.assertEqual(self.linked, 105)
        vec = [r for r in self.records if r['family'] == 'vec']
        self.assertEqual(len(vec), 15)
        for rec in vec:
            roles = [r['role'] for r in rec['relocations']]
            self.assertEqual(roles, ['length', 'malloc', 'grow_one', 'sdallocx', 'location', 'sub_overflow',
                                     'handle_error', 'sdallocx', 'unwind_resume'])
            length = rec['relocations'][0]['destination']
            # Each decoder calls the u64 varint decoder of its own code region.
            self.assertEqual(length, 0x2cd7ac0 if rec['start'] < 0x3000000 else 0x5821250)
            self.assertEqual(rec['relocations'][4]['location'], 'z_forks/bincode-fork/src/de/decoder.rs:93:13')

    def test_reservation_bound_tracks_the_element_size(self):
        for rec in self.records:
            if rec['family'] != 'vec':
                continue
            target = self.image.body(rec['start'])
            bound = (1 << 20) // rec['element_size']
            # cmp $bound,%rbp or cmp $bound,%r12: the decoded length against 1 MiB / size_of::<T>().
            forms = [prefix + struct.pack('<I', bound) for prefix in (b'\x48\x81\xfd', b'\x49\x81\xfc')]
            self.assertEqual(sum(target.count(form) for form in forms), 1, hex(rec['start']))

    def test_instances_are_not_interchangeable(self):
        """A rebuilt body of one element layout must not qualify for another layout's window."""
        by_layout = {}
        for rec in self.records:
            by_layout.setdefault((rec['family'], rec['element_size'], rec['element_align']), rec)
        reps = list(by_layout.values())
        for rec in self.records:
            target = self.image.body(rec['start'])
            for other in reps:
                if other['source_offset'] == rec['source_offset']:
                    continue
                body = self.rebuilt[other['source_offset']:other['source_offset'] + other['bytes']]
                if len(body) != len(target):
                    continue
                self.assertFalse(compare(body, target, other['relocations'])['relocation_qualified'])

    def test_registered_windows_match_the_records(self):
        registry = load_registry(ROOT)
        windows = {w['start']: w for w in registry['windows']}
        for name in ('records.json', 'rebuilt.hex'):
            path = f'research/work-items/{PACKET.name}/{name}'
            self.assertEqual(registry['evidence_sha256'][path], hashlib.sha256((ROOT / path).read_bytes()).hexdigest())
        own = 0
        for rec in self.records:
            # Other packets registered some of these decoders first. Each address has one owner.
            window = windows[rec['start']]
            self.assertEqual(window['target_body_sha256'], rec['target_body_sha256'])
            self.assertEqual((window['start'], window['end'], window['component']),
                             (rec['start'], rec['end'], 'serialization'))
            if window['id'] == rec['id']:
                own += 1
                source = window['source']
                if source['path'].endswith('RE-005-node115-serialization-relocation-fields/placed.bin'):
                    source = window['prior_candidate']['source']
                self.assertEqual(source['body_sha256'], rec['source_body_sha256'])
            self.assertNotIn('dependency', window)
        self.assertGreater(own, 0)

    def test_manifest(self):
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split('  ')
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == '__main__':
    unittest.main()

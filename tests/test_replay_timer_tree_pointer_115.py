import hashlib
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import replay_timer_tree_pointer_115 as evidence


class ReplayTimerTreePointer115Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = (ROOT / 'artifacts/node/115/hl-node').read_bytes()

    def test_target_identity_and_tree_context_flow(self):
        self.assertEqual(hashlib.sha256(self.target).hexdigest(), evidence.SHA)
        result = evidence.verify(self.target)
        self.assertEqual(len(result['context_flow']), 12)
        self.assertEqual(result['windows']['tree_callback']['start_va'], 0x51520f0)
        self.assertFalse(result['component_gate_changed'])

    def test_every_anchor_mutation_is_rejected(self):
        for va, encoded in evidence.ANCHORS.items():
            with self.subTest(va=hex(va)):
                changed = bytearray(self.target)
                spans = [s for s in evidence.sections(self.target) if s['type'] != 8
                         and s['address'] <= va
                         and va + len(bytes.fromhex(encoded)) <= s['address'] + s['size']]
                self.assertEqual(len(spans), 1)
                offset = spans[0]['offset'] + va - spans[0]['address']
                changed[offset] ^= 1
                with self.assertRaises(ValueError):
                    evidence.verify(bytes(changed), authenticate=False)

    def test_exact_type_controls(self):
        class BytesSub(bytes):
            pass

        for bad in ('x', None, 1, 1.5, bytearray(self.target),
                    BytesSub(self.target), memoryview(self.target)):
            with self.subTest(bad=type(bad).__name__):
                with self.assertRaisesRegex(ValueError, 'exact bytes'):
                    evidence.verify(bad, authenticate=False)
                with self.assertRaisesRegex(ValueError, 'exact bytes'):
                    evidence.verify_windows(bad)
        # The digest gate is an exact bool: falsy spellings must
        # not silently skip authentication, truthy non-bools must
        # not spell it either.
        for bad_auth in (0, '', None, [], 1, 'yes'):
            with self.subTest(authenticate=repr(bad_auth)):
                with self.assertRaisesRegex(ValueError, 'exact bool'):
                    evidence.verify(self.target, authenticate=bad_auth)
        secs = evidence.sections(self.target)
        for bad_start in (True, float(0x5afa030), '0x5afa030', None):
            with self.subTest(start=repr(bad_start)):
                with self.assertRaisesRegex(ValueError, 'exact integers'):
                    evidence.decode(self.target, bad_start, 0x5afa1ee, secs)
        with self.assertRaisesRegex(ValueError, 'exact list'):
            evidence.decode(self.target, 0x5afa030, 0x5afa1ee, None)
        # Exact spellings still verify.
        self.assertEqual(
            evidence.verify(self.target, authenticate=False)['target_sha256'],
            evidence.SHA)


class TamperedPinnedConstantsTests(unittest.TestCase):
    def test_tampered_pinned_constants_refused_2045(self):
        # ANCHORS={} returned a report with no anchor evidence
        # beside the pointer-identity claim; FDE_SPECS={}
        # returned no windows from verify_windows; a rebound
        # SHA was reported as the node #115 identity.
        saved = (evidence.SHA, evidence.FDE_SPECS, evidence.ANCHORS)
        try:
            for field, bad in (('SHA', '0' * 64),
                               ('FDE_SPECS', {}),
                               ('ANCHORS', {})):
                setattr(evidence, field, bad)
                try:
                    with self.assertRaisesRegex(
                            ValueError, 'not the pinned value'):
                        evidence.verify(b'not node115')
                finally:
                    setattr(evidence, field,
                            saved[('SHA', 'FDE_SPECS',
                                   'ANCHORS').index(field)])
            evidence.FDE_SPECS = {}
            with self.assertRaisesRegex(ValueError, 'not the pinned value'):
                evidence.verify_windows(b'not node115')
        finally:
            evidence.SHA, evidence.FDE_SPECS, evidence.ANCHORS = saved
        # Intact constants keep the original outcome.
        with self.assertRaisesRegex(ValueError, 'digest mismatch'):
            evidence.verify(b'not node115')


if __name__ == '__main__':
    unittest.main()

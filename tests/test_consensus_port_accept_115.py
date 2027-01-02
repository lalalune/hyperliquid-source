"""RE-012 #3927. Compare the consensus accept witness with authenticated node #115."""
import contextlib
from copy import deepcopy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import unittest

PACKET = Path('research/work-items/RE-012-i3927-consensus-port-accept')
spec = importlib.util.spec_from_file_location('consensus_accept', PACKET / 'verify.py')
accept = importlib.util.module_from_spec(spec)
spec.loader.exec_module(accept)


class ConsensusPortAccept(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = accept.ListenerImage()
        cls.doc = json.loads((PACKET / 'records.json').read_bytes())
        cls.refs = json.loads((PACKET / 'bindings.json').read_bytes())
        cls.body = (PACKET / 'body.bin').read_bytes()

    def test_complete_replay(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            placed = accept.validate(self.doc, self.body, self.refs, self.node)
        self.assertEqual(output.getvalue(), (PACKET / 'offline.log').read_text(encoding='utf-8'))
        self.assertEqual(placed, (PACKET / 'placed.bin').read_bytes())
        self.assertEqual(len(placed), 3659)
        self.assertEqual(hashlib.sha256(placed).hexdigest(),
                         'd1ec5f7dcbdd2d86aa75c88a47170efdab7c542907a58e45627e7c39ce027e95')

    def test_displaced_binding_and_bad_tls_opcode(self):
        refs = deepcopy(self.refs)
        refs['387']['base'] += 8
        with self.assertRaisesRegex(ValueError, 'binding ledger'):
            accept.validate(self.doc, self.body, refs, self.node)
        altered = bytearray(self.body)
        altered[1517] ^= 1
        with self.assertRaisesRegex(ValueError, 'TLS'):
            accept.place(self.doc, altered, self.refs)

    def test_wrong_unwind_and_table(self):
        for field in ('lsda', 'cfa'):
            doc = deepcopy(self.doc)
            doc['unwind'][field] += '00'
            with self.assertRaisesRegex(ValueError, 'unwind'):
                accept.port.check(doc, self.body, self.node, quiet=True)
        doc = deepcopy(self.doc)
        table = next(f['table'] for f in doc['fields'] if 'table' in f)
        table[0] += 1
        with self.assertRaisesRegex(ValueError, 'dispatch table'):
            accept.port.check(doc, self.body, self.node, quiet=True)

    def test_checkout_specific_symbol_hashes(self):
        old = b'_ZN4name17h0123456789abcdefE'
        new = b'_ZN4name17hfedcba9876543210E'
        pair = b'","'.join((old, old))
        accept.compare_records(pair.replace(old, new), pair)
        for wrong in (pair.replace(old, new, 1), pair.replace(b'name', b'fake')):
            with self.assertRaisesRegex(ValueError, 'records.json'):
                accept.compare_records(wrong, pair)

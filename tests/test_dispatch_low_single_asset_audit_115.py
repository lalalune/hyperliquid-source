"""Offline controls for the unregistered #115 allocator experiment."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
PACKET=ROOT/'research/work-items/RE-010-node115-dispatch-low-single-asset-audit'
spec=importlib.util.spec_from_file_location('single_asset_audit',PACKET/'verify.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class SingleAssetAudit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records=json.loads((PACKET/'records.json').read_text())

    def test_target_replay(self):
        actual=m.analyze(self.records['builds'])
        for k in actual:self.assertEqual(actual[k],self.records[k])

    def test_contexts_are_not_interchangeable(self):
        a,b=self.records['records']
        with self.assertRaisesRegex(ValueError,'DEX projection'):
            m.validate_target(bytes.fromhex(a['target_hex']),a['start'],b['dex_offset'])

    def test_all_target_edges_reject_redirection(self):
        for r in self.records['records']:
            for off,_,_ in m.FIELDS:
                code=bytearray.fromhex(r['target_hex']);code[off]^=1
                with self.assertRaisesRegex(ValueError,'target call destination'):
                    m.validate_target(code,r['start'],r['dex_offset'])

    def test_wrong_compiler_body_rejected(self):
        import copy
        builds=copy.deepcopy(self.records['builds'])
        b=bytearray.fromhex(builds['system-control']['body_hex']);b[200]^=1
        builds['system-control']['body_hex']=b.hex()
        with self.assertRaisesRegex(ValueError,'compiler body'):m.analyze(builds)

    def test_compiled_fields_reject_kind_and_destination_changes(self):
        import copy
        for built in self.records['builds'].values():
            for i in range(len(built['fields'])):
                for key, value, error in [('kind', 1, 'compiled relocation kind'),
                                          ('destination', built['fields'][i]['destination'] + 1,
                                           'compiled call destination')]:
                    bad = copy.deepcopy(built)
                    bad['fields'][i][key] = value
                    with self.assertRaisesRegex(ValueError, error):
                        m.validate_compiled(bad)

    def test_target_call_kinds_reject_opcode_changes(self):
        for r in self.records['records']:
            for off, _, _ in m.FIELDS:
                code = bytearray.fromhex(r['target_hex'])
                code[off-1] ^= 1
                with self.assertRaisesRegex(ValueError, 'wrong call opcode'):
                    m.validate_target(code, r['start'], r['dex_offset'])

    def test_no_credit_for_control(self):
        self.assertEqual(self.records['registered_windows'],0)
        self.assertFalse(self.records['identity_gate_changed'])
        for r in self.records['records']:
            self.assertEqual(r['comparisons']['jemalloc']['status'],'extent-mismatch')
            self.assertTrue(r['comparisons']['system-control']['status'].startswith('rejected:'))

if __name__=='__main__':unittest.main()

"""Emit exactness tests for action-wire-signing-digest-115.

The emit packet writer used to emit fabricated evidence as if the
reconstruction had produced it (see the cases below: tab/newline
cells breaking TSV structure, None/bool/float/bytes stringified,
ragged rows, duplicate headers, NaN/tuple/int-key JSON rewritten
or invalid). These tests pin the hardened behaviour sibling tools
in this repo already enforce: a well-formed packet renders
byte-for-byte as before, anything else is refused with ValueError
before it can fabricate packet records.
"""
import importlib
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

MODULE = 'action_wire_signing_digest_115'

def call(mod, tmp, payload):
    out = Path(tmp) / "out"; out.mkdir(parents=True, exist_ok=True)
    mod.emit(out, *payload)
    return {p.name: p.read_bytes() for p in sorted(out.iterdir())}


def make_payload(mod, labels=None, specs=None, stats=None, negatives=None,
                 equivalent=None, lines=None):
    from types import SimpleNamespace as NS
    return (None,
            [b"alpha"] if labels is None else labels,
            [] if specs is None else specs,
            {"cases": 1} if stats is None else stats,
            [] if negatives is None else negatives,
            [] if equivalent is None else equivalent,
            {"cases.tsv": ["a\tb\t0\t0\t1\td\tok"]} if lines is None else lines,
            NS(real_extra=[]))



class EmitExactTests(unittest.TestCase):
    def setUp(self):
        self.mod = importlib.import_module(MODULE)

    def test_exact_packet_renders_as_before(self):
        mod = self.mod
        POS = make_payload(mod)
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(call(mod, tmp, POS), {'actions.tsv': b'action\twrapper\tcid_offset\tselector_labels\tsteps_zero_record\tencode_type\n', 'callees.tsv': b'target\tbytes\n', 'cases.tsv': b'action\tmode\tindex\tchain_index\tchain_id\tdigest\tresult\na\tb\t0\t0\t1\td\tok\n', 'equivalent-mutants.tsv': b'mutant\taddress\treason\n', 'labels.tsv': b'index\tlabel\n0\talpha\n', 'layouts.tsv': b'action\twrapper\thash_fn\tbuilder\tslot\tstatus\tfield_index\tfield\ttype_kind\trecord_offset\treads\n', 'measure.json': b'{\n "cases": 1,\n "equivalent": 0,\n "negative_controls": 0,\n "negative_detected": 0\n}\n', 'negatives.tsv': b'control\tdetail\tresult\n', 'selectors.tsv': b'action\twrapper\tfield\tvalue\tlabel\n', 'summary.json': b'{\n "actions_found": 0,\n "actions_resolved": 0,\n "cases": 1,\n "labels": [\n  "alpha"\n ],\n "unresolved": []\n}\n', 'updates.tsv': b'action\twrapper\tseq\tbytes\tabsorbed_prefix_hex\tkind\n'})

    def test_fabricated_emit_refused(self):
        mod = self.mod
        POS = make_payload(mod)
        bad = [('tab-label',make_payload(mod,labels=[b'a\tforged'])),('newline-label',make_payload(mod,labels=[b'a\nforged'])),('tab-spec-name',make_payload(mod,specs=[{'status':'missing','name':'n\tforged','wrapper':16,'hash':32,'builder':48,'slot':64}])),('newline-status',make_payload(mod,specs=[{'status':'miss\ning','name':'n','wrapper':16,'hash':32,'builder':48,'slot':64}])),('extra-col-line',make_payload(mod,lines={'cases.tsv':['a\tb\t0\t0\t1\td\tok\textra']})),('newline-line',make_payload(mod,lines={'cases.tsv':['a\tb\t0\t0\t1\td\tok\nforged']})),('tab-negative',make_payload(mod,negatives=[('c','d\tforged',True)])),('newline-equivalent',make_payload(mod,equivalent=[('m','0x10','r\nforged')])),('nan-stats',make_payload(mod,stats={'cases':1,'x':float('nan')})),('tuple-stats',make_payload(mod,stats={'cases':1,'x':(1,2)})),('intkey-stats',make_payload(mod,stats={'cases':1,'x':{1:'y'}}))]
        for label, payload in bad:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as tmp:
                    with self.assertRaises(ValueError):
                        call(mod, tmp, payload)


if __name__ == "__main__":
    unittest.main()

"""Emit exactness tests for transport-poll-shells-115.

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

MODULE = 'transport_poll_shells_115'

def call(mod, tmp, result):
    out = Path(tmp) / "out"
    mod.emit(out, result)
    return {p.name: p.read_bytes() for p in sorted(out.iterdir()) if p.is_file()}


def make_result(mod, op="nop", count=1, cls="ok", note="n", total=1, extents=None):
    from types import SimpleNamespace as NS
    wa, gate = mod.WRITE_ALL, mod.GATE
    ins = NS(va=wa, raw=b"\x90", op=op)
    return {
        "extents": extents if extents is not None else {wa: 320, gate: 272},
        "insns": {wa: [ins], gate: []},
        "tables": {wa: (wa + 16, [wa, gate]), gate: (gate + 16, [gate])},
        "counts": {wa: {wa: count}, gate: {}},
        "samples": {wa: [], gate: []},
        "classes": {wa: {cls: 1}, gate: {}},
        "controls": [("ctrl", "kind", True, note)],
        "total": total, "mismatches": 0,
    }



class EmitExactTests(unittest.TestCase):
    def setUp(self):
        self.mod = importlib.import_module(MODULE)

    def test_exact_packet_renders_as_before(self):
        mod = self.mod
        POS = make_result(mod)
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(call(mod, tmp, POS), {'cases-sample.tsv': b'function\tcase\tstate\tcx\tcallee_steps\toutcome\trax\trdx\tcalls\n', 'controls.tsv': b'id\tcontrol\tkind\tresult\tfirst_difference_case\n0\tctrl\tkind\tdetected\tn\n', 'instructions.tsv': b'function\tva\tbytes\top\texecuted\nwrite-all\t0x5ab3a50\t90\tnop\t1\n', 'measure.json': b'{\n "cases": 1,\n "negative_controls": 1,\n "negative_detected": 1\n}\n', 'outcome-classes.tsv': b'function\toutcome\tcases\nwrite-all\tok\t1\n', 'state-table.tsv': b'function\tstate\tslot_va\ttarget_va\tmeaning\nwrite-all\t0\t0x5ab3a60\t0x5ab3a50\tstart\nwrite-all\t1\t0x5ab3a64\t0x5ab6ce0\tresumed-after-return\ngate\t0\t0x5ab6cf0\t0x5ab6ce0\tstart\n', 'summary.json': b'{\n "binary_sha256": "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",\n "binary_size": 105896032,\n "callee_models": {\n  "convert_error": "0x4ece740",\n  "cursor_write": "0x5cdfa50",\n  "inner_drop": "0x5a59590",\n  "inner_poll": "0x5ab5be0"\n },\n "cases": 1,\n "cases_per_function": 6000,\n "functions": {\n  "gate": {\n   "bytes": 272,\n   "instructions": 0,\n   "jump_table": "0x5ab6cf0",\n   "start": "0x5ab6ce0",\n   "state_targets": [\n    "0x5ab6ce0"\n   ]\n  },\n  "write-all": {\n   "bytes": 320,\n   "instructions": 1,\n   "jump_table": "0x5ab3a60",\n   "start": "0x5ab3a50",\n   "state_targets": [\n    "0x5ab3a50",\n    "0x5ab6ce0"\n   ]\n  }\n },\n "instructions_executed": {\n  "gate": [\n   0,\n   0\n  ],\n  "write-all": [\n   1,\n   1\n  ]\n },\n "mismatches": 0,\n "pad_cases": 1500\n}\n'})

    def test_fabricated_emit_refused(self):
        mod = self.mod
        POS = make_result(mod)
        bad = [('tab-op',make_result(mod,op='nop\tforged')),('newline-op',make_result(mod,op='nop\nforged')),('none-count',make_result(mod,count=None)),('bool-count',make_result(mod,count=True)),('float-count',make_result(mod,count=1.5)),('tab-class',make_result(mod,cls='ok\tforged')),('newline-control',make_result(mod,note='n\nforged')),('nan-total',make_result(mod,total=float('nan'))),('tuple-extent',make_result(mod,extents={mod.WRITE_ALL:(320,),mod.GATE:272}))]
        for label, payload in bad:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as tmp:
                    with self.assertRaises(ValueError):
                        call(mod, tmp, payload)


if __name__ == "__main__":
    unittest.main()

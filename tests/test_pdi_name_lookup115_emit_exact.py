"""Emit exactness tests for pdi-name-lookup115.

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

MODULE = 'pdi_name_lookup115'

def call(mod, tmp, payload):
    out = Path(tmp) / "out"
    mod.emit(out, *payload)
    return {p.name: p.read_bytes() for p in sorted(out.iterdir())}


def make_payload(mod, role="role", control=("c", "ok", "note"), sweep=3,
                 sample=None, named_name=None):
    from types import SimpleNamespace as NS
    insns = [NS(op="call_slot", va=4096, a=(0, 7))]
    named = []
    if named_name is not None:
        fx = NS(records=[], suffix_len=0, page=0)
        named = [(named_name, fx, ("ok", 1), ("ok", 1))]
    secs = [{"type": 1, "address": mod.LOCATION_STR_VA, "size": 64, "offset": 0}]
    data = mod.LOCATION_STR + b"\x00" * 32
    if sample is None:
        sample = {"killed": 1, "survived": 0, "undecodable": 0, "sampled": 1}
    return (b"", insns, {7: role}, named, sweep, 0, [control], sample,
            [(8192, 0)], secs, data)



class EmitExactTests(unittest.TestCase):
    def setUp(self):
        self.mod = importlib.import_module(MODULE)

    def test_exact_packet_renders_as_before(self):
        mod = self.mod
        POS = make_payload(mod)
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(call(mod, tmp, POS), {'call-sites.tsv': b'site\tvia\ttarget_or_slot\trole\n0x1000\tdirect slot\t0x7\trole\n0x2000\tslot 0x64e69b8\t0x421a8b0\tcaller outside every FDE\n', 'constants.tsv': b'constant\tvalue\tnote\nok_tag\t0x1a2\tstored by the hit path\nerr_tag\t0x68\tstored by the miss path\nmultiplier\t10000\tpage to global index scale (0x2710)\nrecord_size\t0x20\tname table record stride (shl 5)\nlocation_va\t0x6483fb0\tshared panic Location object\nlocation_file\tl1/src/asset/pdi.rs:32:14\tembedded in the Location payload\npage_max\t1844674407370955\tlargest page whose product fits u64\nproduct_at_page_max\t18446744073709550000\t2**64 - 1616\n', 'controls.tsv': b'control\tresult\tnote\nc\tok\tnote\nrandom-single-bit-sample\t1 killed, 0 survived, 0 undecodable of 1\tsingle-bit flips over the whole extent, fixed seed 20261109\n', 'evidence.json': b'{\n  "function": {\n    "end": 69315020,\n    "sha256": "6f1a63aad6cfbcc1635d94d4cb57cd28153f4714301d3b23da4711bf1e8cc967",\n    "start": 69314736\n  },\n  "limitations": [\n    "the evaluator models the six external slots as stubs; the real bcmp, memcpy, allocator and panic shims were identified by relocation and call shape, not executed",\n    "out bytes 2..7 are never written by the body and keep the caller buffer contents; the corpus compares the full 0x20 output against a 0xAA prefill",\n    "caller-side consumption of the returned index and error string is outside this body and stays with the RE-007 registration caller question"\n  ],\n  "rules": [\n    "the count at front+0x10 gates everything: with zero records the page product is never computed and an overflowing page is ignored",\n    "with at least one record, prod = page * 10000 is computed once under a multiply-overflow panic",\n    "records are scanned in order at a 0x20 stride from front+8; the length field at record+0x10 must equal the suffix length before bcmp compares the name bytes at record+8",\n    "the comparison covers exactly the length-field count of bytes from each pointer: a zero length compares equal against any record, and a length past a shorter stored name reads whatever follows it in memory",\n    "before the record at position p is examined, prod + p is checked for add overflow; the first unreachable position at the maximal page is 1616",\n    "a hit stores tag 0x1a2 and the global index prod + position at out+8 and returns",\n    "the first matching record wins",\n    "a miss with a negative i64 length traps through the allocation-error shim with arguments (0, len)",\n    "a zero-length miss stores tag 0x68 with cap 0, ptr 1, len 0 and allocates nothing",\n    "any other miss allocates len bytes, copies the suffix into the allocation and stores tag 0x68 with cap = len, ptr = allocation, len = len; an allocation failure traps with arguments (1, len)",\n    "both panic guards use the shared Location object for l1/src/asset/pdi.rs:32:14"\n  ],\n  "slot": {\n    "relocation": "R_X86_64_RELATIVE",\n    "target": 69314736,\n    "va": 105802168\n  },\n  "stubs": {\n    "0x7": "role"\n  },\n  "target_sha256": "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",\n  "tool": "tools/pdi_name_lookup115.py"\n}\n', 'function-rows.tsv': b'function_start\tfunction_end\tsize\tbody_sha256\tlsda\trole\n0x421a8b0\t0x421a9cc\t284\t6f1a63aad6cfbcc1635d94d4cb57cd28153f4714301d3b23da4711bf1e8cc967\tnone\tPDI asset-name lookup behind slot 0x64e69b8: linear scan of the front record name table, Ok carries the global asset index, Err carries an owned copy of the missing suffix\n', 'measure.json': b'{\n  "body": {\n    "end": 69315020,\n    "instructions": 1,\n    "sha256": "6f1a63aad6cfbcc1635d94d4cb57cd28153f4714301d3b23da4711bf1e8cc967",\n    "size": 284,\n    "start": 69314736\n  },\n  "conclusion": "the slot body linearly scans the front record name table; a hit returns the global index page*10000+position under tag 0x1a2, a miss returns an owned copy of the suffix under tag 0x68; the two overflow guards share l1/src/asset/pdi.rs:32:14",\n  "location": "l1/src/asset/pdi.rs:32:14",\n  "mutations": {\n    "c": "ok"\n  },\n  "named_cases": 0,\n  "named_mismatches": 0,\n  "random_sample": {\n    "killed": 1,\n    "sampled": 1,\n    "survived": 0,\n    "undecodable": 0\n  },\n  "slot_call_site_fdes": 0,\n  "slot_call_sites": 1,\n  "sweep_cases": 3,\n  "sweep_mismatches": 0,\n  "target": "artifacts/node/115/hl-node",\n  "target_sha256": "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",\n  "target_size": 105896032\n}\n', 'outcomes.tsv': b'case\tinput_summary\tevaluator\tverdict\n', 'sweep-outcomes.tsv': b'seed\tcases\tmismatches\n20261109\t3\t0\n'})

    def test_fabricated_emit_refused(self):
        mod = self.mod
        POS = make_payload(mod)
        bad = [('tab-role',make_payload(mod,role='r\tforged')),('newline-role',make_payload(mod,role='r\nforged')),('tab-control-note',make_payload(mod,control=('c','ok','n\tforged'))),('newline-control',make_payload(mod,control=('c','ok','n\nforged'))),('tab-named',make_payload(mod,named_name='n\tforged')),('float-sweep',make_payload(mod,sweep=1.5)),('bool-sweep',make_payload(mod,sweep=True)),('none-sweep',make_payload(mod,sweep=None)),('nan-sample',make_payload(mod,sample={'killed':float('nan'),'survived':0,'undecodable':0,'sampled':1})),('tuple-sample',make_payload(mod,sample={'killed':(1,),'survived':0,'undecodable':0,'sampled':1}))]
        for label, payload in bad:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as tmp:
                    with self.assertRaises(ValueError):
                        call(mod, tmp, payload)


if __name__ == "__main__":
    unittest.main()

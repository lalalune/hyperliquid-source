#!/usr/bin/env python3
"""RE-001 #11355: review the 39 rule (h) verdicts of RE-004-node115-rule-h-retire with the object-bounded
comparison of RE-001-node115-exact-copy-registration/equiv.py, on node #115 only.

Static: reads artifacts/node/115/hl-node (SHA-256 checked by equiv.Image) and the two packets; executes nothing.
For every twin / reference pair of RE-004 pairs.json:
  * every operand field of both bodies is compared with equiv.Compare.field at equiv.DEPTH (6), so a data
    object ends at the next address that a relocated word or a RIP-relative LEA names;
  * the window that covers the twin in the registry today is recorded, and for node115-dcopy-* windows whose
    source twin is the RE-004 reference, its differing_fields are compared with the fields found here.
It then re-derives the two read-past-end mechanisms behind the false verdicts directly from the bytes, and
reruns RE-004 check.py's own comparison on the same pairs to show where it parts from equiv.
Usage: verify.py [--json OUT]    (exit status 1 when a stated result does not hold)
"""
import importlib.util
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
COPY = ROOT / 'research/work-items/RE-001-node115-exact-copy-registration'
RETIRE = ROOT / 'research/work-items/RE-004-node115-rule-h-retire'
sys.path.insert(0, str(ROOT / 'tools'))
sys.path.insert(0, str(COPY))
import equiv  # noqa: E402
from byte_progress import load_registry  # noqa: E402
from packet_files import packet_row  # noqa: E402

failures = []


def check(cond, text):
    print(('ok   ' if cond else 'FAIL ') + text)
    if not cond:
        failures.append(text)


def load_check():
    spec = importlib.util.spec_from_file_location('re004_rule_h_check', RETIRE / 'check.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


EXPECTED_OFFLINE_LOG_SHA256 = '1b4345f75312740106988c12b3d421940b2209a34ea7e4d3c3c85cf2f50a730c'

def offline_log_exact_mismatch(value):
    import hashlib
    return None if hashlib.sha256(value).hexdigest() == EXPECTED_OFFLINE_LOG_SHA256 else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log', 'rb').read()):
        raise AssertionError('offline.log exact mismatch')
    im = equiv.Image()
    cmp = equiv.Compare(im)
    pairs = json.loads((RETIRE / 'pairs.json').read_text())['pairs']
    old = {v['id']: v for v in json.loads((RETIRE / 'verdicts.json').read_text())['windows']}
    retired = {r['id']: r for r in json.loads((RETIRE / 'retired.json').read_text())['retired']}
    reg = [w for w in load_registry(ROOT)['windows'] if w.get('target') == 'node115']
    ext = {w['id']: (w['start'], w['end']) for w in reg}
    for r in retired.values():
        ext.setdefault(r['id'], (r['start'], r['end']))
    by_start = {w['start']: w for w in reg}
    dcopy = {r['start']: r for r in json.loads((COPY / 'differing.json').read_text())['records']}
    xcopy = {r['start']: r for r in json.loads((COPY / 'strict.json').read_text())['records']}

    rows = []
    for p in sorted(pairs, key=lambda p: p['id']):
        a, ae = ext[p['id']]
        b, be = ext[p['reference']]
        ra, rb = im.refs(a), im.refs(b)
        assert ae - a == be - b == len(ra[0]) == len(rb[0]), p['id']
        layout = ra[0] == rb[0] and [r[:2] for r in ra[1]] == [r[:2] for r in rb[1]] and ra[2] and rb[2]
        fields = []
        if layout:
            for (o, k, x, size), (_, _, y, _) in zip(ra[1], rb[1]):
                why = cmp.field(a, b, k, x, y, size)
                if why:
                    fields.append([o, x, y, why])
        w = by_start.get(a)
        row = {'id': p['id'], 'twin': a, 'reference': p['reference'], 'reference_start': b, 'bytes': ae - a,
               'check_py_different': old[p['id']]['different'], 'masked_layout_equal': bool(layout),
               'equiv_copy': bool(layout) and not fields, 'differing_fields': fields,
               'registered_now': None if w is None else
               {'id': w['id'], 'end': w['end'], 'source': w['source']['path']}}
        rec = dcopy.get(a) or xcopy.get(a)
        if rec and w and w['id'].startswith(('node115-dcopy-', 'node115-xcopy-')):
            same_twin = rec['twin_start'] == b
            row['copy_record'] = {'twin_start': rec['twin_start'], 'same_reference': same_twin,
                                  'differing_field_offsets': [f[0] for f in rec.get('differing_fields', [])]}
            if same_twin:
                row['copy_record']['agrees'] = sorted(f[0] for f in rec.get('differing_fields', [])) == \
                    sorted(f[0] for f in fields)
        rows.append(row)

    print('pair                                         bytes  check.py   equiv     differing  registered now')
    for r in rows:
        reg_id = r['registered_now']['id'] if r['registered_now'] else '-'
        print(f"{r['id']:<44} {r['bytes']:>5}  {'different' if r['check_py_different'] else 'copy':<9}  "
              f"{'copy' if r['equiv_copy'] else 'different':<9} {len(r['differing_fields']):>4}       {reg_id}")

    known = 'node115-re004-qtyagg-assets-5afb3b0'
    others = [r for r in rows if r['id'] != known]
    conf = [r for r in others if not r['equiv_copy']]
    false = [r for r in others if r['equiv_copy']]
    check(len(rows) == 39 and all(r['check_py_different'] for r in rows), '39 pairs, check.py called all 39 different')
    check(all(r['masked_layout_equal'] for r in rows), 'all 39 twins equal their reference outside operand fields')
    check(next(r for r in rows if r['id'] == known)['equiv_copy'], '0x5afb3b0 (corrected in #11355) is an equiv copy')
    check(len(others) == 38, '38 other verdicts reviewed')
    check(len(conf) == 36 and sum(r['bytes'] for r in conf) == 28_099,
          f'36 confirmed different, 28,099 B (got {len(conf)}, {sum(r["bytes"] for r in conf)} B)')
    check(sorted(hex(r['twin']) for r in false) == ['0x41fbd60', '0x4d61a50'] and sum(r['bytes'] for r in false) == 784,
          'false negatives: 0x41fbd60 and 0x4d61a50, 784 B')
    check(all(r['registered_now'] for r in rows), 'every twin is covered by a registry window today')
    for r in false:
        w = r['registered_now']
        if w['id'].startswith('node115-alt-decode7-'):  # a later packet only filled this row's relocation fields
            row = packet_row(by_start[r['twin']], 'RE-008-alt-global-votes')
            w = {**w, 'source': row['source']['path']}
        check(w['end'] - r['twin'] == r['bytes'] and w['source'] == 'research/work-items/RE-008-alt-global-votes/bodies.bin',
              f"{r['twin']:#x} is registered as {w['id']} (RE-008-alt-global-votes) over its full extent")
    agree = [r for r in rows if r.get('copy_record', {}).get('same_reference')]
    check(all(r['copy_record']['agrees'] for r in agree),
          f"{len(agree)} copy records with the same reference list the same differing field offsets")
    for r in rows:
        if r['id'] == known:
            continue
        cr = r.get('copy_record')
        if cr:
            check(r['registered_now']['id'].startswith('node115-dcopy-') and cr['differing_field_offsets'],
                  f"{r['twin']:#x} is a dcopy window with differing fields (consistent with 'different')")

    # Mechanism 1: the vtable at site +0x87 is 32 bytes (null drop, size 0, align 1, one method); check.py reads 64.
    def word(va):
        return im.rel.get(va, struct.unpack('<Q', im.read(va, 8))[0])

    def method_string(fn):
        """The format pieces object the 141-byte method loads at +0x25 (bounded by the next named address)."""
        _, fr, _ = im.refs(fn)
        return [im.read(x, im.extent(x)) for o, k, x, sz in fr if im.section(x)['name'] == '.rodata' and o == 0x25]

    ref_vt = 0x6431d50
    for twin, vt in ((0x41fbd60, 0x6482cb8), (0x4d61a50, 0x649a878)):
        _, fields, _ = im.refs(twin)
        site = next(x for o, k, x, sz in fields if o == 0x8a)
        check(site == vt, f'{twin:#x} +0x87 lea names vtable {vt:#x}')
        check(im.extent(vt) == 32 and im.extent(ref_vt) == 32, f'vtables {vt:#x} and {ref_vt:#x} end after 32 bytes')
        check([word(vt + i) for i in (0, 8, 16)] == [0, 0, 1] == [word(ref_vt + i) for i in (0, 8, 16)],
              'both vtables: drop null, size 0, align 1')
        m, rm = word(vt + 24), word(ref_vt + 24)
        check(method_string(m) == method_string(rm) == [b'\x03u64\xc0\x0c for WeiPriv\x00'],
              f'methods {m:#x} and {rm:#x} load the same pieces object 0x43df38 ("u64", " for WeiPriv")')
        nxt, rnxt = word(vt + 56), word(ref_vt + 56)
        print(f'     words 4-7 belong to the next vtable: method {nxt:#x} loads {method_string(nxt)}, '
              f'reference side {rnxt:#x} loads {method_string(rnxt)}')
        check(method_string(rnxt) == [b'\x03i64\xc0\x0c for SziPriv\x00'],
              'the "i64 for Szi" that RE-004 attributes to the reference sits in the neighbouring vtable')

    # Mechanism 2: a LEA of a .text address (a function pointer argument) is read by check.py as 64 raw bytes.
    for fa, fb in ((0x46dd7f0, 0x24a7c50), (0x5616320, 0x24a7c50), (0x452a050, 0x2d49fb0)):
        n = im.frames[fa] - fa
        ra_, rb_ = im.read(fa, 64), im.read(fb, 64)
        diff = [i for i in range(64) if ra_[i] != rb_[i]]
        ops = {o + j for o, k, x, sz in im.refs(fa)[1] for j in range(4)}
        same_refs = [x for _, _, x, _ in im.refs(fa)[1]] == [x for _, _, x, _ in im.refs(fb)[1]]
        inside = [i for i in diff if i < n]
        check(im.frames[fb] - fb == n and cmp.code(fa, fb, equiv.DEPTH) is None and same_refs
              and set(inside) <= ops and any(i >= n for i in diff),
              f'{fa:#x}/{fb:#x}: {n}-byte functions naming the same referents; of their 64 raw bytes, '
              f'{len(inside)} differ inside RIP-relative displacements and {len(diff) - len(inside)} past the end')

    # check.py's own comparison on the same callee pairs, for the record.
    mod = load_check()
    c = mod.Cmp()
    for x, y in ((0x4228e40, 0x25eba20), (0x4d9c730, 0x25eba20), (0x2f7fe90, 0x17fbb40)):
        cc = c.code_copy(x, y, 1)
        ee = cmp.code(x, y, equiv.DEPTH)
        check(cc is False and ee is None, f'{x:#x}/{y:#x}: check.py code_copy(depth 1) {cc}, equiv copy {ee is None}')
    ok, cl, ex = c.site('data', 0x46dd7f0, 0x24a7c50, 0, 0, 0, 0)
    check(not ok and cl == 'data-different', f'check.py classifies the LEA 0x46dd7f0/0x24a7c50 as {cl}: {ex}')

    summary = {'pairs': len(rows), 'reviewed_other': len(others), 'confirmed_different': len(conf),
               'confirmed_bytes': sum(r['bytes'] for r in conf), 'false_negative': [hex(r['twin']) for r in false],
               'false_negative_bytes': sum(r['bytes'] for r in false), 'depth': equiv.DEPTH,
               'target_sha256': equiv.SHA}
    print(json.dumps(summary))
    if '--json' in sys.argv:
        out = Path(sys.argv[sys.argv.index('--json') + 1])
        for r in rows:
            r['twin'] = hex(r['twin'])
            r['reference_start'] = hex(r['reference_start'])
            r['differing_fields'] = [[o, hex(x), hex(y), why] for o, x, y, why in r['differing_fields']]
        out.write_text(json.dumps({'summary': summary, 'pairs': rows}, indent=1) + '\n')
    print('FAILURES', len(failures))
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())

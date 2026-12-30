'''RE-002 (#3923): tokio task::raw::poll and raw::try_read_output vtable thunks left by RE-002-i3929-tokio-raw-vtable-thunks.

That packet only scanned the lower half of .text and its destinations had to be registered before it ran.
Its own windows (excluded from the registry reader it exports) count as occupied here.
This census admits an unregistered 5-byte .text FDE (either half of .text) when:
  1. its bytes are e9 rel32 and the destination is the exact start of a registered node115 window whose
     label names a mangled tokio Harness<T, S>::poll (for raw::poll) or Harness<T, S>::try_read_output
     (for raw::try_read_output) symbol;
  2. exactly one R_X86_64_RELATIVE relocation points at the thunk, at the vtable slot of that raw name
     (poll 0, try_read_output 3) of a tokio task Vtable with RELATIVE pointers in slots 0..6 and none in
     slots 7..9 (same check as the earlier packet).
The source body is the compiled raw::<name> thunk committed by the earlier packet (its bodies.bin,
rustc 1.95.0 ThinLTO, tokio 1.53.1): e9 00 00 00 00 with one R_X86_64_PLT32 to Harness<T,S>::<name>.
Only the opcode byte is raw-equal; the displacement is the relocation field.
'''
import argparse, bisect, hashlib, importlib.util, json, struct, sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
PREV_REL = 'research/work-items/RE-002-i3929-tokio-raw-vtable-thunks'
_spec = importlib.util.spec_from_file_location('trt_prev', HERE.parent / 'RE-002-i3929-tokio-raw-vtable-thunks' / 'census.py')
T = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(T)
C = T.C
ROOT = T.ROOT
PACKET_REL = 'research/work-items/RE-002-node115-abci-tokio-poll-read-thunks'
WINDOW_PREFIX = 'node115-abci-trt3-'
LABEL_KEYS = {'poll': '_ZN5tokio7runtime4task7harness20Harness$LT$T$C$S$GT$4poll17h',
              'try_read_output': '_ZN5tokio7runtime4task7harness20Harness$LT$T$C$S$GT$15try_read_output17h'}
compare = T.compare


def sha(b):
    return hashlib.sha256(b).hexdigest()


def require(c, msg):
    if not c:
        raise SystemExit('FAIL: ' + msg)


def source_record(NAME):
    prev = json.loads((ROOT / PREV_REL / 'census.json').read_text(encoding="utf-8"))
    pb = (ROOT / PREV_REL / 'bodies.bin').read_bytes()
    require(sha(pb) == prev['bodies_sha256'], 'previous bodies digest')
    r = [r for r in prev['records'] if r['raw_name'] == NAME][0]
    body = pb[r['source_offset']:r['source_offset'] + 5]
    require(body == bytes([0xE9, 0, 0, 0, 0]) and sha(body) == r['source_body_sha256'], 'source body')
    require(r['source_callee_symbol'].startswith(LABEL_KEYS[NAME]), 'callee')
    return r, body, prev['build']


def candidates(data):
    text, _, fdes, _ = C.load_node115_elf(data)
    tva, toff = text['address'], text['offset']
    rows = {w['start']: w for w in T.registry_rows() if not w['id'].startswith(WINDOW_PREFIX)}
    prev = json.loads((ROOT / PREV_REL / 'census.json').read_text(encoding="utf-8"))['records']
    occ = sorted([(w['start'], w['end']) for w in rows.values()] + [(r['start'], r['end']) for r in prev])
    starts = [a for a, _ in occ]

    def busy(s, e):
        i = bisect.bisect_right(starts, s) - 1
        return (i >= 0 and occ[i][1] > s) or (i + 1 < len(occ) and occ[i + 1][0] < e)

    rel = T.relative_relocs(data)
    inv = T.inverse(rel)
    st = Counter()
    out = []
    for f in sorted(fdes, key=lambda f: f['start']):
        s, e = f['start'], f['end']
        if f['section'] != '.text' or e - s != 5 or busy(s, e):
            continue
        tgt = data[toff + s - tva:toff + e - tva]
        if tgt[0] != 0xE9:
            continue
        st['unregistered_5b_jmp'] += 1
        dest = s + 5 + struct.unpack_from('<i', tgt, 1)[0]
        w = rows.get(dest)
        names = [n for n, k in LABEL_KEYS.items() if w is not None and k in w.get('label', '')]
        if w is None:
            st['rejected_destination_unregistered'] += 1
        elif len(names) != 1:
            st['rejected_destination_not_harness_poll_or_try_read_output'] += 1
        elif T.check_vtable(rel, inv, s, names[0]) is None:
            st['rejected_vtable_slot'] += 1
        else:
            st['accepted_' + names[0]] += 1
            out.append({'start': s, 'end': e, 'name': names[0], 'destination': dest, 'destination_window': w['id'],
                        'vtable': T.check_vtable(rel, inv, s, names[0]), 'tgt': tgt})
    return out, st


def generate(log):
    data = (ROOT / C.TARGET).read_bytes()
    require(sha(data) == C.TARGET_SHA256, 'target digest')
    srcs = {n: source_record(n) for n in LABEL_KEYS}
    for n, (src, body, build) in srcs.items():
        print('source thunk', src['source_symbol'], '->', src['source_callee_symbol'], 'offset', src['source_offset'], file=log)
    rows, st = candidates(data)
    rels = [{'offset': 1, 'width': 4, 'kind': 4, 'addend': -4}]
    recs = []
    for r in rows:
        NAME = r['name']
        src, body, build = srcs[NAME]
        res = compare(body, r['tgt'], rels)
        recs.append({'id': WINDOW_PREFIX + format(r['start'], 'x'), 'target': 'node115', 'component': 'foundation',
                     'dependency': 'vendored-crates', 'crate': 'tokio', 'start': r['start'], 'end': r['end'], 'bytes': 5,
                     'raw_name': NAME, 'source_symbol': src['source_symbol'],
                     'source_callee_symbol': src['source_callee_symbol'],
                     'source_path': PREV_REL + '/bodies.bin', 'source_offset': src['source_offset'],
                     'destination': r['destination'], 'destination_window': r['destination_window'],
                     'vtable': r['vtable'], 'vtable_slot': T.SLOTS[NAME],
                     'raw_equal': res['raw_equal'], 'raw_equal_bytes': res['raw_equal_bytes'],
                     'relocation_qualified': res['relocation_qualified'],
                     'equal_non_relocation_bytes': res['equal_non_relocation_bytes'],
                     'target_body_sha256': sha(r['tgt']), 'source_body_sha256': sha(body), 'relocations': rels})
        print(hex(r['start']), '->', hex(r['destination']), r['destination_window'], 'vtable', hex(r['vtable']),
              'raw_equal_bytes', res['raw_equal_bytes'], 'relocation_qualified', res['relocation_qualified'], file=log)
    doc = {'schema_version': 1, 'target': C.TARGET, 'target_sha256': C.TARGET_SHA256,
           'toolchain': 'rustc 1.95.0 (59807616e 2026-04-14)', 'source_build': build,
           'selection': __doc__.strip().split(chr(10) * 2, 1)[1], 'window_prefix': WINDOW_PREFIX,
           'window_count': len(recs), 'relocation_qualified_windows': sum(r['relocation_qualified'] for r in recs),
           'total_bytes': 5 * len(recs), 'raw_equal_bytes': sum(r['raw_equal_bytes'] for r in recs),
           'stats': dict(st), 'records': recs}
    (HERE / 'census.json').write_text(json.dumps(doc, indent=1) + chr(10), encoding="utf-8")
    print(json.dumps({k: v for k, v in doc.items() if k not in ('records', 'selection')}), file=log)


def verify():
    data = (ROOT / C.TARGET).read_bytes()
    require(sha(data) == C.TARGET_SHA256, 'target digest')
    doc = json.loads((HERE / 'census.json').read_text(encoding="utf-8"))
    srcs = {n: source_record(n) for n in LABEL_KEYS}
    text, _, _, fde_by_start = C.load_node115_elf(data)
    tva, toff = text['address'], text['offset']
    by_id = {w['id']: w for w in T.registry_rows()}
    rel = T.relative_relocs(data)
    inv = T.inverse(rel)
    raw = 0
    for r in doc['records']:
        s, e = r['start'], r['end']
        NAME = r['raw_name']
        src, body, _ = srcs[NAME]
        require(r['vtable_slot'] == T.SLOTS[NAME], 'slot %#x' % s)
        require(r['id'] == WINDOW_PREFIX + format(s, 'x') and e - s == 5 and fde_by_start.get(s) == e, hex(s))
        tgt = data[toff + s - tva:toff + e - tva]
        require(sha(tgt) == r['target_body_sha256'] and tgt[0] == 0xE9, 'target body %#x' % s)
        require(sha(body) == r['source_body_sha256'] and r['source_offset'] == src['source_offset'], 'source')
        dest = s + 5 + struct.unpack_from('<i', tgt, 1)[0]
        d = by_id[r['destination_window']]
        require(dest == r['destination'] == d['start'] and LABEL_KEYS[NAME] in d['label'], 'destination %#x' % s)
        require(T.check_vtable(rel, inv, s, NAME) == r['vtable'], 'vtable %#x' % s)
        res = compare(body, tgt, r['relocations'])
        for k in ('raw_equal', 'raw_equal_bytes', 'relocation_qualified', 'equal_non_relocation_bytes'):
            require(res[k] == r[k], '%#x %s' % (s, k))
        require(r['relocation_qualified'], 'relocation qualified')
        raw += r['raw_equal_bytes']
    require(raw == doc['raw_equal_bytes'] and doc['total_bytes'] == 5 * len(doc['records']) == 5 * doc['window_count'], 'totals')
    print('VERIFIED: %d tokio raw::poll/try_read_output thunk windows, %d B, %d raw-equal B' % (len(doc['records']), doc['total_bytes'], raw))


def build_delta(records, census_sha):
    windows = []
    for i, r in enumerate(records):
        windows.append({'id': r['id'],
                        'label': 'tokio relocation-qualified match: %s (vtable slot %d, jumps to %#x)' % (r['source_symbol'], r['vtable_slot'], r['destination']),
                        'component': 'foundation', 'dependency': 'vendored-crates', 'target': 'node115',
                        'start': r['start'], 'end': r['end'], 'target_body_sha256': r['target_body_sha256'],
                        'source': {'path': r['source_path'], 'encoding': 'binary', 'offset': r['source_offset'], 'length': 5,
                                   'body_sha256': r['source_body_sha256']},
                        'source_kind': 'published-crate rebuild',
                        'boundary_basis': ('Complete 5-byte .eh_frame .text FDE compared with the rustc 1.95.0 ThinLTO tokio '
                                           'task::raw::%s thunk; the PLT32 destination is a registered Harness<T, S>::%s '
                                           'window and the target thunk sits in slot %d of a tokio task Vtable' % (r['raw_name'], r['raw_name'], r['vtable_slot'])),
                        'evidence': PACKET_REL + '/census.json',
                        'relocations': {'path': PACKET_REL + '/census.json', 'pointer': ['records', i, 'relocations']}})
    return {'schema_version': 1, 'issue': 3923, 'packet': PACKET_REL, 'target_sha256': C.TARGET_SHA256,
            'evidence_sha256': {PACKET_REL + '/census.json': census_sha}, 'windows': windows}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--build', action='store_true')
    if ap.parse_args().build:
        generate(sys.stdout)
    else:
        verify()


if __name__ == '__main__':
    main()

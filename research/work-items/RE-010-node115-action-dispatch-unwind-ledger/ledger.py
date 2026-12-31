"""RE-010 #3924: unwind status of every registered action-dispatch window of node 115, from committed evidence only.

Sources, each a committed packet whose own verifier compares a compiled unwind record with the node's:
  RE-002-node115-unwind-comparison/results.tsv  bulk survey; result equal, padding (four extra trailing DW_CFA_nop on
                                                one side only) or call-site-ranges, keyed by FDE start;
  RE-010-node115-dispatch-unwind/records.json   105 FDEs; its verify.py requires CIE, CFI and LSDA equal to a compiled
                                                object of the same text (records[] start/end);
  RE-010-node115-wrapper-unwind/frames.json     180 wrapper frames; rows[] va and result (equal or padding), checked by
                                                its replay.py against fresh rustc frames;
  objects.tsv (this packet's collect.py)        objects compiled by the open packets' own verifiers, compared by
                                                the survey's compare.py (source named collect.py:<packet>).
  additional_records                         compare stored compiler bodies and unwind fields directly against
                                                the pinned node, including the pending check without an LSDA;
  FRAMES (packet census/comparison files)      records holding compiled_frame and target_frame, written by
                                                verifiers that link the harness and check the frame themselves;
                                                equal when tools/unwind_compare_115.FIELDS are equal, padding when
                                                only the trailing DW_CFA_nop of the call frame program differs.
--refresh takes the action-dispatch windows of the live registry (research/byte-windows.json and its shards) and
writes ledger.tsv and summary.json. Without it, the committed ledger.tsv is re-derived from the same sources for its
own window list and must be unchanged; windows added to or removed from the registry since are reported, not failed.
"""
import argparse
from hashlib import sha256
import csv
import io
import json
import sys
import struct
from collections import Counter
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
ITEMS = PACKET.parent
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as unwind  # noqa: E402
from byte_progress import compare, load_registry  # noqa: E402

FRAMES = ('RE-001-node115-residual-spot-product/comparison.json', 'RE-010-node115-cancel-oid-conversion/census.json',
          'RE-010-node115-evm-action-product/census.json', 'RE-010-node115-liquidation-drop/census.json',
          'RE-010-node115-recording-endpoints/census.json', 'RE-010-node115-link-admission-pair/census.json',
          'RE-010-node115-router-cleanup-ranges/frames.json', 'RE-010-node115-dispatch-handler-frames/frames.json')
RANK = {'equal': 0, 'padding': 1}


def num(v):
    return int(v, 16) if isinstance(v, str) else int(v)


def windows():
    reg = load_registry(ROOT)
    out = {}
    for w in reg['windows']:
        if w.get('component') == 'action-dispatch':
            s, e = num(w['start']), num(w['end'])
            out[s] = (e, w['id'], w.get('evidence', [''])[0] if isinstance(w.get('evidence'), list) else w.get('evidence', ''))
    return out


# Existing compiler records omitted by the older object sweep. Restrict each
# input to the intended copies, since some packets also contain controls.
AD23 = {
    'childvault': (0x5349ff0, 0x534a630),
    'hipkeys': (0x2947ff0, 0x52564e0, 0x5256bd0),
    'l1vote': (0x2bef7b0, 0x54cbc70, 0x54cc2e0),
    'liquidgroup-selectors': (0x262bc00,),
    'reassess': (0x2bed270,),
    'setglobal': (0x2830710, 0x5434da0, 0x54358a0),
    'subaccount': (0x285c7e0, 0x5342e30, 0x5343700),
}


def decoded_frame(row):
    """Decode only the six fields used by the repository comparator."""
    out = {key: row[key] for key in unwind.FIELDS}
    for key in ('cie', 'cfa', 'lsda'):
        if out[key] is not None:
            out[key] = bytes.fromhex(out[key])
    if out['types'] is not None:
        out['types'] = tuple(out['types'])
    return out


def bind(target, row, code):
    """Bind the compiler body before considering any unwind verdict."""
    start, end = row['start'], row['end']
    frame = target.frame(start)
    unwind.require(end - start == len(code) == frame['range'], 'compiler extent')
    native = target.body(start, len(code))
    unwind.require(sha256(native).hexdigest() == row.get('target_body_sha256', row.get('target_sha256')),
                   'node body digest')
    unwind.require(sha256(code).hexdigest() == row['source_body_sha256'], 'compiler body digest')
    unwind.require(compare(code, native, row['relocations'])['relocation_qualified'], 'fixed code bytes')
    return frame


def checked_pair(target, row, blob):
    start, end, pos = row['start'], row['end'], row['source_offset']
    unwind.require(0 <= pos <= pos + end - start <= len(blob), 'compiler slice')
    actual = bind(target, row, blob[pos:pos + end - start])
    recorded = decoded_frame(row['target_frame'])
    unwind.require(not unwind.differences(recorded, actual), 'target frame drift')
    compiled = decoded_frame(row.get('compiled_frame') or row['object_frame'])
    # Some packets omit decoded site lists. Only CFA padding may differ.
    unwind.require(unwind.differences(compiled, actual) in ([], ['cfa']), 'compiler frame drift')
    result = unwind.cause(compiled, actual)
    unwind.require(result in RANK, 'unexpected compiler unwind difference')
    return result


def checked_pending(target, row, obj):
    """This packet stores CFI without the FDE augmentation length byte."""
    unwind.require(row['start'] == 0x4210fa0 and obj['symbol'] == row['symbol']
                   and obj['build'] == row['build'], 'pending object')
    actual = bind(target, row, bytes.fromhex(obj['body']))
    unwind.require(actual['lsda'] is None and obj['lsda'] is None and
                   actual['personality'] is None and actual['types'] is None,
                   'pending exception data')
    unwind.require(bytes.fromhex(obj['cie']) == actual['cie'] and
                   b'\x00' + bytes.fromhex(obj['cfi']) == actual['cfa'], 'pending CIE or CFI')
    return 'equal'


def other_pairs():
    """Adapt packet layouts with named source and target frames."""
    for family in ('emptytime', 'streamfold', 'evmsend'):
        packet = ITEMS / ('RE-010-i3924-ad23-' + family)
        doc = json.loads((packet / 'records.json').read_bytes())
        unwind.require(doc.get('target_sha256', doc.get('sha256')) == unwind.SHA256, 'target digest')
        if family == 'emptytime':
            blob = bytes.fromhex((packet / 'rebuilt.hex').read_text())
            compiler = doc['compiler']
            yield packet.name, dict(doc, source_offset=0, compiled_frame=compiler['frame'],
                                    relocations=compiler['relocations']), blob
        elif family == 'streamfold':
            row, = doc['records']
            yield packet.name, dict(row, compiled_frame=row['object_unwind'],
                                    target_frame=row['target_unwind']), bytes.fromhex((packet / 'rebuilt.hex').read_text())
        else:
            for profile in doc['profiles'].values():
                src, dst = profile['source'], profile['target']
                start = num(profile['start'])
                yield packet.name, dict(start=start, end=start + dst['size'], source_offset=0,
                                        target_body_sha256=dst['sha256'], source_body_sha256=src['sha256'],
                                        target_frame=dst['frame'], compiled_frame=src['frame'],
                                        relocations=src['relocations']), bytes.fromhex(src['raw'])


    packet = ITEMS / 'RE-010-i3924-ad23-hipdeploy'
    doc = json.loads((packet / 'records.json').read_bytes())
    unwind.require(doc['target_sha256'] == unwind.SHA256, 'target digest')
    row = doc['record']
    build = row['build']
    blob = (packet / 'bodies.bin').read_bytes()
    unwind.require(blob == bytes.fromhex(build['body']), 'hipdeploy body')
    yield packet.name, dict(row, source_offset=0, source_body_sha256=row['accepted']['body_sha256'],
                            compiled_frame=build['compiled_frame'], relocations=build['relocations']), blob

    for family in ('liquidate-handlers', 'liquidate-plan'):
        packet = ITEMS / ('RE-010-i3924-ad23-' + family)
        doc = json.loads((packet / 'records.json').read_bytes())
        unwind.require(doc['target_sha256'] == unwind.SHA256, 'target digest')
        row, = doc['records']
        compiler = doc['compiler']
        fn = compiler.get('central', compiler)['function']
        path = 'central.hex' if family == 'liquidate-handlers' else 'rebuilt.hex'
        blob = bytes.fromhex((packet / path).read_text())
        unwind.require(blob == bytes.fromhex(fn['raw_hex']), 'liquidation body')
        yield packet.name, dict(row, compiled_frame=fn['frame']), blob


def wave_inputs():
    """Normalize the original packets without extending their code masks."""
    for wave in (1, 2):
        packet = ITEMS / f'RE-010-i3924-action-dispatch-wave{wave}'
        doc = json.loads((packet / 'records.json').read_bytes())
        unwind.require(doc['target_sha256'] == unwind.SHA256, 'wave target digest')
        blob = (packet / 'bodies.bin').read_bytes()
        for row in doc['records']:
            yield packet.name, row, blob

    packet = ITEMS / 'RE-010-node115-l1map-fold-entry-3bee3a0'
    doc = json.loads((packet / 'evidence.json').read_bytes())
    native, compiled = doc['target'], doc['compiled']
    unwind.require(native['sha256'] == unwind.SHA256, 'fold target digest')
    start, end = num(native['va_start']), num(native['va_end'])
    blob = (packet / 'body.bin').read_bytes()
    unwind.require((start, end) == (0x3bee3a0, 0x3bee48d) and len(blob) == compiled['bytes'], 'fold extent')
    row = dict(start=start, end=end, source_offset=0, target_body_sha256=native['body_sha256'],
               source_body_sha256=compiled['body_sha256'], relocations=compiled['relocations'])
    yield packet.name, row, blob

    for name, addresses in [('RE-010-node115-gov-propose-handlers', (0x2484830, 0x59daa80, 0x59daf10)),
                            ('RE-001-node115-l1map-rate-payload', (0x3c122f0,)),
                            ('RE-010-node115-spot-deploy-handlers', (0x2948700, 0x5439240, 0x5439d70)),
                            ('RE-010-node115-deposit-credit-direct', (0x2c00e90,))]:
        packet = ITEMS / name
        doc = json.loads((packet / 'records.json').read_bytes())
        unwind.require(doc['target_sha256'] == unwind.SHA256, 'ThinLTO target digest')
        blob = (packet / 'bodies.bin').read_bytes()
        for start in addresses:
            model, = (m for m in doc['models'] if num(m['address']) == start)
            row = dict(start=start, end=start + model['bytes'], source_offset=model['source_offset'],
                       source_body_sha256=model['body_sha256'], target_body_sha256=model['target_body_sha256'],
                       relocations=model['fields'])
            yield name, row, blob


def wave_records(target, frames):
    seen = set()
    for name, row, blob in wave_inputs():
        start, end, pos = row['start'], row['end'], row['source_offset']
        key = hex(start)
        unwind.require(key in frames and key not in seen, 'missing or duplicate wave frame')
        seen.add(key)
        unwind.require(0 <= pos <= pos + end - start <= len(blob), 'wave slice')
        actual = bind(target, row, blob[pos:pos + end - start])
        compiled = decoded_frame(frames[key])
        diff = unwind.differences(compiled, actual)
        # The spot-deploy pair ends in opposite orders in the two objects.
        if diff or start in (0x5439240, 0x5439d70):
            longer, shorter = compiled['cfa'], actual['cfa']
            if start == 0x5439d70:
                longer, shorter = shorter, longer
            unwind.require(diff == ['cfa'] and longer == shorter + bytes(4)
                           and unwind.trimmed(longer) == shorter, 'wave frame drift')
        yield start, end, 'padding' if diff else 'equal', name
    unwind.require(seen == frames.keys(), 'unexpected wave frame')


def checked_name_parser(target, model, record, body):
    """Replay only the parse object in RE-005-i3912-asset-neighbors.

    owners.py:frame_record requires PC32 references to .text.parse,
    .gcc_except_table.parse and DW.ref.rust_eh_personality at extraction.
    Place only those references and the FDE's backward CIE distance.
    """
    start, end = record['start'], record['end']
    unwind.require((start, end) == (0x44b7020, 0x44b76d8), 'name parser extent')
    unwind.require(body == bytes.fromhex(model['body']) and len(model['fields']) == 33, 'name parser body')
    row = dict(start=start, end=end, relocations=model['fields'], source_body_sha256=model['sha256'],
               target_body_sha256=record['sha256'])
    actual = bind(target, row, body)
    desc = model['unwind']
    cie, fde = bytearray.fromhex(desc['cie']), bytearray.fromhex(desc['fde'])
    unwind.require(len(cie) == 32 and len(fde) == 84 and
                   desc['fde_offset'] + 4 - struct.unpack_from('<I', fde, 4)[0] == desc['cie_offset'],
                   'name parser CIE reference')
    unwind.require(cie[19:23] == fde[8:12] == fde[17:21] == bytes(4), 'name parser relocation fields')
    pos, base, table = actual['fde'], actual['cie_va'], actual['lsda_va']
    unwind.require((pos, base, table) == (record['fde'], 0x103d604, record['lsda']) and
                   actual['personality'] == 'rust_eh_personality', 'name parser references')
    struct.pack_into('<i', cie, 19, 0x64efa28 - base - 19)
    struct.pack_into('<ii', fde, 4, pos + 4 - base, start - pos - 8)
    struct.pack_into('<i', fde, 17, table - pos - 17)
    unwind.require(cie == target._record_bytes(base) and fde == target._record_bytes(pos)
                   and fde.hex() == record['fde_bytes'], 'name parser frame drift')
    # Compare the two trailing alignment bytes too, beyond the parsed call sites.
    lsda = bytes.fromhex(model['lsda'])
    offset = target._offset('.gcc_except_table', table)
    unwind.require(len(lsda) == 48 and lsda == actual['lsda'] + bytes(2)
                   and lsda == target.data[offset:offset + 48] and lsda.hex() == record['table'],
                   'name parser table drift')
    return 'equal'


def additional_records(target):
    packet = ITEMS / 'RE-005-i3912-asset-neighbors'
    doc = json.loads((packet / 'owners.json').read_bytes())
    unwind.require(doc['target_sha256'] == unwind.SHA256, 'name parser target digest')
    record = doc['records']['parse']
    verdict = checked_name_parser(target, doc['models']['parse'], record, (packet / 'name-unplaced.bin').read_bytes())
    yield record['start'], record['end'], verdict, packet.name
    yield from wave_records(target, json.loads((PACKET / 'wave_frames.json').read_bytes()))
    for family, addresses in AD23.items():
        packet = ITEMS / ('RE-010-i3924-ad23-' + family)
        doc = json.loads((packet / 'records.json').read_bytes())
        unwind.require(doc['target_sha256'] == unwind.SHA256, 'target digest')
        if family == 'hipkeys':
            blob = (packet / 'bodies.bin').read_bytes()
        else:
            blob = bytes.fromhex((packet / 'rebuilt.hex').read_text())
        for address in addresses:
            row, = (r for r in doc['records'] if r['start'] == address)
            yield address, row['end'], checked_pair(target, row, blob), packet.name
    for name, row, blob in other_pairs():
        yield row['start'], row['end'], checked_pair(target, row, blob), name
    packet = ITEMS / 'RE-010-node115-pending-evm-tx-check'
    doc = json.loads((packet / 'records.json').read_bytes())
    unwind.require(doc['target_sha256'] == unwind.SHA256, 'target digest')
    row, = doc['records']
    obj, = doc['objects']
    yield row['start'], row['end'], checked_pending(target, row, obj), packet.name


def sources():
    found = {}

    def put(start, end, result, name):
        found.setdefault(start, []).append((result, name, end))
    bulk = 'RE-002-node115-unwind-comparison'
    for r in csv.DictReader(open(ITEMS / bulk / 'results.tsv'), delimiter='\t'):
        put(int(r['start'], 16), None, r['result'], bulk)
    disp = 'RE-010-node115-dispatch-unwind'
    for r in json.loads((ITEMS / disp / 'records.json').read_text())['records']:
        put(int(r['start'], 16), int(r['end'], 16), 'equal', disp)
    wrap = 'RE-010-node115-wrapper-unwind'
    for r in json.loads((ITEMS / wrap / 'frames.json').read_text())['rows']:
        put(int(r['va'], 16), None, r['result'], wrap)
    # In the single-predicate link this frame has four extra CFA nops. The
    # four-predicate link checks the entire record against the same target.
    joint = 'RE-010-i3924-range-endpoints'
    data = json.loads((ITEMS / joint / 'joint.json').read_text())
    unwind.require(data['target'] == unwind.SHA256, 'range endpoint target')
    endpoint, = [r for r in data['functions'] if r['start'] == 0x4200d90]
    unwind.require(endpoint['frame'] == 'equal' and endpoint['cfa'][0] == endpoint['cfa'][1]
                   and len(bytes.fromhex(endpoint['native'])) == 249, 'joint range endpoint')
    put(endpoint['start'], endpoint['start'] + 249, 'equal', joint)
    for name in FRAMES:
        for r in frame_pairs(json.loads((ITEMS / name).read_text())):
            put(r[0], None, r[1], name.split('/')[0])
    objs = PACKET / 'objects.tsv'
    if objs.exists():
        for r in csv.DictReader(open(objs), delimiter='	'):
            put(int(r['start'], 16), None, r['result'], 'collect.py:' + r['packet'])
    for start, end, verdict, packet in additional_records(unwind.load_target()):
        put(start, end, verdict, packet)
    return found


def frame_pairs(obj):
    """(target start, result) for each record of obj that keeps a compiled and a target unwind frame."""
    if isinstance(obj, list):
        for v in obj:
            yield from frame_pairs(v)
    elif isinstance(obj, dict):
        if isinstance(obj.get('compiled_frame'), dict) and isinstance(obj.get('target_frame'), dict):
            c, t = obj['compiled_frame'], obj['target_frame']
            diff = unwind.differences(c, t)
            if not diff:
                yield t['start'], 'equal'
            elif diff == ['cfa'] and unwind.trimmed(bytes.fromhex(c['cfa'])) == unwind.trimmed(bytes.fromhex(t['cfa'])):
                yield t['start'], 'padding'
            else:
                yield t['start'], '-'.join(diff)
        for v in obj.values():
            yield from frame_pairs(v)


def open_reasons():
    out = {}
    for r in csv.DictReader(open(ITEMS / 'RE-002-node115-unwind-comparison' / 'open.tsv'), delimiter='\t'):
        for s in r['starts'].split():
            out[int(s, 16)] = r['reason']
    return out


def status(start, end, found, reasons):
    rows = [x for x in found.get(start, []) if x[2] is None or x[2] == end]
    if not rows:
        return 'open', '-', reasons.get(start, 'no-record')
    best = min(rows, key=lambda x: (RANK.get(x[0], 9), x[1]))
    return best[0], best[1], '-'


def table(ws):
    found, reasons = sources(), open_reasons()
    buf = io.StringIO()
    wr = csv.writer(buf, delimiter='\t', lineterminator='\n')
    wr.writerow(['start', 'end', 'bytes', 'id', 'status', 'source', 'open_reason'])
    rows = []
    for s in sorted(ws):
        e, wid = ws[s][0], ws[s][1]
        st, src, why = status(s, e, found, reasons)
        rows.append((s, e, st, src, why))
        wr.writerow([hex(s), hex(e), e - s, wid, st, src, why])
    return buf.getvalue(), rows


def summary(rows):
    out = {'windows': len(rows), 'bytes': sum(e - s for s, e, *_ in rows), 'by_status': {}, 'by_source': {},
           'open_by_reason': {}}
    for key, idx in (('by_status', 2), ('by_source', 3)):
        c, b = Counter(), Counter()
        for r in rows:
            c[r[idx]] += 1
            b[r[idx]] += r[1] - r[0]
        out[key] = {k: [c[k], b[k]] for k in sorted(c)}
    c, b = Counter(), Counter()
    for r in rows:
        if r[2] == 'open':
            c[r[4]] += 1
            b[r[4]] += r[1] - r[0]
    out['open_by_reason'] = {k: [c[k], b[k]] for k in sorted(c)}
    return out


def committed():
    ws = {}
    for r in csv.DictReader(open(PACKET / 'ledger.tsv'), delimiter='\t'):
        ws[int(r['start'], 16)] = (int(r['end'], 16), r['id'], '')
    return ws


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--refresh', action='store_true')
    args = ap.parse_args()
    if args.refresh:
        tsv, rows = table(windows())
        (PACKET / 'ledger.tsv').write_text(tsv)
        (PACKET / 'summary.json').write_text(json.dumps(summary(rows), indent=1, sort_keys=True) + '\n')
    ws = committed()
    tsv, rows = table(ws)
    if tsv != (PACKET / 'ledger.tsv').read_text():
        raise SystemExit('ledger.tsv differs from a fresh derivation')
    if json.loads((PACKET / 'summary.json').read_text()) != summary(rows):
        raise SystemExit('summary.json differs from ledger.tsv')
    s = summary(rows)
    print('windows', s['windows'], 'bytes', s['bytes'])
    for k, (n, b) in s['by_status'].items():
        print('status', k, n, 'bytes', b)
    for k, (n, b) in s['by_source'].items():
        print('source', k, n, 'bytes', b)
    for k, (n, b) in s['open_by_reason'].items():
        print('open', k, n, 'bytes', b)
    live = windows()
    print('registry drift since ledger: added', len(set(live) - set(ws)), 'removed', len(set(ws) - set(live)))
    print('ledger.py: OK')


if __name__ == '__main__':
    main()

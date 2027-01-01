"""Compiler and referent checks for tagged JSON ValidatorL1VoteAction on Linux #115."""
import argparse
from pathlib import Path
import json
import re
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-005-i3912-validator-vote-writers'))
import validator as v

EXPECTED = {
    0x50CEE10: (5483, 151),
    0x50D20A0: (5115, 140),
    0x46D1DD0: (5480, 151),
}


def index(binary):
    lookup = {}
    folder = binary.parent / 'deps' if (binary.parent / 'deps').is_dir() else binary.parent
    for file in sorted(folder.glob(f'{binary.name}*.rcgu.o')):
        obj = v.Object(file.read_bytes())
        for names, i, offset, n in obj.functions():
            for name in names:
                lookup.setdefault(name, []).append((obj, i, offset, n))
    return lookup


def label(symbol):
    text = subprocess.check_output(['c++filt', '-s', 'rust', '-p', symbol.split('.llvm.')[0]], text=True)
    return re.sub(r'::h[0-9a-f]{16}$', '', re.sub(r'\[[0-9a-f]+\]', '', text.strip()))


def helpers_for(node, report, im, slots, edges, rows, owner, names):
    symbols = {r['offset']:r['symbol'] for r in rows}
    helpers = {}
    for item in report['calls']:
        k = item['offset']
        proof = item.get('relative', item['dest'])
        dest, symbol = int(proof, 16), symbols[k]
        kind, pc = edges[k]
        if 'import' in item:
            resolve = v.plt if kind == 4 else v.ins_glob_dat
            assert resolve(im, pc) == item['import'] == symbol
        else:
            if kind == 9:
                pc = slots[pc]
            assert im.names.get(pc) == symbol or im.symbols[symbol] == pc
        if proof in helpers:
            found = helpers[proof]
            assert (found['symbol'], found['linked_va']) == (symbol, hex(pc))
            found['sites'].append(k)
            continue
        row = dict(sites=[k], linked_va=hex(pc), symbol=symbol, role=label(symbol))
        helpers[proof] = row
        if 'import' in item:
            row.update(status='import')
            continue
        compiled, target = v.body(im, pc), v.body(node, dest)
        row.update(source_size=len(compiled), target_size=len(target))
        if symbol in ('_rjem_malloc', '_rjem_sdallocx'):
            row.update(status='native-extent')
            continue
        # Match duplicate drop glue to the same object whenever possible.
        found = names[symbol]
        local = [x for x in found if x[0] is owner]
        picks = []
        for obj, i, off, size in local or found:
            if size != len(compiled):
                continue
            raw = obj.section(i)[off:off+size]
            refs = v.relocations(obj, i, off, size)
            if not v.compare(raw, compiled, refs)['relocation_qualified']:
                continue
            frame = v.unwind(obj.frame(i, off))
            if frame == v.unwind(im.frame(pc)):
                picks.append(dict(body=raw.hex(), relocations=refs, frame=frame))
        assert picks and all(x == picks[0] for x in picks)
        row.update(picks[0])
        row.update(measure(node, dest, row))
    return helpers


def measure(node, dest, item):
    raw = bytes.fromhex(item['body'])
    target = v.body(node, dest)
    assert len(raw) == item['source_size'] and len(target) == item['target_size']
    gaps = [k for k, x in v.unwind(node.frame(dest)).items() if x != item['frame'][k]]
    if len(raw) != len(target):
        return dict(status='rust-extent', frame_gaps=gaps)
    result = v.compare(raw, target, item['relocations'])
    status = 'fixed-and-frame' if not gaps and result['relocation_qualified'] else 'rust-differences'
    return dict(status=status, frame_gaps=gaps, comparison=result)


def data_for(im, slots, root, boundary, edges, obj, sec, report):
    data = []
    for row in report['data']:
        k = row['offset']
        kind, pc = edges[k]
        assert kind == 2
        if 'line' in row:
            expect = row['line'], row['column']
            # Source paths vary by Cargo's vendor root. Bind the crate and
            # source file as well as the line and column in both images.
            payload = v.read_data(im, slots, pc, expect, root, boundary)
            assert payload['path'].endswith('/src/ser.rs')
            assert re.fullmatch(r'serde_json(?:-1\.0\.154)?/src/ser.rs', payload['path'])
        else:
            v.object_data(obj, sec, k, row)
            payload = v.read_data(im, slots, pc, row.get('literal'), root, boundary)
            assert payload == {key:value for key, value in row.items() if key not in ('offset', 'dest')}
        data.append(dict(offset=k, dest=hex(pc), **payload))
    return data


def extract(node, slots, va, binary):
    n, count = EXPECTED[va]
    report = v.target_info(node, slots, va)
    im = v.Image(binary.read_bytes())
    names, links = index(binary), v.relative(im)
    pc, = [k for k, name in im.names.items() if 'ValidatorL1VoteAction' in name and
           '9serialize' in name and k in im.fdes and len(v.body(im, k)) == n]
    symbol = im.names[pc]
    (obj, sec, off, size), = names[symbol]
    assert off == 0 and size == n
    raw = obj.section(sec)
    linked = v.body(im, pc)
    frame = v.unwind(obj.frame(sec, off))
    assert frame == v.unwind(im.frame(pc)) == v.unwind(node.frame(va))
    rows = v.relocations(obj, sec, off, n)
    assert len(rows) == count
    assert v.compare(raw, linked, rows)['relocation_qualified']
    target = v.body(node, va)
    result = v.compare(raw, target, rows)
    assert result['relocation_qualified']
    v.bindings(target, va, report, rows)
    edges, branches, bounds = v.refs(linked, pc)
    assert branches == report['branches']
    assert [(r['offset'], r['kind']) for r in rows] == [(k, x[0]) for k, x in edges.items()]
    data = data_for(im, links, pc, bounds, edges, obj, sec, report)
    helpers = helpers_for(node, report, im, links, edges, rows, obj, names)
    return dict(start=va, end=va+n, target=report, symbol=symbol, source_body_sha256=v.digest(raw),
                linked_va=hex(pc), linked_body=linked.hex(), linked_data=data,
                frame=frame, relocations=rows, comparison=result, helpers=helpers), raw

def verify(node, slot, record, raw):
    va = record['start']
    n, count = EXPECTED[va]
    assert record['target'] == (report := v.target_info(node, slot, va))
    assert record['end'] == va + n
    assert record['source_body_sha256'] == v.digest(raw) and len(raw) == n
    assert record['frame'] == v.unwind(node.frame(va))
    target = v.body(node, va)
    rows = record['relocations']
    assert len(rows) == count
    v.bindings(target, va, report, rows)
    result = v.compare(raw, target, rows)
    assert result == record['comparison'] and result['relocation_qualified']
    linked = bytes.fromhex(record['linked_body'])
    root = int(record['linked_va'], 16)
    assert v.compare(raw, linked, rows)['relocation_qualified']
    for obj, src in zip(record['linked_data'], report['data'], strict=True):
        assert obj['offset'] == src['offset']
        assert int(obj['dest'], 16) == v.field(linked, root, obj['offset'])
        for k in ('line', 'column', 'literal', 'table'):
            assert obj.get(k) == src.get(k)
    symbols = {r['offset']:r['symbol'] for r in rows}
    helpers = record['helpers']
    for dest, item in helpers.items():
        sites = [r['offset'] for r in report['calls'] if r.get('relative', r['dest']) == dest]
        assert sites == item['sites'] and all(symbols[k] == item['symbol'] for k in sites)
        status = item['status']
        if status == 'import':
            assert item['symbol'] in ('memcpy', '_Unwind_Resume')
        elif status == 'native-extent':
            assert item['symbol'] in ('_rjem_malloc', '_rjem_sdallocx')
            assert item['source_size'] != item['target_size'] == report['targets'][dest]['size']
        else:
            expected = measure(node, int(dest, 16), item)
            assert all(item[k] == val for k, val in expected.items())
    assert sum(len(h['sites']) for h in helpers.values()) == len(report['calls'])
    rust = [h for h in helpers.values() if 'frame_gaps' in h]
    ok = sum(h['status'] == 'fixed-and-frame' for h in rust)
    print(f'{va:#x} complete {n} bytes, raw {result["raw_equal_bytes"]}, '
          f'fixed {result["equal_non_relocation_bytes"]}/{result["non_relocation_bytes"]}, '
          f'{len(rows)} ELF relocations, CIE/CFI/LSDA agree.')
    print(f'{len(report["data"])} data operands with seven table entries. '
          f'{len(report["calls"])} calls, {ok}/{len(rust)} immediate Rust helper bodies and frames agree.')
    for dest, item in helpers.items():
        if item['status'] not in ('fixed-and-frame', 'import'):
            print(f'  {dest} {item["role"]} {item["status"]} {item["source_size"]}/{item["target_size"]}')


def controls(node, slot, record, raw):
    va = record['start']
    target, rows, report = v.body(node, va), record['relocations'], record['target']
    mutable = bytearray(raw)
    mask = {r['offset'] + i for r in rows for i in range(4)}
    for k in range(len(raw)):
        if k in mask:
            continue
        mutable[k] ^= 1
        assert not v.compare(mutable, target, rows)['relocation_qualified']
        mutable[k] ^= 1
    for row in rows:
        changed = bytearray(target)
        changed[row['offset']] ^= 1
        assert v.compare(raw, changed, rows)['relocation_qualified']
        v.expect_failure(lambda: v.operands(changed, va, report))
    v.expect_failure(lambda: v.compare(raw[:-1], target, rows))
    v.expect_failure(lambda: v.compare(raw, target, rows + rows[:1]))
    v.expect_failure(lambda: v.bindings(target, va, report, rows[1:]))
    changed = [dict(q) for q in record['linked_data']]
    changed[0]['table'] = dict(changed[0]['table'])
    table = changed[0]['table']
    table['D'], table['Q'] = table['Q'], table['D']
    v.expect_failure(lambda: verify(node, slot, dict(record, linked_data=changed), raw))
    changed = [dict(q) for q in record['linked_data']]
    changed[1]['literal'] = 'Q'
    v.expect_failure(lambda: verify(node, slot, dict(record, linked_data=changed), raw))
    changed = [dict(q) for q in record['linked_data']]
    changed[-1]['line'] += 1
    v.expect_failure(lambda: verify(node, slot, dict(record, linked_data=changed), raw))
    v.expect_failure(lambda: verify(node, slot, dict(record, frame=dict(record['frame'], lsda='')), raw))
    print(f'Rejected {len(raw)-len(mask)} fixed-byte corruptions, {len(rows)} retargeted operands, '
          'truncation, duplicate or missing relocation, swapped table entries, wrong key, '
          'panic line and missing LSDA.')


def portable(record):
    copy = {k:val for k,val in record.items() if k != 'linked_data'}
    return v.portable(copy)


def candidate(records):
    paths = [(HERE / name).relative_to(v.ROOT).as_posix() for name in ('records.json', 'bodies.bin')]
    evidence, source = paths
    windows = []
    for i, r in enumerate(records):
        va = r['start']
        t = r['target']
        windows.append(dict(id=f'node115-aw-validator-vote-{va:x}',
            label=f'Tagged ValidatorL1VoteAction::serialize, {t["fmt"]} at {va:#x}',
            target='node115', component='action-wire', start=va, end=int(t['end'], 16),
            target_body_sha256=t['target_body_sha256'], evidence=evidence,
            source=dict(path=source, encoding='binary', offset=r['source_offset'],
                        body_sha256=r['source_body_sha256']),
            source_kind='first-party clean-room Rust, rustc 1.95.0 ThinLTO',
            boundary_basis='Complete #115 FDE and equal compiler symbol extent. CIE, CFI, LSDA, data and '
                           'jump table agree. Immediate helper comparisons in records.json.',
            relocations=dict(path=evidence, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={p:v.digest((v.ROOT/p).read_bytes()) for p in paths})


def main():
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--link', nargs=2, action='append', metavar=('VA', 'BINARY'))
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--candidate', type=Path)
    args = ap.parse_args()
    data = v.TARGET.read_bytes()
    assert v.digest(data) == v.SHA
    print('Static Linux x86-64 node #115', v.SHA)
    node = v.Image(data, v.TARGET_NAMES)
    slots = v.relative(node)
    evidence, source = HERE/'records.json', HERE/'bodies.bin'
    inputs = {int(k, 16): Path(file) for k, file in args.link or []}
    if args.write:
        assert inputs
        blob, records = bytearray(), []
        for va, path in inputs.items():
            record, raw = extract(node, slots, va, path)
            record['source_offset'] = len(blob)
            verify(node, slots, record, raw)
            records.append(record)
            blob.extend(raw)
        source.write_bytes(blob)
        evidence.write_text(json.dumps(dict(target_sha256=v.SHA, records=records), indent=2, sort_keys=True)+'\n')
    doc = json.loads(evidence.read_bytes())
    assert doc['target_sha256'] == v.SHA
    blob = source.read_bytes()
    pos = 0
    for record in doc['records']:
        va = record['start']
        assert record['source_offset'] == pos
        raw = blob[pos:pos+EXPECTED[va][0]]
        pos += len(raw)
        verify(node, slots, record, raw)
        if va in inputs and not args.write:
            new, rebuilt = extract(node, slots, va, inputs.pop(va))
            new['source_offset'] = record['source_offset']
            assert raw == rebuilt and portable(new) == portable(record)
            print('Independent compiler replay agrees on bytes, frames, referents and helper comparisons.')
        controls(node, slots, record, raw)
    assert len(blob) == pos and (args.write or not inputs)
    if args.candidate:
        args.candidate.write_text(json.dumps(candidate(doc['records']), indent=2, sort_keys=True)+'\n')


if __name__ == '__main__':
    main()

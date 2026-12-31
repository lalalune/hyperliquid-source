"""RE-004 #3913. Place two borrowed node #115 FeeRow writers and the second user_states
sequence writer that calls one of them. Nothing captured is run.

verify.py          replay the stored bodies against the binary
verify.py --write  also regenerate records.json and bodies.bin from work/fees-row-prelink
"""
import hashlib
import json
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
hexrow = runpy.run_path(str(HERE.parent / 'RE-004-fees-row-hex/verify_rows.py'))
target, prior, lib = (hexrow[k] for k in ('target', 'prior', 'lib'))
# FDE start, index in the RE-004-fees-row-hex edge table, source form, collection writer.
ROWS = [(0x28b6ee0, 1, 'plain', 0x220fe90), (0x3c1bd60, 3, 'iter', 0x4196d10)]
# The second sequence writer reuses the compiled body of the registered first one.
SEQ = HERE.parent / 'RE-004-fees-users-seq'
FIRST, SECOND = 0x220fe90, 0x4196d10
OPEN = {'plain': 0x28b6790, 'iter': 0x3c1c2d0}
BASE = HERE.relative_to(ROOT).as_posix()


def _strict_object_pairs_226_0334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def objects(run):
    # hexrow.objects uses its module global WORK. Point it at this build.
    hexrow['objects'].__globals__['WORK'] = ROOT / 'work/fees-row-prelink'
    return hexrow['objects'](run)


def build(run, img, fs):
    out = []
    for va, ix, form, _ in ROWS:
        rows, defs = objects(run + '/' + form)
        elf, sym, sec = rows[True]
        body, frame = sec.data(), fs.range_of(va)
        assert frame['start'] == va and frame['end'] - va == len(body) == 1381
        rels = hexrow['bind'](rows[True], defs, ix, prior['instructions'](img, fs, va), img, fs)
        unwind = prior['unwind'](elf, sym, frame, img, True)
        assert unwind['object_fde'][42:] == unwind['target_fde'][42:]
        assert len(bytes.fromhex(unwind['table'])) == 84
        own = rows[False][2].data()
        assert len(own) == 1936 and fs.range_of(OPEN[form])['end'] - OPEN[form] == 1872
        out.append((body, dict(start=va, end=va+1381, form=form, symbol=sym.name,
                               relocations=rels, unwind=unwind)))
    return out


def differences(body, rels, va, img):
    placed, dst = lib['place'](va, body, rels), img.read(va, len(body))
    return [i for i in range(len(dst)) if placed[i] != dst[i]]


def controls(img, fs):
    result = {}
    for form in ('plain', 'iter'):
        for va, ix, own, _ in ROWS:
            rows, defs = objects('none/' + form)
            seq = prior['instructions'](img, fs, va)
            rels = hexrow['bind'](rows[True], defs, ix, seq, img, fs)
            key = 'no hint, %s source against %#x' % (form, va)
            result[key] = differences(rows[True][2].data(), rels, va, img)
            assert result[key]
            if form != own:
                rows, defs = objects('a/' + form)
                rels = hexrow['bind'](rows[True], defs, ix, seq, img, fs)
                key = 'hint, %s source against %#x' % (form, va)
                result[key] = differences(rows[True][2].data(), rels, va, img)
                assert result[key]
    rows, defs = objects('b/wrong')
    good, _ = objects('b/plain')
    assert rows[True][2].data() == good[True][2].data()
    try:
        hexrow['bind'](rows[True], defs, 1, prior['instructions'](img, fs, ROWS[0][0]), img, fs)
    except AssertionError:
        result['key f in place of F'] = 'same code, literal rejected'
    else:
        raise AssertionError('lowercase key accepted')
    return result


def replay(doc, bodies, img, fs, dyn):
    for i, (row, (va, ix, _, parent)) in enumerate(zip(doc['records'], ROWS, strict=True)):
        body, rels = bodies[i*1381:(i+1)*1381], row['relocations']
        dst = img.read(va, 1381)
        frame = fs.range_of(va)
        assert (row['start'], row['end']) == (va, va+1381) == (frame['start'], frame['end'])
        assert hashlib.sha256(body).hexdigest() == row['source_body_sha256']
        assert hashlib.sha256(dst).hexdigest() == row['target_body_sha256']
        assert target.callers(img, fs, va) == [parent]
        stats = lib['byte_progress'].compare(body, dst, rels)
        assert stats['relocation_qualified'] and stats == row['result']
        assert len(rels) == 31 and lib['place'](va, body, rels) == dst
        ends = {j.address + j.size: j for j in prior['instructions'](img, fs, va)}
        for j, r in enumerate(rels):
            # The operand decoded from the ELF names the recorded destination.
            ins = ends[va + r['offset'] + 4]
            got = ins.operands[0].imm if ins.bytes[0] == 0xe8 else ins.address + ins.size + ins.disp
            assert got == r['symbol_va'] == hexrow['EDGES'].get(r['label'], [got]*4)[ix]
            if r['kind'] == 2:
                assert img.read(got, 1) == r['label'].encode()
            elif r['kind'] == 4 and got != 0x63f0a50:
                assert fs.range_of(got)['start'] == got
            elif r['kind'] == 9:
                assert dyn[got][:2] == (8, 0) and fs.range_of(dyn[got][2])['start'] == dyn[got][2]
            moved = rels[:j] + [dict(r, symbol_va=got+1)] + rels[j+1:]
            assert lib['place'](va, body, moved) != dst
        assert ''.join(r['label'] for r in rels if r['kind'] == 2) == 'rFmlT'
        placed = lib['place'](va, body, rels)
        for bit in range(len(dst)*8):
            bad = bytearray(dst)
            bad[bit//8] ^= 1 << bit % 8
            assert bad != placed
        assert all(img.read(va+s, 1381) != dst for s in (-1, 1))
        guards = [j.address - va for j in prior['instructions'](img, fs, va)
                  if j.mnemonic == 'cmp' and j.op_str == 'byte ptr [r14 + 0xb], 0']
        print(hex(va), 'placed 1381/1381, raw', stats['raw_equal_bytes'], 'fields 31, zero guards at', guards)
        u = row['unwind']
        assert u['object_fde'][42:] == u['target_fde'][42:]
        assert img.read(frame['fde'], len(u['target_fde'])//2).hex() == u['target_fde']
    print('22096 bit flips and 62 moved destinations rejected')


def sequence(img, fs, dyn):
    """Bind the 38 fields of the 0x220fe90 build to the operands decoded at 0x4196d10."""
    first, = json.loads((SEQ/'census.json').read_text())['records']
    body = (SEQ/'bodies.bin').read_bytes()
    n = len(body)
    assert first['start'] == FIRST and n == 2324 == first['end'] - FIRST
    frame = fs.range_of(SECOND)
    assert frame['start'] == SECOND and frame['end'] - SECOND == n
    ends = [{i.address + i.size - va: i for i in prior['instructions'](img, fs, va)} for va in (FIRST, SECOND)]
    assert [(o, i.mnemonic) for o, i in ends[0].items()] == [(o, i.mnemonic) for o, i in ends[1].items()]
    dst, rels, pairs = img.read(SECOND, n), [], []
    for r in first['relocations']:
        dest = []
        for table in ends:
            ins = table[r['offset'] + 4]
            dest.append(ins.operands[0].imm if ins.bytes[0] == 0xe8 else ins.address + ins.size + ins.disp)
        assert dest[0] == r['symbol_va'] and r['addend'] == -4
        a, b = dest
        if r['kind'] == 9:
            assert a == b and dyn[a][0] in (1, 6, 8)
        elif r['kind'] == 4 and a != b:
            same = fs.range_of(a), fs.range_of(b)
            assert [f['start'] for f in same] == dest
        elif r['kind'] == 2:
            # Panic Location: path pointer, length, line and column.
            assert dyn[a] == dyn[b] and img.read(a+8, 16) == img.read(b+8, 16)
            assert int.from_bytes(img.read(b+16, 4), 'little') == 525
        rels.append(dict(offset=r['offset'], width=4, kind=r['kind'], addend=-4, label=r['label'],
                         symbol=r['symbol'], symbol_va=b))
        if a != b:
            pair = [a, b] + [fs.range_of(x)['end'] - x if r['kind'] == 4 else 24 for x in dest]
            if pair not in pairs:
                pairs.append(pair)
    assert lib['place'](SECOND, body, rels) == dst
    # The first writer's destinations do not reproduce the second one.
    wrong = [dict(r, symbol_va=q['symbol_va']) for r, q in zip(rels, first['relocations'])]
    assert lib['place'](SECOND, body, wrong) != dst
    for row, field in zip(ROWS, (0, 1)):
        assert [p for p in pairs if row[0] == p[field]], hex(row[0])
    for j, r in enumerate(rels):
        assert lib['place'](SECOND, body, rels[:j] + [dict(r, symbol_va=r['symbol_va']+1)] + rels[j+1:]) != dst
    stats = lib['byte_progress'].compare(body, dst, rels)
    assert stats['relocation_qualified'] and target.callers(img, fs, SECOND) == [0x3c13960]
    return dict(start=SECOND, end=SECOND+n, relocations=rels, result=stats, pairs=pairs,
                source_body_sha256=hashlib.sha256(body).hexdigest(),
                target_body_sha256=hashlib.sha256(dst).hexdigest())


def registry(doc):
    rows = []
    for i, r in enumerate(doc['records']):
        rows.append(dict(id='node115-i3913-fees-row-borrowed-%x' % r['start'], target='node115', component='fees',
                         label='user_states FeeRow MessagePack writer, borrowed Vec', start=r['start'], end=r['end'],
                         target_body_sha256=r['target_body_sha256'],
                         source_kind='Rust 1.95.0 ThinLTO FeeRow::serialize',
                         boundary_basis='Complete .text FDE and post-LTO STT_FUNC',
                         source=dict(path=BASE+'/bodies.bin', encoding='binary', offset=i*1381, length=1381,
                                     body_sha256=r['source_body_sha256']),
                         evidence=BASE+'/records.json',
                         relocations=dict(path=BASE+'/records.json', pointer=['records', i, 'relocations'])))
    r, path = doc['sequence'], SEQ.relative_to(ROOT).as_posix() + '/bodies.bin'
    rows.append(dict(id='node115-i3913-fees-users-seq-%x' % SECOND, target='node115', component='fees',
                     dependency='vendored-crates', label='rmp-serde user_states IndexMap sequence writer, second copy',
                     start=r['start'], end=r['end'], target_body_sha256=r['target_body_sha256'],
                     source_kind='Rust 1.95.0 ThinLTO rmp-serde 1.3.0, body of node115-fees-users-seq-220fe90',
                     boundary_basis='Complete .text FDE, user_states caller, collect_seq STT_FUNC',
                     source=dict(path=path, encoding='binary', offset=0, length=2324,
                                 body_sha256=r['source_body_sha256']),
                     evidence=BASE+'/records.json',
                     relocations=dict(path=BASE+'/records.json', pointer=['sequence', 'relocations'])))
    return rows


def main():
    if not __debug__:
        raise RuntimeError('assertions required')
    blob = (ROOT/target.BINARY).read_bytes()
    print('node #115', target.check_digest(blob))
    img = target.Image(blob)
    fs = target.Fdes(img)
    tools = hexrow['old']['pretty'].image_tools(blob)
    hexrow['old']['references'](blob, tools, fs)
    if sys.argv[1:] == ['--write']:
        a = build('a', img, fs)
        assert a == build('b', img, fs)
        doc_bodies = b''
        for body, row in a:
            va = row['start']
            dst = img.read(va, 1381)
            row.update(source_offset=len(doc_bodies), source_body_sha256=hashlib.sha256(body).hexdigest(),
                       target_body_sha256=hashlib.sha256(dst).hexdigest(),
                       result=lib['byte_progress'].compare(body, dst, row['relocations']))
            doc_bodies += body
        doc = dict(target_sha256=target.SHA256, records=[r for _, r in a], controls=controls(img, fs),
                   sequence=sequence(img, fs, tools[2]))
        (HERE/'records.json').write_text(json.dumps(doc, indent=1) + '\n')
        (HERE/'bodies.bin').write_bytes(doc_bodies)
    doc = json.loads((HERE/'records.json').read_text(), object_pairs_hook=_strict_object_pairs_226_0334)
    assert doc['target_sha256'] == target.SHA256
    replay(doc, (HERE/'bodies.bin').read_bytes(), img, fs, tools[2])
    seq = sequence(img, fs, tools[2])
    assert json.loads(json.dumps(seq)) == doc['sequence']
    print(hex(SECOND), 'placed 2324/2324, raw', seq['result']['raw_equal_bytes'], 'fields 38, callee pairs')
    for a, b, m, n in seq['pairs']:
        print('  ', hex(a), hex(b), 'extents', m, n)
    for k, v in doc['controls'].items():
        print('control', k, v)


if __name__ == '__main__':
    main()

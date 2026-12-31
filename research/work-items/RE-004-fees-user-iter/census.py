"""RE-004 #3913. Fee user row cleanup, static node #115 ELF VAs."""
import json
from pathlib import Path
import runpy
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / 'research/work-items'
sys.path.insert(0, str(ITEMS / 'RE-004-fees-day-pretty'))
from census import calls, pretty, target

WINDOW_PREFIX = 'node115-fees-user-iter-'
VA, SIZE = 0x3009a80, 72
TABLE = 0x6567b4
support = runpy.run_path(str(ITEMS/'RE-004-fees-optional-state/support.py'))
unwind = runpy.run_path(str(ITEMS/'RE-004-fees-user-row/census.py'))['unwind']
refs, span = support['refs'], support['span']
DIRECT = {'5State': 0x3029240, '3std2io5error5Error': 0x3025e80, '5L1Map': 0x30034a0,
          '4Usery': 0x3905690, '5Token': 0x3906900, '_Unwind_Resume': 0x63f0a50}
SLOTS = {'unwrap_failed': (0x64df830, 0x1680c10), '_rjem_sdallocx': (0x64df4a0, 0x635de30), 'panic_in_cleanup': (0x64df4c0, 0x1680cab)}


STATE = 0x3029240
SIZES = {VA: 72, STATE: 397}


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    evidence, data = base+'/census.json', base+'/bodies.bin'
    windows = []
    for i, (va, r) in enumerate(zip(SIZES, records, strict=True)):
        assert r['start'] == va and r['end'] == va+SIZES[va] and r['result']['relocation_qualified']
        windows.append(dict(id=WINDOW_PREFIX+format(va, 'x'), target='node115', component='fees',
                            dependency='rust-core',
                            label=('core drop for MessagePack fee user pair with IO error at +40' if va == VA else
                                   'core drop for fee UserState with two inlined L1Map drops'),
                            start=va, end=r['end'], target_body_sha256=r['target_body_sha256'],
                            source_kind='Rust 1.95.0 ThinLTO', boundary_basis='Full .text FDE and post-LTO STT_FUNC',
                            source=dict(path=data, encoding='binary', offset=r['source_offset'], length=SIZES[va],
                                        body_sha256=r['source_body_sha256']),
                            evidence=evidence, relocations=dict(path=evidence, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={data: bodies_sha, evidence: census_sha})


def objects(run):
    units = [pretty.parse(f.read_bytes()) for f in sorted(
        (ROOT/'work/fees-tracker-field'/('iter-'+run)).glob('user.user.*.rcgu.o'))]
    defs = {s[0]: (u, s) for u in units for s in u[3] if s[1] == 2 and s[2] and s[4]}
    root, = [k for k in defs if 'drop_in_place' in k and '6ResultT' in k and '4User' in k]
    return defs, root


def compare(run, fs, tools):
    read, got, dyn, _ = tools
    defs, root = objects(run)
    assert '12UserFeeState' in root and 'rmp_serde' in root
    todo = {VA: root}
    records = {}
    while todo:
        va, name = todo.popitem()
        u, s = defs[name]
        source = span(u, s)
        assert source == u[1][s[2]] and s[3] == 0
        frame = fs.range_of(va)
        assert frame['start'] == va
        raw = read(va, frame['end']-va)
        row = dict(start=va, end=frame['end'], frame=frame, symbol=name,
                   target_hex=raw.hex(), target_body_sha256=pretty.sha(raw),
                   source_hex=source.hex(), source_body_sha256=pretty.sha(source))
        records[va] = row
        if va in (0x3025e80, 0x3905690, 0x3906900):
            assert (len(source), len(raw)) == {0x3025e80: (173, 209), 0x3905690: (938, 938),
                                                0x3906900: (958, 938)}[va]
            row['fields'] = [dict(offset=o, width=4, kind=k, addend=a) for o,k,a,_ in refs(u,s[2])]
            if len(source) == len(raw):
                row['difference'] = pretty.compare(source, raw, row['fields'])
                assert not row['difference']['relocation_qualified']
            continue
        row['unwind'] = support['frame_check'](u, s[2], name, frame, tools, unwind)
        ins = list(capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(raw, va))
        assert sum(op.size for op in ins) == len(raw)
        fields, linked = [], bytearray(source)
        for off, k, a, sym in refs(u, s[2]):
            key = sym[0] or u[0][sym[2]]['name']
            assert a == -4 and source[off:off+4] == bytes(4)
            op, = [x for x in ins if x.address+x.size == va+off+4]
            field = dict(offset=off, width=4, kind=k, addend=a, symbol=key)
            if k == 2:
                assert va == VA and name in key and op.mnemonic == 'lea'
                dest = TABLE
                assert span(u, sym) == bytes(28)
                branches = []
                for j, kind, add, t in refs(u, sym[2]):
                    assert (j, kind, t[2]) == (len(branches)*4, 2, s[2])
                    branch = va+add-j
                    assert read(dest+j, 4) == struct.pack('<i', branch-dest)
                    assert branch in {x.address for x in ins}
                    branches.append(branch)
                assert branches == [va+32]*2+[va+71]*3+[va+50]*2
                row['branches'] = branches
            elif k == 9:
                (dest, addr), = [v for token, v in SLOTS.items() if token in key]
                assert op.mnemonic in ('mov', 'call', 'jmp') and 'rip' in op.op_str
                assert got['address'] <= dest < got['address']+got['size']
                assert dyn[dest] == (8, 0, addr)
                field['relative_target'] = addr
            else:
                assert k == 4 and op.bytes[0] in (0xe8, 0xe9)
                token = next(t for t in DIRECT if t in key)
                dest = DIRECT[token]
                if dest != 0x63f0a50:
                    assert fs.range_of(dest)['start'] == dest
                if dest in (0x3029240, 0x30034a0, 0x3905690, 0x3906900, 0x3025e80):
                    todo[dest] = key.removeprefix('.text.')
            field['symbol_va'] = dest
            fields.append(field)
            struct.pack_into('<i', linked, off, dest+a-va-off)
        result = pretty.compare(source, raw, fields)
        assert linked == raw and result['relocation_qualified']
        row.update(relocations=fields, result=result)
    return records


def main():
    if not __debug__:
        raise RuntimeError('assertions required')
    blob = (ROOT/target.BINARY).read_bytes()
    print('node #115', target.check_digest(blob))
    img = target.Image(blob)
    fs, tools = target.Fdes(img), pretty.image_tools(blob)
    read, got, dyn, dynname = tools
    runpy.run_path(str(ITEMS/'RE-004-fees-user-row/census.py'))['references'](blob, tools, fs)
    records = compare('a', fs, tools)
    assert records == compare('b', fs, tools)
    assert set(records) == {VA, STATE, 0x30034a0, 0x3905690, 0x3906900, 0x3025e80}
    assert (0x3137a59, 0x329f6a0) in calls(img, fs, 0x31375b0)
    assert (0x3137f62, STATE) in calls(img, fs, 0x31375b0)
    assert (0x32a0ccf, STATE) in calls(img, fs, 0x329f6a0)
    sources = bytearray()
    expected = {VA: [0x31375b0], STATE: [0x31375b0, 0x329f6a0]}
    for va in [VA, STATE, 0x30034a0]:
        r = records[va]
        n = r['end']-va
        body = bytes.fromhex(r['source_hex'])
        raw = bytes.fromhex(r['target_hex'])
        print(hex(va), hex(va+n), 'FDE', hex(r['frame']['fde']), r['result']['raw_equal_bytes'],
              'of', n, 'placed fields', len(r['relocations']))
        if va in SIZES:
            assert target.callers(img, fs, va) == expected[va]
            sites = [site for p in expected[va] for site, dst in calls(img, fs, p) if dst == va]
            r.update(sites=sites, source_offset=len(sources))
            sources.extend(body)
            print('direct sites', list(map(hex, sites)))
            masks = {i for f in r['relocations'] for i in range(f['offset'], f['offset']+4)}
            hits = []
            for start, end in zip(fs.starts, fs.starts[1:]):
                if end-start < n or read(start, 16) != body[:16]:
                    continue
                if all(i in masks or a == b for i, (a,b) in enumerate(zip(body, read(start,n)))):
                    if fs.range_of(start)['end'] == start+n:
                        hits.append(start)
            assert hits == ([VA] if va == VA else [STATE, 0x3d95c80, 0x3ddd0e0, 0x3f3bf00, 0x46ec970])
            excluded = {}
            for twin in hits[1:]:
                others = calls(img, fs, twin)
                own = calls(img, fs, va)
                assert len(others) == len(own)
                count = sum(x != y for (_,x),(_,y) in zip(own, others))
                assert count > 0
                print('excluded', hex(twin), count, 'different direct destinations')
                excluded[twin] = others
            r['excluded_calls'] = excluded
            r['shapes'] = hits
            print('indexed shapes', list(map(hex, hits)))
        linked = bytearray(body)
        for f in r['relocations']:
            o = f['offset']
            struct.pack_into('<i', linked, o, f['symbol_va']+f['addend']-va-o)
        assert linked == raw
        for f in r['relocations']:
            o = f['offset']
            shifted = linked.copy()
            struct.pack_into('<i', shifted, o, f['symbol_va']+f['addend']-va-o+1)
            assert shifted != raw
        for bit in range(n*8):
            corrupt = linked.copy()
            corrupt[bit//8] ^= 1 << (bit%8)
            assert corrupt != raw
        assert read(va-1,n) != raw and read(va+1,n) != raw
        print('rejected', n*8, 'bits, all moved fields and two shifted extents')
    for va in (0x3905690, 0x3906900, 0x3025e80):
        r = records[va]
        print('unplaced', hex(va), len(r['source_hex'])//2, 'vs', r['end']-va)
    defs, root = objects('control')
    other, = [name for name in defs if 'drop_in_place' in name and '5State' in name and '6ResultT' not in name]
    u,s = defs[other]
    src = span(u,s)
    assert len(src) == 397
    fields = [dict(offset=o, width=4, kind=k, addend=a) for o,k,a,_ in refs(u,s[2])]
    assert not pretty.compare(src, read(STATE,397), fields)['relocation_qualified']
    old = (ITEMS/'RE-004-fees-user-cleanup/bodies.bin').read_bytes()
    assert [i for i in range(72) if old[i] != sources[i]] == [33,34]
    assert sources[32:36] == bytes.fromhex('4883c728')
    print('control four units rejected, first pair differs at 33 and 34')
    bad = [TABLE+i for i in range(0,28,4)] + [records[v]['frame']['fde']+12 for v in (VA,STATE,0x30034a0)]
    bad.append(records[STATE]['unwind']['lsda_va'])
    for at in bad+[0x64df4a0, 0x64df4c0]:
        def corrupt(addr,size):
            b = bytearray(read(addr,size))
            if addr <= at < addr+size:
                b[at-addr] ^= 1
            return bytes(b)
        moved = dyn.copy()
        if at in dyn:
            kind, idx, dest = dyn[at]
            moved[at] = kind, idx, dest+1
        try:
            compare('a',fs,(corrupt,got,moved,dynname))
        except AssertionError:
            continue
        raise ValueError(hex(at))
    print('rejected seven dispatch, four unwind and two dynamic mutations')
    doc = dict(target_sha256=target.SHA256, records=[records.pop(v) for v in SIZES],
               helpers=records, control_hex=src.hex(), control_fields=fields)
    for filename, data in [('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()), ('bodies.bin',sources)]:
        path = HERE/filename
        if sys.argv[1:] == ['--write']:
            path.write_bytes(data)
        assert path.read_bytes() == data


if __name__ == '__main__':
    main()

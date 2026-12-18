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

WINDOW_PREFIX = 'node115-fees-user-cleanup-'
VA, SIZE = 0x1882570, 72
TABLE = 0x4ad7d0
support = runpy.run_path(str(ITEMS/'RE-004-fees-optional-state/support.py'))
unwind = runpy.run_path(str(ITEMS/'RE-004-fees-user-row/census.py'))['unwind']
refs, span = support['refs'], support['span']
DIRECT = {'5State': 0x18a1220, '3std2io5error5Error': 0x189e140, '5L1Map': 0x187ba00,
          '4Usery': 0x2474d20, '5Token': 0x2470760, '_Unwind_Resume': 0x63f0a50}
SLOTS = {'unwrap_failed': (0x64df830, 0x1680c10), '_rjem_sdallocx': (0x64df4a0, 0x635de30), 'panic_in_cleanup': (0x64df4c0, 0x1680cab)}


def build_delta(records, bodies_sha, census_sha):
    r, = records
    assert r['start'] == VA and r['end'] == VA+SIZE and r['result']['relocation_qualified']
    prefix = HERE.relative_to(ROOT).as_posix()
    evidence, data = prefix + '/census.json', prefix + '/bodies.bin'
    window = dict(id=WINDOW_PREFIX+format(VA, 'x'), target='node115', component='fees',
                  dependency='rust-core', label='core drop_in_place of MessagePack Result for fee user pair',
                  start=VA, end=VA+SIZE, target_body_sha256=r['target_body_sha256'],
                  source_kind='Rust 1.95.0 ThinLTO', boundary_basis='Full .text FDE and post-LTO STT_FUNC',
                  source=dict(path=data, encoding='binary', offset=0, length=SIZE,
                              body_sha256=r['source_body_sha256']),
                  evidence=evidence, relocations=dict(path=evidence, pointer=['records', 0, 'relocations']))
    return dict(windows=[window], evidence_sha256={data: bodies_sha, evidence: census_sha})


def objects(run):
    units = [pretty.parse(f.read_bytes()) for f in sorted(
        (ROOT/'work/fees-tracker-field'/('drop-'+run)).glob('user.user.*.rcgu.o'))]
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
        if len(source) != len(raw):
            assert (va, len(source), len(raw)) == (0x189e140, 170, 206)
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
            if k == 2 and va in (0x2474d20, 0x2470760):
                dest = 0x642fba8
                assert op.mnemonic == 'lea' and span(u, sym) == read(dest, 24)
                (j, kind, add, path), = refs(u, sym[2])
                assert (j, kind, add) == (0, 1, 0) and dyn[dest] == (8, 0, 0x43a956)
                assert span(u, path) == read(0x43a956, 96)
                assert span(u, path).endswith(b'btree/navigate.rs\0')
                row['location'] = [span(u, path).decode().rstrip('\0'), *struct.unpack('<QII', read(dest+8, 16))]
            elif k == 2:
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
                if dest in (0x18a1220, 0x187ba00, 0x2474d20, 0x2470760, 0x189e140):
                    todo[dest] = key.removeprefix('.text.')
            field['symbol_va'] = dest
            fields.append(field)
            struct.pack_into('<i', linked, off, dest+a-va-off)
        result = pretty.compare(source, raw, fields)
        if va in (0x2474d20, 0x2470760):
            diff = [i for i, (x, y) in enumerate(zip(linked, raw)) if x != y]
            assert diff == [base+j for base in (0x43, 0x1f4) for j in (0, 1, 2, 3, 5, 6, 7)]
            assert not result['relocation_qualified']
            row['mismatched_offsets'] = diff
        else:
            assert result['relocation_qualified'] and linked == raw
        row.update(relocations=fields, result=result)
    assert set(records) == {VA, 0x18a1220, 0x187ba00, 0x2474d20, 0x2470760, 0x189e140}
    return records


def main():
    if not __debug__:
        raise RuntimeError('assertions required')
    blob = (ROOT/target.BINARY).read_bytes()
    print('node #115', target.check_digest(blob))
    img = target.Image(blob)
    fs, tools = target.Fdes(img), pretty.image_tools(blob)
    read, got, dyn, dynname = tools
    rows = compare('a', fs, tools)
    assert rows == compare('b', fs, tools)
    for va, row in rows.items():
        print(hex(va), 'FDE', hex(row['frame']['fde']), row.get('result', {}).get('raw_equal_bytes'),
              len(row['source_hex'])//2, len(row['target_hex'])//2, len(row.get('relocations', [])))
    print('branches', *map(hex, rows[VA]['branches']))
    parent = 0x1b6e480
    assert target.callers(img, fs, VA) == [parent]
    xrefs = dict(calls(img, fs, parent))
    sites = [site for site, dest in xrefs.items() if dest == VA]
    assert sites == [0x1b6f135, 0x1b6f147, 0x1b6f159]
    for site, off in zip(sites, [0x398, 0x80, 0x398]):
        assert read(site-8, 8) == bytes.fromhex('488dbc24') + struct.pack('<I', off)
    assert xrefs[0x1b6e674] == 0x1a03ff0 and xrefs[0x1b6e929] == 0x19bdf20
    assert xrefs[0x1b6ee32] == xrefs[0x1b6efc8] == 0x18a1220
    assert read(0x1b6e950, 4) == bytes.fromhex('4883f802')
    assert read(0x1b6f0c0, 10) == bytes.fromhex('baf80000004889dfff15')
    assert 0x1b6f0ce+struct.unpack('<i', read(0x1b6f0ca, 4))[0] == 0x64df508
    assert dyn[0x64df508] == (6, 7, 0) and dynname(7) == 'memcpy'
    state = dict(calls(img, fs, 0x19bdf20))
    assert state[0x19be165] == 0x22a8850 and state[0x19bf1ff] == 0x17e3120
    assert dict(calls(img, fs, 0x22a8850))[0x22a88f7] == 0x1a75ac0
    keys = {0x19bfe22: (0x5c95cf, b'F'), 0x19bfe74: (0x5c949f, b'T'),
            0x19bfec6: (0x5c8994, b'l'), 0x19bff18: (0x5c8839, b'm'),
            0x19bff67: (0x5c8baf, b'r')}
    for site, (addr, byte) in keys.items():
        assert site+7+struct.unpack('<i', read(site+3, 4))[0] == addr and read(addr, 1) == byte
    print('direct caller', hex(parent), *map(hex, sites), 'state keys', b''.join(k for _, k in keys.values()))

    record = rows.pop(VA)
    src = bytes.fromhex(record['source_hex'])
    old, root = objects('old')
    other = span(*old[root])
    assert len(other) == len(src) == SIZE and src[3] == 2 and other[3] == 3
    assert [i for i in range(SIZE) if src[i] != other[i]] == [3]
    record.update(source_offset=0, control_hex=other.hex(), control_symbol=root, sites=sites,
                  caller=fs.range_of(parent), state_reader=fs.range_of(0x19bdf20), helpers=list(rows.values()))
    masks = {i for f in record['relocations'] for i in range(f['offset'], f['offset']+4)}
    copies = {}
    for start, end in zip(fs.starts, fs.starts[1:]):
        if end-start < SIZE or read(start, 19) != src[:19]:
            continue
        buf = read(start, SIZE)
        if not all(a == b or i in masks for i, (a, b) in enumerate(zip(src, buf))):
            continue
        if fs.range_of(start)['end'] == start+SIZE:
            copies[start] = [start+f['offset']+4+struct.unpack_from('<i', buf, f['offset'])[0]
                             for f in record['relocations']]
    print({hex(x):list(map(hex,v)) for x,v in copies.items()})
    assert copies == {VA: [TABLE, 0x189e140, 0x18a1220, 0x64df4a0],
                      0x4856fc0: [0x7f364c, 0x48722a0, 0x48756d0, 0x64df4a0]}
    record['matching_shapes'] = copies
    alternate = read(0x3009a80, SIZE)
    assert [i for i in range(SIZE) if i not in masks and alternate[i] != src[i]] == [33, 34]
    assert alternate[32:36] == bytes.fromhex('4883c728') and src[32:36] == bytes.fromhex('488b7f28')
    print('matching shapes', *map(hex, copies), 'register only', hex(VA))

    bits = moves = 0
    for r in [record, *record['helpers']]:
        if not r.get('result', {}).get('relocation_qualified'):
            continue
        va = r['start']
        linked = bytearray.fromhex(r['source_hex'])
        raw = bytes.fromhex(r['target_hex'])
        for f in r['relocations']:
            o = f['offset']
            struct.pack_into('<i', linked, o, f['symbol_va']+f['addend']-va-o)
        assert linked == raw
        for f in r['relocations']:
            trial = linked.copy()
            o = f['offset']
            struct.pack_into('<i', trial, o, f['symbol_va']+f['addend']-va-o+1)
            assert trial != raw
            moves += 1
        for bit in range(8*len(raw)):
            trial = linked.copy()
            trial[bit//8] ^= 1 << (bit%8)
            assert trial != raw
            bits += 1
        for delta in (-1, 1):
            assert read(va+delta, len(raw)) != raw
    bad = [TABLE+j for j in range(0, 28, 4)] + [0x642fbb8, 0x43a956, 0xcdb0c0,
                                                rows[0x18a1220]['unwind']['lsda_va']]
    slots = [addr for addr, _ in SLOTS.values()] + [0x642fba8, 0x64efa28]
    for at in bad+slots:
        def modified(addr, size):
            buf = bytearray(read(addr, size))
            if addr <= at < addr+size:
                buf[at-addr] ^= 1
            return bytes(buf)
        moved = dyn.copy()
        if at in slots:
            k, index, add = moved[at]
            moved[at] = (k, index, add+1)
        try:
            compare('a', fs, (modified, got, moved, dynname))
        except AssertionError:
            continue
        raise ValueError(hex(at))
    print('rejected', bits, 'single bits', moves, 'bindings', len(bad), 'data and CFI',
          len(slots), 'GOT or RELATIVE moves and six shifted extents')
    doc = dict(records=[record], target_sha256=target.SHA256, source_sha256=pretty.sha((HERE/'drop.rs').read_bytes()))
    for filename, data in [('census.json', (json.dumps(doc, indent=2)+'\n').encode()), ('bodies.bin', src)]:
        path = HERE/filename
        if sys.argv[1:] == ['--write']:
            path.write_bytes(data)
        assert path.read_bytes() == data


if __name__ == '__main__':
    main()

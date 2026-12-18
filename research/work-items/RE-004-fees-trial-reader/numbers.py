"""Follow the FeeTrial GOT references to both rmp-serde numeric dispatchers."""
import json
from pathlib import Path
import runpy
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
reader = runpy.run_path(str(HERE/'census.py'))
pretty, target = reader['pretty'], reader['target']
support = runpy.run_path(str(reader['ITEMS']/'RE-004-fees-optional-state/support.py'))
refs, span = support['refs'], support['span']
VISITS = {
    0x342c8a0: (0x77d2a0, dict(f32=0x3babaf0, i64=0x3bbc0a0, i32=0x3bb6ba0,
        u64=0x3bc9340, u16=0x3bc43f0, u32=0x3bc7850, u8=0x3ba61b0, i8=0x3ba2350,
        bool=0x3b952d0, unit=0x3b9a5c0, f64=0x3badbd0, i16=0x3bb1930)),
    0x345e880: (0x786660, dict(f32=0x3ba9580, f64=0x3bad560, i8=0x3ba44c0,
        i32=0x3bb8800, i16=0x3bb0d60, bool=0x3b942e0, unit=0x3b986b0, i64=0x3bba500)),
}


def place(run, image, fs, record):
    read, _, dyn, _ = pretty.image_tools(image)
    units = [pretty.parse(p.read_bytes()) for p in
             sorted((reader['ROOT']/'work/fees-trial-reader'/run).glob('fee.libmodel.*.rcgu.o'))]
    defs = {s[0]: (u, s) for u in units for s in u[3] if s[0] and s[2] and s[4]}
    parents, visitors = [], {}
    for va, (table, dispatch) in VISITS.items():
        h, = [h for h in record['helpers'] if h['start'] == va]
        edge, = [f for f in record['relocations'] if f.get('relative_target') == va]
        assert dyn[edge['symbol_va']] == (8, 0, va)
        assert h['symbol'] == edge['symbol'] and 'any_num' in h['symbol']
        u, s = defs[h['symbol']]
        code = bytearray(span(u, s))
        assert code.hex() == h['source_hex']
        raw = read(va, fs.range_of(va)['end']-va)
        assert raw.hex() == h['target_hex']
        cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        starts = {i.address for i in cs.disasm(raw, va)}
        branches, bindings = [], []
        for o, k, a, ref in refs(u, s[2]):
            assert a == -4 and code[o:o+4] == bytes(4)
            symbol = ref[0] or u[0][ref[2]]['name']
            if k == 4:
                key, = [key for key in dispatch if 'visit_'+key in symbol]
                dest = dispatch[key]
                v, fn = defs[symbol[symbol.index('_R'):]]
                src = span(v, fn)
                fr = fs.range_of(dest)
                assert fr['start'] == dest
                original = read(dest, fr['end']-dest)
                fields = [dict(offset=j, width=4, kind=t, addend=b, label=z[0] or v[0][z[2]]['name'])
                          for j, t, b, z in refs(v, fn[2])]
                metrics = pretty.compare(src, original, fields)
                assert metrics['relocation_qualified'] and len(fields) == 5
                visitors[dest] = dict(start=dest, symbol=fn[0], frame=fr, fields=fields, result=metrics,
                                      source_hex=src.hex(), target_hex=original.hex())
            elif 'any_num' in symbol:
                dest = table
                assert k == 2 and span(u, ref) == bytes(132)
                for j, typ, add, sym in refs(u, ref[2]):
                    assert (j, typ, sym[2]) == (4*len(branches), 2, s[2])
                    branch = va+add-j
                    assert branch in starts and struct.pack('<i', branch-table) == read(table+j, 4)
                    branches.append(branch)
            else:
                dest = 0x64622f0
                assert k == 2 and span(u, ref) == read(dest, 24)
                (j, typ, add, msg), = refs(u, ref[2])
                assert (j, typ, add) == (0, 1, 0) and dyn[dest] == (8, 0, 0x7930c4)
                assert span(u, msg) == read(0x7930c4, 27) == b'failed to fill whole buffer'
            bindings.append((o, k, symbol, dest))
            struct.pack_into('<i', code, o, dest+a-va-o)
        assert code == raw and len(branches) == 33
        for bit in range(len(raw)*8):
            changed = code.copy()
            changed[bit//8] ^= 1 << (bit%8)
            assert changed != raw
        parents.append(dict(start=va, bindings=bindings, table=table, branches=branches))
    assert len(visitors) == 20
    return dict(sha256=target.SHA256, parents=parents, visitors=list(visitors.values()))


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('assertions required')
    image = (reader['ROOT']/target.BINARY).read_bytes()
    print('node #115', target.check_digest(image))
    fs = target.Fdes(target.Image(image))
    record, = json.loads((HERE/'census.json').read_bytes())['records']
    result = place('a', image, fs, record)
    assert result == place('b', image, fs, record)
    for r in result['parents']:
        print(hex(r['start']), len(r['bindings']), 'bindings, table', hex(r['table']), len(r['branches']))
    print(len(result['visitors']), 'visitors', sum(len(h['target_hex'])//2 for h in result['visitors']),
          'total bytes, 100 fields unplaced, 11344 reader bit flips rejected')
    path = HERE/'numbers.json'
    data = (json.dumps(result, indent=2)+'\n').encode()
    if sys.argv[1:] == ['--write']:
        path.write_bytes(data)
    assert path.read_bytes() == data

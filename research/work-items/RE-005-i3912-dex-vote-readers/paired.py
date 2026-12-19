"""Check the u64/usize pair in a one-unit build, including Expected vtables."""
from io import BytesIO
import json
from pathlib import Path
import runpy
import sys
from elftools.elf.elffile import ELFFile

P = Path("research/work-items/RE-005-i3912-dex-vote-readers")
s = runpy.run_path(str(P/"check.py"))
R, U, OBJ, image, frames, validate = (s[k] for k in ("R","U","OBJ","image","frames","validate"))
ASSIGN = {(595, 'u64'): 0x396fb20, (595, 'usize'): 0x396f0f0,
          (354, 'u64'): 0x396ef80, (354, 'usize'): 0x396f9b0}


def relocation(elf, sym, off):
    section = elf.get_section(sym['st_shndx'])
    rel, = [r for r in elf.get_section_by_name('.rela'+section.name).iter_relocations()
            if r['r_offset'] == sym['st_value'] + off]
    return (elf.get_section_by_name('.symtab').get_symbol(rel['r_info_sym']),
            rel['r_info_type'], rel['r_addend'])


def extract(root):
    rows = {}
    resolved = {n:(b,f) for n,b,f in R.read_objects(root)}
    objects = {}
    for path in sorted(root.glob('*.rcgu.o')):
        data = path.read_bytes()
        if data[:4] != b'\x7fELF':
            continue
        funcs = {n:(b,f) for n,b,f in R.read_object(path)[0]}
        funcs.update({n:resolved[n] for n in funcs if n in resolved})
        for n, (b, f) in funcs.items():
            objects.setdefault(n, (b, f))
        numbers = [n for n,(b,_) in funcs.items() if '15deserialize_u64' in n and len(b) in (354,595)]
        if not numbers:
            continue
        elf = ELFFile(BytesIO(data))
        syms = {sym.name:sym for sym in elf.get_section_by_name('.symtab').iter_symbols() if sym.name}
        cfi = {n:(cie,code,lsda) for n,b,f,cie,code,lsda in U.object_frames(OBJ.Object(data), {354,595,25})}

        def record(n):
            b,f = funcs[n]
            cie,code,lsda = cfi[n]
            return dict(name=n, hex=b.hex(), ops=f, cie=cie.hex(), code=code.hex(),
                        lsda=lsda.hex() if lsda else None)

        for n in numbers:
            row = record(n)
            refs = {}
            for q, (key, _) in row['ops']:
                if key != 'data':
                    continue
                p = q['offset']
                vt, k, add = relocation(elf, syms[n], p)
                assert (k, add) == (2,-4)
                sec = elf.get_section(vt['st_shndx'])
                start = vt['st_value']
                raw = sec.data()[start:start+32]
                fn, k, add = relocation(elf, vt, 24)
                assert (k,add) == (1,0)
                name = fn.name or elf.get_section(fn['st_shndx']).name.removeprefix('.text.')
                assert 'Expected$GT$3fmt' in name
                refs[str(p)] = [raw.hex(),name]
            fmt, = {v for _,v in refs.values()}
            text = bytes.fromhex(funcs[fmt][1][0][1][1]).decode()
            d = ASSIGN[len(funcs[n][0]),text]
            assert hex(d) not in rows
            rows[hex(d)] = dict(reader=row, refs=refs, formatter=record(fmt))
    support = {}
    for case in rows.values():
        for _, (key, sym) in case["reader"]["ops"]:
            if key == 'symbol' and sym != '_Unwind_Resume':
                b,f = objects[sym.removeprefix("unlikely.")]
                support[sym] = dict(hex=b.hex(), ops=f)
    return dict(rows=rows, support=support)


def compare(row, a):
    validate(row)
    m = R.compare(s['body'](row), image.body(a), [q for q,_ in row['ops']])
    assert m['relocation_qualified']
    fr = frames.get(a)
    assert fr['size'] == len(image.body(a))
    delta = U.compare(fr, frames.read, *(bytes.fromhex(row[k]) if row[k] else None
                                        for k in ('cie','code','lsda')))
    print(hex(a), hex(fr['fde']), fr['lsda'], 'CFI pad delta', delta, s['metric'](a,row))


def check(doc):
    rows = doc['rows']
    edges = {}
    assert len(rows) == 4
    print(R.SHA)
    for (size, text), d in ASSIGN.items():
        case = rows[hex(d)]
        row, refs, fmt = (case[k] for k in ('reader','refs','formatter'))
        print(text, size, row['name'])
        compare(row, d)
        (vt,), dest = s['VT'][text]
        compare(fmt, dest)
        assert image.pointers[vt+24] == dest
        assert R.refers(image, dest, 14, ('bytes', text.encode().hex()))
        assert fmt['ops'][0][1] == ['bytes', text.encode().hex()]
        assert len(refs) == 5
        for q, ref in row['ops']:
            p = q['offset']
            t = image.operand(d, p)
            assert R.refers(image, d, p, ref) is not False
            if ref[0] == 'data':
                raw, name = refs[str(p)]
                assert t == vt and name == fmt['name'] and bytes.fromhex(raw) == image.at(t,32)
                print('vtable', p, hex(t), hex(dest), fmt['name'])
            elif ref[0] == 'symbol':
                if ref[1] == "_Unwind_Resume":
                    assert t == 0x63f0a50
                else:
                    target = image.pointers[t] if q['kind'] == 9 else t
                    assert edges.setdefault(ref[1], target) == target
                print('edge', p, hex(t), ref[1])
        other = ASSIGN[size, 'usize' if text == 'u64' else 'u64']
        peer = rows[hex(other)]
        assert row['hex'] == peer['reader']['hex']
        assert all(image.operand(other,int(p)) != vt for p in refs)
        assert not R.refers(image, dest, 14, peer['formatter']['ops'][0][1])
        print('reject swapped formatter', hex(other))
        assert not R.compare(bytes([s['body'](row)[0] ^ 1])+s['body'](row)[1:], image.body(d),
                             [q for q,_ in row['ops']])['relocation_qualified']
    assert len(edges) == len(doc['support']) == 8
    for sym, a in sorted(edges.items()):
        result = s['metric'](a, doc['support'][sym])
        print('support', hex(a), result, sym)
        if a == 0x3b62630:
            assert 'misses [110,' in result
            prior = json.loads((P/'range.json').read_text())['rows'][sym]
            assert 'misses []' in s['metric'](a, prior)
            peer = 0x3d91100
            assert 'misses []' in s['metric'](peer, prior)
            src = s['body'](doc['support'][sym])
            for off in (110, 160, 175, 305, 398):
                assert src[off-1] == image.at(a+off-1,1)[0] == 0xe8
                assert off+4+int.from_bytes(src[off:off+4], 'little', signed=True) == 0
                assert image.operand(a, off) == peer
            print('separate 16-unit comparison', s['metric'](a, prior), hex(peer), s['metric'](peer, prior))
        else:
            assert 'misses []' in result



if __name__ == '__main__':
    path = P/'paired.json'
    if len(sys.argv) > 1:
        doc = s['stable'](extract(Path(sys.argv[1])))
        if '--write' in sys.argv:
            path.write_text(json.dumps(doc,sort_keys=True,separators=(',',':'))+'\n')
        assert json.loads(path.read_text()) == doc
    check(json.loads(path.read_text()))

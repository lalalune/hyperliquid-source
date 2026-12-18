"""Compare both independently linked Hyper BodyWrite call chains to node #115."""
from contextlib import ExitStack
import json
from pathlib import Path
import struct
import sys
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-002-h1-reader-import')
from reader import SHA, bindings, compare, digest, frames, read, relocations, slots, text, unwind

HERE = Path(__file__).resolve().parent
OLD = json.loads((HERE.parent/'RE-002-hyper-body-write/records.json').read_bytes())
assert OLD['target_sha256'] == SHA
PAIRS = [(0x17090f0, 0x1741830, 0x640e738, 0x1740d30, 0x1740f20),
         (0x2b91650, 0x2cc9fe0, 0x644e8e8, 0x2c94ec0, 0x2c95c80)]


def compare_symbol(pair, a):
    elf, s = pair
    sec, data, refs = text(elf, s)
    target = read(a, frames[a]['end']-a, '.text')
    assert all(r['kind'] in (2,4,9) and data[r['offset']:r['offset']+4] == bytes(4) for r in refs)
    row = dict(start=a, end=frames[a]['end'], frame=frames[a], symbol=s.name,
               source_length=len(data), source_body_sha256=digest(data), target_body_sha256=digest(target))
    if len(data) == len(target):
        row.update(compare(data, target, refs), relocations=bindings(a, target, refs))
    else:
        row.update(extent_mismatch=True, relocations=refs)
    return row


def verify_table(functions, obj, name, base, drop):
    sym, = obj.get_section_by_name('.symtab').get_symbol_by_name(name)
    table = obj.get_section(sym['st_shndx'])
    assert sym['st_value'] == 0 and table.data() == read(base, 88) and table.data_size == 88
    refs = list(relocations(obj, table.name))
    assert [r['offset'] for r in refs] == [0,24,32,40,48,56,64,72,80]
    assert slots[base] == drop and slots[base+40] == base-32
    assert slots[base+32] == 0x179c1e0
    methods = []
    for r in refs:
        assert r['kind'] == 1 and r['addend'] == 0
        a = slots[base+r['offset']]
        n = r['symbol'].removeprefix('.text.')
        if r['offset'] == 40:
            nested, = obj.get_section_by_name('.symtab').get_symbol_by_name(n)
            sub = obj.get_section(nested['st_shndx'])
            assert nested['st_value'] == 0 and sub.data() == read(a, 32) and sub.data_size == 32
            fields = list(relocations(obj, sub.name))
            assert [(x['offset'],x['kind'],x['addend']) for x in fields] == [(0,1,0),(24,1,0)]
            for field, main in zip(fields, [refs[0],refs[2]]):
                assert field['symbol'] == main['symbol'] and slots[a+field['offset']] == slots[base+main['offset']]
            methods.append(dict(r, destination=a, nested=fields))
        else:
            pair, = functions[n]
            methods.append(dict(r, destination=a, method=compare_symbol(pair, a)))
    return dict(base=base, data=table.data().hex(), methods=methods)


def linked(elf, name):
    s, = elf.get_section_by_name('.symtab').get_symbol_by_name(name)
    section = elf.get_section(s['st_shndx'])
    assert s['st_info']['type'] == 'STT_FUNC' and section.name == '.text'
    i = s['st_value']-section['sh_addr']
    return s['st_value'], section.data()[i:i+s['st_size']]


def one(functions, caller, binary, index, n):
    a, b, base, h2, hyper = PAIRS[index]
    c = compare_symbol(caller, a)
    assert c['relocation_qualified'] and c['source_length'] == 406
    field, = [r for r in c['relocations'] if r['offset'] == 90]
    assert field['kind'] == 4 and int(field['destination'], 16) == b
    key = field['symbol'].removeprefix('.text.')
    assert '14new_body_write17h' in key
    fn, = functions[key]
    obj, sym = fn
    sec, body, _ = text(obj, sym)
    row = compare_symbol(fn, b)
    entry, src = linked(binary, caller[1].name)
    dest, dst = linked(binary, key)
    assert src[89] == 0xe8 and entry+94+struct.unpack_from('<i', src, 90)[0] == dest
    assert len(src) == 406 and len(dst) == len(body)
    row.update(caller=c, units=n, linked=dict(caller=entry, constructor=dest,
               caller_sha256=digest(src), constructor_sha256=digest(dst)))
    if n == 9 and index == 0:
        assert len(body) == 230 and row['extent_mismatch']
        return row, body
    assert len(body) == 396 and row['relocation_qualified']
    assert compare(body, dst, row['relocations'])['relocation_qualified']
    v, v2, h, y, h2_again = [dest+i+4+struct.unpack_from('<i',dst,i)[0]
                              for i in (212,324,343,353,378)]
    dyn = {r['r_offset']:r['r_addend'] for r in binary.get_section_by_name('.rela.dyn').iter_relocations()
           if r['r_info_type'] == 8}
    assert v == v2 and h == h2_again == dyn[v] and h != y
    nested = dyn[v+40]
    assert dyn[nested] == h and dyn[nested+24] == dyn[v+32]
    row['linked'].update(table=v, nested=nested, h2_drop=h, hyper_drop=y,
                         debug=dyn[v+24], display=dyn[v+32])
    edges = {r['offset']:r for r in row['relocations']}
    assert [int(edges[i]['destination'], 16) for i in (212,324,343,353,378)] == [base,base,h2,hyper,h2]
    assert edges[212]['symbol'] == edges[324]['symbol']
    vt = verify_table(functions, obj, edges[212]['symbol'], base, h2)
    assert edges[343]['symbol'] == edges[378]['symbol'] == vt['methods'][0]['symbol']
    cleanup, = functions[edges[353]['symbol'].removeprefix('.text.')]
    drop = compare_symbol(cleanup, hyper)
    cfi, lsda = unwind(obj, sec, len(body))
    ptr = frames[b]['fde']
    fde = read(ptr, int.from_bytes(read(ptr,4),'little')+4, '.eh_frame')
    assert fde[16] == 4 and fde[21:].rstrip(b'\0') == cfi.rstrip(b'\0')
    assert len(lsda) == 52 and lsda == read(frames[b]['lsda'],52)
    row.update(table=vt, hyper_drop=drop, cfi=cfi.hex(), lsda=lsda.hex())
    return row, body


def collect(rep, n):
    root = Path(f'work/i27paired/{rep}-{n}')
    with ExitStack() as stack:
        functions, callers = {}, {}
        binary = ELFFile(stack.enter_context((root/'probe').open('rb')))
        for p in sorted(root.glob('*.rcgu.o')):
            stream = stack.enter_context(p.open('rb'))
            if stream.read(4) != b'\x7fELF':
                continue
            stream.seek(0)
            obj = ELFFile(stream)
            for sym in obj.get_section_by_name('.symtab').iter_symbols():
                if not sym['st_size'] or sym['st_info']['type'] != 'STT_FUNC':
                    continue
                functions.setdefault(sym.name, []).append((obj, sym))
                if sym.name.startswith('_ZN115_') and '14send_eos_frame17h' in sym.name:
                    index = int(p.name.split('.')[1] == 'hl_twobody')
                    assert index not in callers
                    callers[index] = obj, sym
        assert len(callers) == 2
        return [one(functions, callers[i], binary, i, n) for i in range(2)]


def check(row, body, index):
    a,b,base,h2,hyper = PAIRS[index]
    assert row['start'] == b and row['frame'] == frames[b] and row['end'] == b+396
    target = read(b,396,'.text')
    assert digest(target) == row['target_body_sha256'] and digest(body) == row['source_body_sha256']
    assert row['caller']['start'] == a and len(body) == row['source_length']
    if len(body) != 396:
        assert row['units'] == 9 and index == 0 and len(body) == 230
        return
    refs = row['relocations']
    assert len(refs) == 15
    metrics = compare(body,target,refs)
    assert metrics['relocation_qualified'] and all(row[k] == v for k,v in metrics.items())
    assert not compare(body, target, refs[1:])['relocation_qualified']
    for bad in (read(b+1,396,'.text'), bytes([target[0]^1])+target[1:]):
        assert not compare(body,bad,refs)['relocation_qualified']
    assert read(frames[b]['lsda'],52).hex() == row['lsda']
    assert int(refs[3]['destination'],16) == base
    assert row['table']['base'] == base and slots[base] == h2 and slots[base+40] == base-32
    assert row['hyper_drop']['start'] == hyper and row['hyper_drop']['relocation_qualified']
    assert all(m['method']['relocation_qualified'] for m in row['table']['methods'] if 'method' in m)
    if index == 1:
        wave = HERE.parent/'RE-002-i3929-harness-same-extent-wave2'
        prior = (wave/'bodies.bin').read_bytes()[18424:18820]
        assert digest(prior) == OLD['records'][0]['control']['source_sha256']
        assert compare(prior, target, OLD['records'][0]['control']['relocations'])[
            'non_relocation_difference_offsets'] == [49]
        assert prior[49] == 9 and target[49] == body[49] == 12
    assert row['source_body_sha256'] == OLD['records'][0]['source_body_sha256']


def main():
    mode = sys.argv[1:]
    assert mode in ([], ['--write'], ['--replay'])
    path, code = HERE/'records.json', HERE/'bodies.bin'
    blob, records = bytearray(), []
    print('#115', SHA)
    for n in (4,9):
        if mode != ['--replay']:
            pair = collect('a', n)
            assert pair == collect('b', n)
        for i in (0,1):
            if mode == ['--replay']:
                row = json.loads(path.read_bytes())['records'][len(records)]
                body = code.read_bytes()[len(blob):len(blob)+row['source_length']]
            else:
                row, body = pair[i]
                row['source_offset'] = len(blob)
            assert row['source_offset'] == len(blob) and row['units'] == n
            check(row, body, i)
            records.append(row)
            blob.extend(body)
            print(n, hex(row['start']), row['symbol'], len(body), row.get('raw_equal_bytes'),
                  row.get('equal_non_relocation_bytes'), hex(row['linked']['caller']),
                  hex(row['linked']['constructor']))
            if len(body) == 396:
                for k in [m['method'] for m in row['table']['methods'] if 'method' in m]+[row['hyper_drop']]:
                    print(' ',hex(k['start']), k['source_length'], k.get('raw_equal_bytes'), k.get('relocation_qualified'))
        for key in ('caller','constructor'):
            assert records[-1]['linked'][key] != records[-2]['linked'][key]
        if n == 4:
            for key in ('table','nested','h2_drop','hyper_drop','debug'):
                assert records[-1]['linked'][key] != records[-2]['linked'][key]
            assert records[-1]['linked']['display'] == records[-2]['linked']['display']
        assert records[-1]['symbol'] != records[-2]['symbol']
    for f, val in [(code, bytes(blob)), (path, (json.dumps(dict(target_sha256=SHA,records=records),
                                                          sort_keys=True,separators=(',',':'))+'\n').encode())]:
        if mode == ['--write']:
            f.write_bytes(val)
        else:
            assert f.read_bytes() == val


if __name__ == '__main__':
    main()

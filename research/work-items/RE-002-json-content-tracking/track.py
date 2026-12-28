"""Bind two #115 path adapters to the actual JSON and Track edges in each build."""
from contextlib import ExitStack
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-002-h1-reader-import')
from reader import SHA, bindings, compare, constant, digest, frames, inspect, read, relocations, slots

HERE = Path(__file__).resolve().parent
OUTER, SEED, SEQ, MAP, TRACK = 0x26ec830, 0x26fc5c0, 0x1de45a0, 0x1dbdb50, 0x5c5ea20
MODES = ('content', 'newer', 'split', 'solo', 'later')
LOC = {OUTER: (167, 0x6437850, 'serde_path_to_error', 'de.rs', 1463),
       MAP: (212, 0x64229e8, 'serde_json', 'read.rs', 570)}


def location(objects, name):
    for obj in objects:
        table = obj.get_section_by_name('.symtab')
        for sym in table.get_symbol_by_name(name) or []:
            if sym['st_shndx'] == 'SHN_UNDEF':
                continue
            raw = constant(obj, name)
            _, size, line, col = struct.unpack('<QQII', raw)
            ptr, = relocations(obj, obj.get_section(sym['st_shndx']).name)
            assert ptr['kind'] == 1 and not ptr['offset']
            i = ptr['addend']
            path = constant(obj, ptr['symbol'])[i:i+size].decode()
            return dict(path=path, line=line, column=col)
    raise ValueError(name)


def extract(tag, mode):
    with ExitStack() as stack:
        folder = Path('work/tracking-115', tag, mode)
        objects, funcs = [], {}
        for path in sorted(folder.glob('*.rcgu.o')):
            obj = ELFFile(stack.enter_context(path.open('rb')))
            objects.append(obj)
            for sym in obj.get_section_by_name('.symtab').iter_symbols():
                if sym['st_info']['type'] == 'STT_FUNC' and sym['st_size']:
                    funcs.setdefault(sym.name, []).append((obj, sym))

        def select(*parts):
            name, = [n for n in funcs if all(part in n for part in parts)]
            return name

        def resolve(name):
            pair, = funcs[name.removeprefix('.text.')]
            return pair

        def record(name, addr):
            obj, sym = resolve(name)
            body, row = inspect(obj, sym, addr)
            row['variant'] = mode
            if row.get('relocation_qualified'):
                for ref in row['relocations']:
                    symname = ref['symbol']
                    if symname.startswith('.rodata.'):
                        table = list(relocations(obj, symname))
                        assert all(x['symbol'] == '.text.'+sym.name and x['kind'] == 2 for x in table)
                        assert [x['offset'] for x in table] == list(range(0, 36, 4))
                        row['jump_offsets'] = [x['addend']-x['offset'] for x in table]
                    if addr in LOC and ref['offset'] == LOC[addr][0]:
                        row['location'] = location(objects, symname)
            return body, row

        def edge(pair, offset):
            ref, = [r for r in pair[1]['relocations'] if r['offset'] == offset]
            return ref['symbol']

        outer = record(select('serde_path_to_error..de..SeqAccess', 'next_element_seed17h'), OUTER)
        mapping = record(select('serde_json..de..MapAccess', 'next_value_seed17h'), MAP)
        seed = record(edge(mapping, 173), SEED)
        if mode == 'split':
            return [outer, seed, mapping]
        seq = record(edge(outer, 121), SEQ)
        track = record(edge(outer, 142), TRACK)
        rows = [outer, seed, seq, mapping, track]
        if mode == 'content':
            for parent, offset, addr in [(seq, 22, 0x1dbe830), (seq, 172, 0x1dae190),
                                         (outer, 207, 0x26afff0), (outer, 186, 0x26ae8e0),
                                         (seed, 143, 0x2631fc0), (mapping, 102, 0x1d75490)]:
                rows.append(record(edge(parent, offset), addr))
        return rows


def rebuild():
    data, rows = bytearray(), []
    for mode in MODES:
        first = extract('e', mode)
        assert first == extract('f', mode)
        for body, row in first:
            rows.append(dict(row, source_offset=len(data)))
            data.extend(body)
    return bytes(data), dict(target_sha256=SHA, bodies_sha256=digest(data), records=rows)


def verify(data, doc):
    assert doc['target_sha256'] == SHA and doc['bodies_sha256'] == digest(data)
    offset, groups = 0, {m: {} for m in MODES}
    for row in doc['records']:
        a, mode = row['start'], row['variant']
        assert a not in groups[mode]
        groups[mode][a] = row
        assert row['frame'] == frames[a] and row['end'] == frames[a]['end']
        target = read(a, row['end']-a, '.text')
        assert row['source_offset'] == offset
        code = data[offset:offset+row['source_length']]
        offset += len(code)
        assert digest(code) == row['source_body_sha256'] and digest(target) == row['target_body_sha256']
        if len(code) != len(target):
            assert row['extent_mismatch']
            print(mode, hex(a), len(code), 'vs', len(target))
            continue
        refs = row['relocations']
        rel = [{k:r[k] for k in ('symbol','kind','offset','addend')} for r in refs]
        assert bindings(a, target, rel) == refs
        assert all(row[k] == v for k,v in compare(code, target, rel).items())
        assert row['relocation_qualified']
        for i in range(len(rel)):
            assert not compare(code, target, rel[:i]+rel[i+1:])['relocation_qualified']
        for shift in (-1, 1):
            assert not compare(code, read(a+shift,len(code)), rel)['relocation_qualified']
        masked = {r["offset"]+j for r in rel for j in range(4)}
        for i in {0, max(set(range(len(code)))-masked), *({OUTER:(127,148), SEED:(150,174)}.get(a,()))}:
            bad = code[:i]+bytes([code[i]^1])+code[i+1:]
            assert not compare(bad, target, rel)['relocation_qualified']
        fde = frames[a]['fde']
        raw = read(fde, int.from_bytes(read(fde,4),'little')+4, '.eh_frame')
        assert raw[17+raw[16]:].hex() == row['target_cfi']
        assert bytes.fromhex(row['object_cfi']).rstrip(b'\0') == bytes.fromhex(row['target_cfi']).rstrip(b'\0')
        if row['lsda']:
            assert read(frames[a]['lsda'],len(row['lsda'])//2).hex() == row['lsda']
        if a in (SEED, TRACK):
            table = 0x5f3a18 if a == SEED else 0x946f18
            assert {int(r['destination'],16) for r in refs if r['symbol'].startswith('.rodata.')} == {table}
            assert row['jump_offsets'] == [table+x-a for x in struct.unpack('<9i',read(table,36))]
            assert all(0 <= x < len(code) for x in row['jump_offsets'])
        if a in LOC:
            at, addr, crate, file, line = LOC[a]
            assert any(r['offset']==at and int(r['destination'],16)==addr for r in refs)
            _, size, ln, col = struct.unpack('<QQII',read(addr,24))
            assert read(slots[addr],size).endswith(f'z_vendor/{crate}/src/{file}'.encode())
            assert (ln,col) == (line,9)
            loc = row['location']
            release = ('0.1.20' if mode=='newer' else '0.1.17') if a==OUTER else (
                '1.0.154' if mode=='later' else '1.0.152')
            assert loc['path'].endswith(f'{crate}-{release}/src/{file}')
            assert loc['column']==9 and loc['line']=={'0.1.20':1466,'1.0.154':597}.get(release,line)
        print(mode,hex(a),row['raw_equal_bytes'],len(code),row['non_relocation_bytes'],
              len(refs),len(row['lsda'])//2,row.get('location',{}).get('line','-'))
    assert offset == len(data)
    for mode, group in groups.items():
        edges = [(MAP,173,SEED)]
        if mode != 'split':
            edges.extend([(OUTER,121,SEQ),(OUTER,142,TRACK),(SEED,167,TRACK)])
            if mode != 'solo':
                edges.append((SEQ,72,SEED))
        if mode == 'content':
            edges.extend([(SEQ,22,0x1dbe830),(SEQ,172,0x1dae190),(MAP,231,0x1dae190),
                          (OUTER,207,0x26afff0),(SEED,421,0x26afff0),(SEED,143,0x2631fc0),
                          (OUTER,186,0x26ae8e0),(SEED,402,0x26ae8e0),(MAP,102,0x1d75490)])
        for parent, pos, child in edges:
            ref, = [r for r in group[parent]['relocations'] if r['offset']==pos]
            assert int(ref.get('relative',ref['destination']),16) == child
            assert ref['symbol'].removeprefix('.text.') == group[child]['symbol']
        expected = {'split':{OUTER:425,SEED:707},'solo':{SEQ:466},
                    'content':{0x2631fc0:2155,0x26ae8e0:258,0x1d75490:207}}.get(mode,{})
        assert {a:r['source_length'] for a,r in group.items() if r.get('extent_mismatch')} == expected


if __name__ == '__main__':
    binary, report = HERE/'bodies.bin', HERE/'records.json'
    if sys.argv[1:] == ['--replay']:
        verify(binary.read_bytes(),json.loads(report.read_bytes()))
    else:
        data, doc = rebuild()
        verify(data,doc)
        if sys.argv[1:] == ['--write']:
            binary.write_bytes(data)
            report.write_text(json.dumps(doc,indent=1)+'\n', encoding="utf-8")
        else:
            assert not sys.argv[1:] and binary.read_bytes()==data and json.loads(report.read_bytes())==doc

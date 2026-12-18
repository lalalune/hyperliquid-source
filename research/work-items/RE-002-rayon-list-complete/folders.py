"""Bind the six Rayon completions to object code, linked bridges and #115 cleanups."""
from contextlib import ExitStack
import json
from pathlib import Path
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-002-h1-reader-import')
from reader import SHA, bindings, compare, digest, frames, inspect, read, slots, text

HERE = Path(__file__).resolve().parent
OLD = HERE.parent/'RE-002-i3929-harness-same-extent-census'
CENSUS = json.loads((OLD/'census.json').read_bytes())
assert CENSUS['target_sha256'] == SHA
STRIDES = {0x229b890:20, 0x229b990:80, 0x35c3610:104, 0x35c3a40:2064, 0x35c3b40:20, 0x35c3e40:64}
CALLERS = {
    0x229b890: [(0x29f8bc0,0x29f8d08), (0x29fa380,0x29fa4b8),
                (0x29fb660,0x29fb7a8), (0x29fbe00,0x29fbf38)],
    0x229b990: [(0x29fa060,0x29fa143), (0x29fb190,0x29fb273)],
    0x35c3610: [(0x3ebf5a0,0x3ebf640)],
    0x35c3a40: [(0x3ebe630,0x3ebe739), (0x3ebe950,0x3ebea52), (0x3ec15a0,0x3ec16a6)],
    0x35c3b40: [(0x3ebfb40,0x3ebfbe0)],
    0x35c3e40: [(0x3ebf870,0x3ebf910)],
}
GOT = {0x64df480:('_rjem_malloc',0x6355830), 0x64df490:('handle_alloc_error',0x141e251),
       0x64df4a0:('_rjem_sdallocx',0x635de30), 0x64df4c0:('panic_in_cleanup',0x1680cab)}
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def rel32(pc, data, offset):
    return pc+offset+4+struct.unpack_from('<i',data,offset)[0]


def xrefs(a):
    out = []
    for start, site in CALLERS[a]:
        code = read(start, frames[start]['end']-start, '.text')
        ins, = [i for i in CS.disasm(code,start) if i.address == site]
        assert ins.size == 5 and ins.bytes[0] == 0xe8 and rel32(start,code,site-start+1) == a
        out.append(dict(start=start, frame=frames[start], site=site, call=ins.bytes.hex()))
    return out


def prior(a, target):
    r, = [r for r in CENSUS['records'] if r['start'] == a]
    off = r['source_offset']
    b = (OLD/'bodies.bin').read_bytes()[off:off+len(target)]
    assert digest(b) == r['source_body_sha256'] and not r['relocation_qualified']
    m = compare(b,target,r['relocations'])
    assert not m['relocation_qualified']
    return dict(source_sha256=digest(b), differences=m['non_relocation_difference_offsets'])


def linked(binary, name):
    s, = binary.get_section_by_name('.symtab').get_symbol_by_name(name)
    sec = binary.get_section(s['st_shndx'])
    assert sec.name == '.text' and s['st_info']['type'] == 'STT_FUNC'
    j = s['st_value']-sec['sh_addr']
    return s['st_value'], sec.data()[j:j+s['st_size']]


def build(pass_id, variant):
    folder = Path('work/i28folder-'+pass_id,variant)
    with ExitStack() as stack:
        def load(path):
            return ELFFile(stack.enter_context(path.open('rb')))
        binary = load(folder/'bin')
        funcs, bridges = {}, {}
        for file in sorted(folder.glob('*.rcgu.o')):
            elf = load(file)
            for s in elf.get_section_by_name('.symtab').iter_symbols():
                if s['st_info']['type'] != 'STT_FUNC' or not s['st_size']:
                    continue
                funcs.setdefault(s.name,[]).append((elf,s))
                if 'bridge_producer_consumer6helper' in s.name:
                    for ref in text(elf,s)[2]:
                        if 'ListVecFolder' in ref['symbol'] and '8complete' in ref['symbol']:
                            k = ref['symbol'].removeprefix('.text.')
                            assert k not in bridges and ref['kind'] == 4
                            bridges[k] = (s.name,ref['offset'])
        names = sorted(k for k in funcs if 'ListVecFolder' in k and '8complete' in k)
        assert len(names) == 6 and set(names) == set(bridges)
        twins = [k for k in names if funcs[k][0][1]['st_size'] == 245]
        assert len(twins) == 2
        rows = {}
        for k in names:
            (elf,s), = funcs[k]
            _, body, fields = text(elf,s)
            pc, code = linked(binary,k)
            assert compare(body,code,fields)['relocation_qualified']
            caller, field = bridges[k]
            base, bridge = linked(binary,caller)
            assert bridge[field-1] == 0xe8 and rel32(base,bridge,field) == pc
            if k in twins:
                a = [0x229b890,0x35c3b40][twins.index(k)]
            elif any('lib..Entry' in r['symbol'] for r in fields):
                a = 0x229b990
            else:
                a, = [a for a in STRIDES if len(body) == frames[a]['end']-a
                      and compare(body,read(a,len(body)),fields)['relocation_qualified']]
            assert a not in rows
            body, row = inspect(elf,s,a)
            row.update(variant=variant, stride=STRIDES[a], linked=dict(
                start=pc, sha256=digest(code), bridge=base, bridge_symbol=caller,
                call_offset=field-1, call=bridge[field-1:field+4].hex()))
            pieces = [(row,body)]
            row['helpers'] = []
            if row.get('relocation_qualified'):
                for r in row['relocations']:
                    dst = int(r['destination'],16)
                    if r['kind'] == 9:
                        tag, value = GOT[dst]
                        assert tag in r['symbol'] and slots[dst] == value
                    elif dst == 0x63f0a50:
                        assert r['symbol'] == '_Unwind_Resume'
                    else:
                        sym = r['symbol'].removeprefix('.text.')
                        (obj,child), = funcs[sym]
                        address, linked_code = linked(binary,sym)
                        assert address == rel32(pc,code,r['offset'])
                        raw, helper = inspect(obj,child,dst)
                        assert compare(raw,linked_code,helper['relocations'])['relocation_qualified']
                        helper.update(linked_start=address, parent_field=r['offset'])
                        row['helpers'].append(helper)
                        pieces.append((helper,raw))
            rows[a] = pieces
        assert len({p[0][0]['linked']['start'] for p in rows.values()}) == 6
        assert len({p[0][0]['linked']['bridge'] for p in rows.values()}) == 6
        return rows


def validate(r, body):
    a = r['start']
    n = frames[a]['end']-a
    t = read(a,n,'.text')
    assert frames[a] == r['frame'] and r['end'] == a+n and digest(t) == r['target_body_sha256']
    assert len(body) == r['source_length'] and digest(body) == r['source_body_sha256']
    refs = r['relocations']
    assert all(f['kind'] in (2,4,9) and body[f['offset']:f['offset']+4] == bytes(4) for f in refs)
    if len(body) != n:
        assert r['extent_mismatch'] and not r.get('relocation_qualified')
        return
    fields = [{k:f[k] for k in ('kind','offset','addend','symbol')} for f in refs]
    assert bindings(a,t,fields) == refs
    result = compare(body,t,refs)
    assert result['relocation_qualified'] and all(r[k] == v for k,v in result.items())
    assert not compare(body,t,refs[1:])['relocation_qualified']
    for bad in (read(a+1,n,'.text'), bytes([t[0]^1])+t[1:]):
        assert not compare(body,bad,refs)['relocation_qualified']
    eh = frames[a]['fde']
    raw = read(eh,int.from_bytes(read(eh,4),'little')+4,'.eh_frame')
    assert raw[17+raw[16]:] == bytes.fromhex(r['target_cfi'])
    assert bytes.fromhex(r['object_cfi']).rstrip(b'\0') == bytes.fromhex(r['target_cfi']).rstrip(b'\0')
    lsda = bytes.fromhex(r['lsda'])
    if frames[a]['lsda'] is None:
        assert not lsda
    else:
        assert lsda and read(frames[a]['lsda'],len(lsda)) == lsda


def main():
    mode = sys.argv[1:]
    assert mode in ([],['--write'],['--replay'])
    path, code = HERE/'records.json', HERE/'bodies.bin'
    replay = mode == ['--replay']
    blob = bytearray()
    records = []
    if replay:
        stored = json.loads(path.read_bytes())['records']
        data = code.read_bytes()
    print('#115',SHA)
    for variant in ('4','16','required'):
        if not replay:
            rebuilt = build('a',variant)
            assert rebuilt == build('b',variant)
        for a in STRIDES:
            if replay:
                r = stored[len(records)]
                parts = [(x,data[x['source_offset']:x['source_offset']+x['source_length']])
                         for x in [r,*r['helpers']]]
            else:
                parts = rebuilt[a]
                r = parts[0][0]
            assert r['variant'] == variant and r['start'] == a and r['stride'] == STRIDES[a]
            for x,body in parts:
                if not replay:
                    x['source_offset'] = len(blob)
                assert x['source_offset'] == len(blob)
                validate(x,body)
                blob.extend(body)
            target = read(a,r['end']-a)
            r.update(xrefs=xrefs(a), previous=prior(a,target))
            link = r['linked']
            assert rel32(link['bridge']+link['call_offset'],bytes.fromhex(link['call']),1) == link['start']
            for h in r['helpers']:
                ref, = [f for f in r['relocations'] if f['offset'] == h['parent_field']]
                assert int(ref['destination'],16) == h['start'] and ref['symbol'].removeprefix('.text.') == h['symbol']
            print(variant, hex(a), r['source_length'], 'raw',r.get('raw_equal_bytes'),
                  'fixed',r.get('equal_non_relocation_bytes'),'fields',len(r['relocations']),
                  'LSDA',len(r.get('lsda',''))//2, 'prior misses',len(r['previous']['differences']),
                  'linked',hex(link['bridge']), '->',hex(link['start']))
            for h in r['helpers']:
                print(' ',hex(h['start']),h['source_length'],h['end']-h['start'],h.get('relocation_qualified',False))
            records.append(r)
        batch = records[-6:]
        assert len({r['linked']['start'] for r in batch}) == len({r['linked']['bridge'] for r in batch}) == 6
        assert batch[0]['source_body_sha256'] == batch[4]['source_body_sha256']
        print("20-byte list drops", *(hex(batch[i]["helpers"][0]["linked_start"]) for i in (0,4)))
        assert batch[0]['helpers'][0]['linked_start'] == batch[4]['helpers'][0]['linked_start']
        assert batch[0]['helpers'][0]['source_body_sha256'] == batch[4]['helpers'][0]['source_body_sha256']
        assert [r['start'] for r in batch if not r.get('relocation_qualified')] == (
            [] if variant == '4' else [0x229b990])
        assert batch[1]['source_length'] == (250 if variant == '4' else 297)
        assert [h['start'] for r in batch for h in r['helpers'] if not h.get('relocation_qualified')] == (
            [] if variant == '16' else [0x4532f20,0x4591f30])
    assert len({records[i]['source_body_sha256'] for i in (5,11,17)}) == 1
    for f,b in [(code,bytes(blob)),(path,(json.dumps(dict(target_sha256=SHA, records=records),
                                                   sort_keys=True,separators=(',',':'))+'\n').encode())]:
        if mode == ['--write']:
            f.write_bytes(b)
        else:
            assert f.read_bytes() == b


if __name__ == '__main__':
    main()

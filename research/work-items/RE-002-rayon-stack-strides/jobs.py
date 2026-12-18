"""Compare StackJob::execute with one dependency changed between builds."""
from contextlib import ExitStack
from pathlib import Path
import json
import struct
import sys

from elftools.elf.elffile import ELFFile

sys.path.insert(0,'research/work-items/RE-002-rayon-list-complete')
from folders import SHA, CS, bindings, compare, digest, frames, linked, read, rel32, slots, text
from reader import inspect, unwind

HERE = Path(__file__).resolve().parent
CASES = {
    0x2a15850:(20,0x29fbe00,[(0x2955920,0x2955a23)]),
    0x2a18220:(20,0x29fa380,[(0x2951590,0x2951693)]),
    0x3718a90:(56,0x3ebe180,[(0x35cbf40,0x35cc03f),(0x3b89ce0,0x3b89de2)]),
    0x3722560:(32,0x3ec09f0,[(0x35c6bb0,0x35c6caf),(0x3b84d00,0x3b84e02)]),
}
VERSIONS = ['1.12.1','1.13.0']


def check_code(a, body, refs):
    t = read(a,frames[a]['end']-a,'.text')
    assert all(f['kind'] in (2,4,9,23) and body[f['offset']:f['offset']+4] == bytes(4) for f in refs)
    if len(body) != len(t):
        return dict(extent_mismatch=True)
    metrics = compare(body,t,refs)
    assert metrics['relocation_qualified']
    assert not compare(body,t,refs[1:])['relocation_qualified']
    for bad in (read(a+1,len(t),'.text'),bytes([t[0]^1])+t[1:]):
        assert not compare(body,bad,refs)['relocation_qualified']
    return metrics


def describe(pair,a):
    obj,s = pair
    sec,body,refs = text(obj,s)
    row = dict(start=a,end=frames[a]['end'],frame=frames[a],symbol=s.name,
               source_length=len(body),source_body_sha256=digest(body),
               target_body_sha256=digest(read(a,frames[a]['end']-a)),relocations=refs)
    row.update(check_code(a,body,refs))
    if row.get('relocation_qualified'):
        t = read(a,len(body))
        for r in refs:
            if r['kind'] == 23:
                assert 'LOCAL_PANIC_COUNT' in r['symbol']
                i = r['offset']
                assert struct.unpack_from('<i',t,i)[0] == -1120+r['addend']
                r['tp_displacement'] = -1120+r['addend']
            else:
                edge, = bindings(a,t,[r])
                r.update(edge)
        cfi, lsda = unwind(obj,sec,len(body))
        eh = frames[a]['fde']
        raw = read(eh,4+int.from_bytes(read(eh,4),'little'),'.eh_frame')
        assert raw[16] == 4 and raw[21:].rstrip(b'\0') == cfi.rstrip(b'\0')
        assert lsda == read(frames[a]['lsda'],len(lsda))
        row.update(cfi=cfi.hex(),lsda=lsda.hex())
    return row,body


def locations(binary,pc,code,refs):
    relas = {r['r_offset']:r['r_addend'] for r in binary.get_section_by_name('.rela.dyn').iter_relocations()
             if r['r_info_type'] == 8}
    def data(addr,n):
        sec, = [s for s in binary.iter_sections() if s.name in ('.data.rel.ro','.rodata')
                and s['sh_addr'] <= addr <= s['sh_addr']+s.data_size-n]
        off = addr-sec['sh_addr']
        return sec.data()[off:off+n]
    out = []
    for r in refs:
        if r['kind'] != 2:
            continue
        base = rel32(pc,code,r['offset'])
        n,line,col = struct.unpack('<QII',data(base+8,16))
        path = data(relas[base],n).decode()
        suffix = 'src/job.rs' if not out else 'src/iter/plumbing/mod.rs'
        assert path.endswith('/'+suffix)
        x = dict(linked=base, length=n, suffix=suffix,line=line,column=col)
        if 'destination' in r:
            va = int(r['destination'],16)
            size,l,c = struct.unpack('<QII',read(va+8,16))
            assert (l,c) == (line,col)
            assert read(slots[va],size).endswith(('/'+suffix).encode())
            x.update(target=va,target_length=size)
        out.append(x)
    assert len(out) == 2
    return out


def build(pass_id, version):
    folder = Path('work/i28stack-'+pass_id,version)
    with ExitStack() as stack:
        def load(file):
            return ELFFile(stack.enter_context(file.open('rb')))
        binary = load(folder/'bin')
        funcs, callers = {}, {}
        for path in sorted(folder.glob('*.o')):
            obj = load(path)
            for s in obj.get_section_by_name('.symtab').iter_symbols():
                if s['st_info']['type'] != 'STT_FUNC' or not s['st_size']:
                    continue
                funcs.setdefault(s.name,[]).append((obj,s))
                if 'join_context28' in s.name and s['st_size'] in (1250,1278,1222):
                    for r in text(obj,s)[2]:
                        if 'job..Job' in r['symbol'] and '7execute' in r['symbol']:
                            callers.setdefault(r['symbol'].removeprefix('.text.'),[]).append((obj,s,r['offset']))
        def func(k):
            x, = funcs[k.removeprefix('.text.')]
            return x
        rows = {}
        assert len(callers) == 4
        for k,parents in sorted(callers.items()):
            obj,s = func(k)
            _,b,refs = text(obj,s)
            bridge = refs[0]['symbol'].removeprefix('.text.')
            assert refs[0]['kind'] == 4 and 'bridge_producer_consumer6helper' in bridge
            pc,code = linked(binary,k)
            dest,linked_bridge = linked(binary,bridge)
            assert rel32(pc,code,refs[0]['offset']) == dest
            assert compare(b,code,refs)['relocation_qualified']
            size = len(linked_bridge)
            a = {727:0x2a15850,743:0x2a18220,915:0x3718a90,883:0x3722560}[size]
            stride,helper,sites = CASES[a]
            row,body = describe((obj,s),a)
            row.update(version=version, stride=stride, linked=pc, linked_sha256=digest(code),
                       locations=locations(binary,pc,code,row['relocations']),parents=[])
            child,child_code = describe(func(bridge),helper)
            assert child['extent_mismatch']
            row['bridge'] = dict(child,linked=dest,linked_sha256=digest(linked_bridge))
            if stride==20:
                call, = [r for r in child['relocations'] if 'ListVecFolder' in r['symbol']]
                addr, _ = linked(binary,call['symbol'].removeprefix('.text.'))
                assert addr == rel32(dest,linked_bridge,call['offset'])
                assert read(helper+312,1) == b'\xe8' and rel32(helper,read(helper,317),313) == 0x229b890
                _,leaf = inspect(*func(call['symbol']),0x229b890)
                assert leaf['relocation_qualified']
                row['completion'] = dict(leaf,linked=addr)
            assert len(parents)==len(sites)
            for (start,site),(elf,sym,off) in zip(sites,sorted(parents,key=lambda p:-p[1]['st_size'])):
                p, _ = describe((elf,sym),start)
                addr,blob = linked(binary,sym.name)
                assert rel32(addr,blob,off) == pc
                p.update(linked=addr,field=off,site=site)
                row['parents'].append(p)
            if stride != 20:
                va = 0x35c5010 if stride == 32 else 0x35c5f60
                name, = {r['symbol'] for parent in row['parents'] for r in parent['relocations']
                         if 'run_inline' in r['symbol'] and r['destination'] == hex(va)}
                pos, linked_inline = linked(binary,name)
                raw, inline = inspect(*func(name),va)
                assert inline['relocation_qualified'] and len(raw) == 376
                assert compare(raw,linked_inline,inline['relocations'])['relocation_qualified']
                assert rel32(pos,linked_inline,78) == dest
                for parent in row['parents']:
                    edge, = [e for e in parent['relocations'] if e['symbol'] == name]
                    entry,bits = linked(binary,parent['symbol'])
                    assert rel32(entry,bits,edge['offset']) == pos
                cleanup, = [r for r in inline['relocations'] if r['offset'] == 358]
                drop_va = int(cleanup['destination'],16)
                _,drop = inspect(*func(cleanup['symbol']),drop_va)
                assert rel32(pos,linked_inline,358) == linked(binary,cleanup['symbol'])[0]
                row['inline'] = dict(inline,linked=pos,cleanup=drop,object_hex=raw.hex())
            wake, = [r for r in refs if 'wake_specific_thread' in r['symbol']]
            loc,_ = linked(binary,wake['symbol'])
            assert loc == rel32(pc,code,wake['offset'])
            _,w = inspect(*func(wake['symbol']),0x5bc0de0)
            assert w['relocation_qualified']
            row['wake'] = dict(w,linked=loc)
            assert a not in rows
            rows[a] = row,body
        return rows


def check(row,body,a,version):
    stride,helper,sites = CASES[a]
    assert row['start'] == a and frames[a] == row['frame'] and row['end'] == frames[a]['end']
    assert row['version'] == version and row['stride'] == stride and row['source_length'] == len(body)
    assert row['source_body_sha256'] == digest(body)
    target = read(a,row['end']-a)
    assert digest(target) == row['target_body_sha256']
    assert len(row['parents']) == len(sites)
    for parent,(base,site) in zip(row['parents'],sites):
        assert parent['start'] == base and parent['site'] == site
        t = read(base,frames[base]['end']-base)
        ins, = [i for i in CS.disasm(t,base) if i.address == site]
        assert ins.mnemonic == 'lea' and ins.size == 7 and rel32(base,t,site-base+3) == a
        edge, = [r for r in parent['relocations'] if r['offset'] == parent['field']]
        assert edge['symbol'].removeprefix('.text.') == row['symbol']
        if stride != 20:
            assert parent['relocation_qualified'] and edge['destination'] == hex(a)
        else:
            assert parent['extent_mismatch']
    refs = row['relocations']
    assert len(refs) == 18
    assert row['wake']['relocation_qualified'] and row['wake']['start'] == 0x5bc0de0
    assert row['bridge']['start'] == helper and row['bridge']['extent_mismatch']
    assert refs[0]['symbol'].removeprefix('.text.') == row['bridge']['symbol']
    assert [(x['line'],x['column']) for x in row['locations']] == [(119,46),(427,25)]
    assert all(row[k] == v for k,v in check_code(a,body,refs).items())
    if version == '1.13.0':
        assert len(body) == len(target)+8 and row['extent_mismatch']
        return
    assert row['relocation_qualified']
    assert refs[0]['destination'] == hex(helper) and refs[3]['destination'] == '0x5bc0de0'
    assert [(x['target'],x['target_length']) for x in row['locations']] == ([(0x64450e8,59),(0x64440b0,68)] if stride == 20 else [(0x646a318,59),(0x6468de8,68)])
    assert [x['tp_displacement'] for x in refs if x['kind']==23] == [-1120,-1112]
    for r in refs:
        i = r['offset']
        if r['kind'] == 23:
            assert struct.unpack_from('<i',target,i)[0] == r['tp_displacement'] == -1120+r['addend']
            assert 'LOCAL_PANIC_COUNT' in r['symbol']
            # A field-only comparison cannot detect a changed TLS destination.
            bad = bytearray(target)
            bad[i] ^= 1
            assert compare(body,bad,refs)['relocation_qualified']
            assert struct.unpack_from('<i',bad,i)[0] != r['tp_displacement']
        else:
            assert r['destination'] == hex(rel32(a,target,i))
            if r['kind']==9:
                assert r['relative'] == hex(slots[int(r['destination'],16)])
    assert bytes.fromhex(row['lsda']) == read(frames[a]['lsda'],len(row['lsda'])//2)
    eh = frames[a]['fde']
    raw = read(eh,4+int.from_bytes(read(eh,4),'little'),'.eh_frame')
    assert raw[21:].rstrip(b'\0') == bytes.fromhex(row['cfi']).rstrip(b'\0')


def previous(a):
    wave = 'census' if a in (0x2a15850,0x2a18220) else 'wave2'
    d = Path('research/work-items/RE-002-i3929-harness-same-extent-'+wave)
    census = json.loads((d/'census.json').read_bytes())
    assert census['target_sha256'] == SHA
    old, = [r for r in census['records'] if r['start'] == a]
    i = old['source_offset']
    b = (d/'bodies.bin').read_bytes()[i:i+old['bytes']]
    assert digest(b) == old['source_body_sha256']
    m = compare(b,read(a,len(b)),old['relocations'])
    assert not m['relocation_qualified']
    return dict(source_sha256=digest(b),differences=m['non_relocation_difference_offsets'])


def main():
    mode = sys.argv[1:]
    assert mode in ([],['--write'],['--replay'])
    path,code = HERE/'records.json',HERE/'bodies.bin'
    records,blob = [],bytearray()
    print('#115', SHA)
    for version in VERSIONS:
        if mode != ['--replay']:
            rows = build('a',version)
            assert rows == build('b',version)
        for a in CASES:
            if mode == ['--replay']:
                r = json.loads(path.read_bytes())['records'][len(records)]
                b = code.read_bytes()[len(blob):len(blob)+r['source_length']]
            else:
                r,b = rows[a]
                r['source_offset'] = len(blob)
            assert r['source_offset'] == len(blob)
            r["previous"] = previous(a)
            check(r,b,a,version)
            if 'inline' in r:
                inline = r['inline']
                va = inline['start']
                raw = bytes.fromhex(inline['object_hex'])
                inline['previous'] = previous(va)
                assert inline['relocation_qualified'] and digest(raw) == inline['source_body_sha256']
                assert all(inline[k] == v for k,v in check_code(va,raw,inline['relocations']).items())
                for parent in r['parents']:
                    edge, = [e for e in parent['relocations'] if e['symbol'] == inline['symbol']]
                    assert edge['destination'] == hex(va)
                assert inline['relocations'][0]['destination'] == hex(r['bridge']['start'])
                assert inline['relocations'][0]['symbol'] == r['bridge']['symbol']
                inline['source_offset'] = len(blob)+len(b)
                h = inline['cleanup']
                print(' inline',hex(va),inline['raw_equal_bytes'],inline['equal_non_relocation_bytes'],
                      len(inline['lsda'])//2,'drop',hex(h['start']),h['source_length'],h.get('relocation_qualified'))
            records.append(r)
            blob.extend(b)
            if "inline" in r:
                blob.extend(raw)
            print(version,hex(a),r['symbol'],len(b),r.get('raw_equal_bytes'),
                  r.get('equal_non_relocation_bytes'),len(r.get('lsda',''))//2,
                  'bridge',r['bridge']['source_length'],r['bridge']['end']-r['bridge']['start'])
            for h in r['parents']:
                print(' ',hex(h['start']),h['source_length'],h.get('raw_equal_bytes'),h.get('relocation_qualified'))
        batch = records[-4:]
        for left,right in ((batch[2],batch[3]),(batch[3],batch[2])):
            x,y = left["inline"],right["inline"]
            swap = compare(bytes.fromhex(x["object_hex"]),read(y["start"],376),x["relocations"])
            assert swap["non_relocation_difference_offsets"] == [169,172,180,181,182]
        assert len({r['linked'] for r in batch}) == len({r['bridge']['linked'] for r in batch}) == 4
        assert batch[0]['source_body_sha256'] == batch[1]['source_body_sha256']
        assert batch[0]['completion']['linked'] == batch[1]['completion']['linked']
    for f,b in [(code,bytes(blob)),(path,(json.dumps(dict(target_sha256=SHA,records=records),
                                                   sort_keys=True,separators=(',',':'))+'\n').encode())]:
        if mode == ['--write']:
            f.write_bytes(b)
        else:
            assert f.read_bytes() == b


if __name__ == '__main__':
    main()

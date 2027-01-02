"""Static comparison of #115 VaultRelationship::Parent MessagePack readers."""
import argparse
import io
import json
import re
import runpy
import struct
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

PACKET = 'research/work-items/RE-010-i3925-vaults-parent-rmp'
HERE = Path(__file__).resolve().parent
prior = runpy.run_path('research/work-items/RE-010-i3925-vaults-visitors/check.py')
v, reg, extents, frame, read, relative, one, hits, masked, place, BASE = (
    prior[k] for k in 'v reg extents frame read relative one hits masked place BASE'.split())
STARTS = (0x1ba0b10, 0x3229af0, 0x4afeab0)
N = 4972
PARENT = b'struct variant VaultRelationship::Parent'
OFFSETS = (0,900,972,1872)


def origin(pos):
    return max(x for x in OFFSETS if x<=pos)


def section(data, name):
    return ELFFile(io.BytesIO(data)).get_section_by_name(name)


def jump_bytes(start, table, labels):
    # Four relative jump tables share a single .rodata section.
    return struct.pack('<486i', *(start+x-table-origin(i*4)
                                for i, x in enumerate(labels)))


def build(out):
    mem, visitors, helpers = prior['build'](out)
    body, slots = helpers[N]
    name = one(r['symbol'] for r in visitors[2786][2] if r['role'] == N)
    assert 'ReadRefReader' in name and 'VaultRelationship' in name
    sym, = section(mem, '.symtab').get_symbol_by_name(name)
    start = sym['st_value']
    src = extents(mem)[start]
    assert src['end']-start == sym['st_size'] == N and masked(body, slots, read(mem, start, N))
    names = {}
    for i, r in enumerate(slots):
        r['role'] = names.setdefault(r['symbol'], i)
        assert r['addend'] == ({3:896,5:968,8:1868}.get(i,-4))
    assert all(slots[i]['role']==1 for i in (1,3,5,8))
    labels = []
    for path in sorted((out/'release/deps').glob('alt_state_decode_bin-*.rcgu.o')):
        obj = path.read_bytes()
        if not obj.startswith(b'\x7fELF') or slots[1]['symbol'].encode() not in obj:
            continue
        elf = ELFFile(io.BytesIO(obj))
        sec = elf.get_section_by_name(slots[1]['symbol'])
        if sec is None:
            continue
        assert sec.data() == bytes(1944) and not labels
        tab = elf.get_section_by_name('.symtab')
        for r in elf.get_section_by_name('.rela'+sec.name).iter_relocations():
            pos = r['r_offset']
            s = tab.get_symbol(r['r_info_sym'])
            assert elf.get_section(s['st_shndx']).name == '.text.'+name
            assert r['r_info_type'] == 2 and pos == len(labels)*4
            labels.append(r['r_addend'] - (pos-origin(pos)))
    table = relative(mem, start+slots[1]['offset'])
    for i,off in zip((1,3,5,8),OFFSETS):
        assert relative(mem,start+slots[i]['offset'])==table+off
    assert read(mem, table, 1944) == jump_bytes(start, table, labels)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    assert set(labels) <= {i.address for i in cs.disasm(body, 0)}
    lookup = {s.removeprefix('.text.'):i for s,i in names.items() if s.startswith(('_R','.text.'))}
    functions = {}
    for s,b,rs in prior['objects'](out, [k.encode() for k in lookup]):
        assert functions.setdefault(lookup[s], (b,rs)) == (b,rs)
    assert functions.keys() == set(lookup.values())
    for i,lit in ((17,b'childAddresses'),(19,prior['LITERALS']['missing']),
                  (34,prior['LITERALS']['duplicate'])):
        assert read(mem,relative(mem,start+slots[i]['offset']),len(lit)) == lit
    assert slots[66]['symbol'] == '_Unwind_Resume'
    return mem, src, name, body, slots, labels, functions


def predict(data, fdes, functions, labels):
    rel = prior['refs'](data)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True

    def size(x):
        return fdes[x]['end']-x if x in fdes else 0

    def edges(x):
        assert x not in STARTS
        for ins in cs.disasm(read(data,x,size(x)),x):
            if 'rip' in ins.op_str:
                yield ins.address+ins.size+ins.disp
            elif ins.mnemonic == 'call' and ins.operands[0].type == capstone.CS_OP_IMM:
                yield ins.operands[0].imm

    def literal(x, value):
        return x < 0x1000000 and read(data,x,len(value)) == value

    opts = {k:hits(data,fdes,*fn) for k,fn in functions.items()}
    tables = {p-24:relative(data,t+14) for p,t in rel.items()
              if size(t)==25 and read(data,p-24,32)==struct.pack('<4Q',0,0,1,0)}
    parents = sorted(p for p,t in tables.items() if literal(t,PARENT))
    assert len(parents)==3
    text = section(data,'.text')
    raw, base = text.data(), text['sh_addr']
    # Conservative E8 scan includes unaligned byte hits.
    called = {base+m.start()+5+struct.unpack_from('<i',raw,m.start()+1)[0]
              for m in re.finditer(b'\xe8',raw) if m.start()+5<=len(raw)}
    unused = {k:sorted(set(opts[k])-called) for k in (9,12,13,14)}
    assert [len(xs) for xs in unused.values()]==[3,3,3,6]
    outer = one(x for x in opts[2] if any(size(t)==125 and next(edges(t)) in parents for t in edges(x)))
    got = one(p for p,t in rel.items() if t==outer)
    assert rel[got+8] in opts[6]
    field = one(next(edges(t)) for t in edges(rel[got+8]) if size(t))
    assert literal(tables[field],b'field identifier')
    ro = section(data,'.rodata')
    raw, base = ro.data(), ro['sh_addr']
    children = [base+m.start() for m in re.finditer(b'childAddresses',raw)]
    results = []
    for idx,a in enumerate(STARTS):
        seq, caller = prior['SEQ'][idx], prior['MAP'][idx]
        assert size(seq)==556 and size(caller)==2786 and a in set(edges(caller)) & set(edges(seq))
        envelope = one(x for x in fdes if size(x)==2137 and {seq,caller} <= set(edges(x)))
        env = set(edges(envelope))
        ce = set(edges(caller))
        dest = {2:got,6:got+8}
        for k in (7,18,20,26):
            dest[k] = one(ce.intersection(opts[k]))
        assert dest[26] in env
        for k,lit in ((19,'missing'),(34,'duplicate')):
            dest[k] = one(x for x in ce if literal(x,prior['LITERALS'][lit]))
        dest[11] = one(x for x in fdes if size(x) in (2818,3109) and x not in called
                       and dest[26] in set(edges(x)))
        assert (dest[11] in opts[11]) == (idx<2)
        tree = set(edges(dest[11]))
        dest[57] = one(x for x in env if size(x)==203)
        dest[25] = one(x for x in env & tree if size(x)==56)
        assert (dest[25] in opts[25]) == (dest[57] in opts[57]) == (idx!=1)
        assert one(edges(dest[26])) in set(edges(dest[57]))
        match = env & tree & set(edges(dest[7]))
        for k in (10,37,43):
            dest[k] = one(x for x in match if rel.get(x) in opts[k])
        for k,line in ((4,621),(38,588),(40,569)):
            dest[k] = one(x for x in match if x in rel and
                          read(data,x+8,16)==struct.pack('<QII',61,line,17) and
                          read(data,rel[x],61).endswith(b'rmp-serde/src/decode.rs'))
        dest[0] = one(x for x in match if x in rel and literal(rel[x],b'failed to fill whole buffer'))
        assert read(data,dest[0]+8,16)==struct.pack('<QQ',27,37)
        dest[17] = min(children,key=lambda x:abs(x-rel[dest[0]]))
        dest[60] = one(x for x in env if rel.get(x) in opts[60])
        dest[66] = one(x for x in env if read(data,x,2)==b'\xff\x25')
        for k in (9,12,13):
            dest[k] = unused[k][idx]
        table = one(next(edges(dest[k])) for k in (9,12,13))
        assert literal(tables[table],b'field identifier') and (table==field)==(idx==1)
        for k in (16,21,27):
            dest[k] = one(x for x in opts[k] if next(edges(x))==parents[idx])
        pair = [x for x in unused[14] if next(edges(x))==parents[idx]]
        assert len(pair)==2 and opts[14]==opts[29] and list(edges(pair[0]))==list(edges(pair[1]))
        # These two machine-identical specializations admit a symbol permutation.
        # Use the order from the 2236-byte reader as a layout hypothesis only.
        orders = {}
        for length in (2236,2066):
            readers = {}
            for x in fdes:
                if size(x)==length:
                    es = list(edges(x))
                    xs = [y for y in es if y in opts[14]]
                    if dest[0] in es and len(set(xs))==2:
                        readers[x] = xs
            x, = readers
            orders[length] = dict(start=x,seq=readers[x])
        high_first = orders[2236]['seq'][0]>orders[2236]['seq'][1]
        assert high_first != (orders[2066]['seq'][0]>orders[2066]['seq'][1])
        dest[14],dest[29] = sorted(pair,reverse=high_first)
        assert base%4==0
        dest[1] = one(base+4*j for j,(x,) in enumerate(struct.iter_unpack('<i',raw[:len(raw)//4*4]))
                      if base+4*j+x == a+labels[0] and raw[4*j:4*j+1944]==jump_bytes(a,base+4*j,labels))
        results.append(dict(destinations=dest,orders=orders,caller=caller,sequence=seq,envelope=envelope,
                            parent_table=parents[idx],parent_method=rel[parents[idx]+24],
                            field_table=table,field_method=rel[table+24],unused=unused,
                            got={k:rel[dest[k]] for k in (2,6,10,37,43,60)}))
    return results, {k:len(xs) for k,xs in opts.items()}


def unwind(mem, src, target, dst, personality):
    cie = bytearray(frame(mem, src, 'cie'))
    fde = bytearray(frame(mem, src, 'fde'))
    assert cie[18] == 0x9b and fde[16] == 4
    assert relative(mem,src['fde']+17)-4 == src['lsda']
    assert relative(mem,src['fde']+8)-4 == src['start']
    assert src['fde']+4-struct.unpack_from('<I',fde,4)[0] == src['cie']
    struct.pack_into('<Ii',fde,4,dst['fde']+4-dst['cie'],dst['start']-dst['fde']-8)
    struct.pack_into('<i',cie,19,personality-dst['cie']-19)
    struct.pack_into('<i',fde,17,dst['lsda']-dst['fde']-17)
    assert cie == frame(target,dst,'cie') and fde == frame(target,dst,'fde')
    # Type-table base +113 from offset 3. Call sites occupy bytes 5..111.
    lsda = read(mem,src['lsda'],3+113+1)
    assert lsda[:5] == bytes.fromhex('ff9b71016a')
    assert lsda[5+106:] == bytes.fromhex('7f0000000000'), lsda[111:].hex()
    assert lsda == read(target,dst['lsda'],len(lsda))
    return dict(cie=cie.hex(),fde=fde.hex(),lsda=lsda.hex())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs',nargs=2,type=Path)
    parser.add_argument('--write',action='store_true')
    parser.add_argument('--register',action='store_true')
    args = parser.parse_args()
    assert len({d.resolve() for d in args.dirs}) == 2
    result = build(args.dirs[0])
    assert result == build(args.dirs[1])
    mem, src, name, body, slots, labels, functions = result
    data = v.load_target()
    fdes = extents(data)
    print(v.TARGET_SHA256,'two equal builds',v.sha(mem))
    assert hits(data,fdes,body,slots) == list(STARTS)
    blank = bytearray(data)
    text = section(data,'.text')
    for a in STARTS:
        pos = text['sh_offset']+a-text['sh_addr']
        assert fdes[a]['end']==a+N and data[pos:pos+N]==read(data,a,N)
        blank[pos:pos+N] = bytes(N)
    proof, counts = predict(bytes(blank),fdes,functions,labels)
    print('All three bodies erased. Helper masked hits by first slot',sorted(counts.items()))
    print('No remaining E8 references',proof[0]['unused'])
    census = json.loads((BASE/'census.json').read_bytes())
    assert census['target_sha256']==v.TARGET_SHA256
    registry = reg.load()['windows']
    rows, updates, packed = [], [], b''
    personality = relative(data,fdes[prior['MAP'][0]]['cie']+19)-4
    function = prior['refs'](data)[personality]
    witness, = [w for w in registry if w['target']=='node115' and w['start']==function]
    assert 'rust_eh_personality' in witness['label'] and witness['end']==fdes[function]['end']
    s = witness['source']
    offset = s.get('offset',0)
    code = read(data,function,witness['end']-function)
    assert Path(s['path']).read_bytes()[offset:offset+len(code)]==code
    assert v.sha(code)==s['body_sha256']==witness['target_body_sha256']
    print('CIE personality slot',hex(personality),'RELATIVE',hex(function),witness['id'])
    for i,a in enumerate(STARTS):
        w, = [w for w in census['windows'] if w['start']==a]
        assert w['component']=='vaults' and w['end']==a+N and w['body_sha256']==v.sha(body)
        assert (BASE/'bodies.bin').read_bytes()[w['offset']:w['offset']+N]==body
        assert w['relocations']==[{k:r[k] for k in ('offset','type','addend')} for r in slots]
        dest = proof[i]['destinations']
        assert set(dest)=={r['role'] for r in slots}
        raw = read(data,a,N)
        code = place(body,slots,a,dest)
        assert code==raw and hits(data,fdes,code,[])==[a] and v.sha(code)==w['target_body_sha256']
        assert not masked(body,slots,read(data,a+1,N)) and not masked(body,slots,raw[:-1])
        assert not masked(body,slots,bytes([raw[0]^1])+raw[1:])
        assert place(body,slots,a,proof[(i+1)%3]['destinations'])!=raw
        for k in dest:
            assert place(body,slots,a,{**dest,k:dest[k]+1})!=raw
        for j in range(len(labels)):
            bad = labels.copy()
            bad[j] += 1
            assert jump_bytes(a,dest[1],bad)!=read(data,dest[1],1944)
        swapped = dict(dest)
        swapped[14],swapped[29] = dest[29],dest[14]
        alternative = place(body,slots,a,swapped)
        diff = [j for j in range(N) if raw[j]!=alternative[j]]
        assert diff and set(diff) <= {r['offset']+k for r in slots if r['role'] in (14,29) for k in range(4)}
        print(hex(a),'2066 order rejected at offsets',diff)
        proof[i]['alternate_differences'] = diff
        saved = unwind(mem,src,data,fdes[a],personality)
        before = sum(x==y for x,y in zip(body,raw))
        assert before==w['raw_equal_bytes']
        print(hex(a),hex(a+N),before,'->',N,'slots',len(slots),'tables',hex(dest[1]),
              'field',hex(proof[i]['field_table']),'tree',hex(dest[11]),fdes[dest[11]]['end']-dest[11],
              'CIE/FDE placed, LSDA 117 equal, wrong copy, short, shift, flip, bad destinations and labels rejected')
        rows.append(dict(start=a,end=a+N,proof=proof[i],unwind=saved,target_frame=fdes[a],
                         object_sha256=v.sha(body),placed_sha256=v.sha(code),raw_before=before,raw_after=N))
        old, = [r for r in registry if r['target']=='node115' and r['start']<a+N and r['end']>a]
        if old.get('placement_evidence')==PACKET+'/records.json':
            old = old['prior_candidate']
        assert old['id']==f'node115-alt-decode12-{a:x}' and old['component']=='vaults'
        assert old['start']==a and old['end']==a+N and old['source']['body_sha256']==v.sha(body)
        assert old['target_body_sha256']==v.sha(code)
        source = dict(path=PACKET+'/placed.bin',encoding='binary',offset=len(packed),
                      length=N,body_sha256=v.sha(code))
        update = dict(old,source=source,prior_candidate=old,placement_evidence=PACKET+'/records.json',
                      boundary_basis='Complete #115 FDE and rebuilt STT_FUNC, held-out placement and unwind replay in RE-010-i3925-vaults-parent-rmp')
        del update['relocations']
        updates.append(update)
        packed += code
    assert len(slots)==68 and len(packed)==14916
    doc = dict(target_sha256=v.TARGET_SHA256,symbol=name,slots=slots,labels=labels,records=rows,
               helper_hits=counts,personality_slot=personality,personality_function=function)
    files = {'placed.bin':packed,'records.json':(json.dumps(doc,sort_keys=True,indent=1)+'\n').encode()}
    for path,content in files.items():
        if args.write:
            (HERE/path).write_bytes(content)
        assert (HERE/path).read_bytes()==content
    if args.register:
        reg.replace_windows(updates,evidence={PACKET+'/'+k:v.sha(b) for k,b in files.items()})


if __name__ == '__main__':
    main()

"""Rebuild and place two node #115 VaultRelationship JSON content seeds."""
import argparse
import io
import json
import re
import runpy
import struct
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

PACKET = 'research/work-items/RE-010-i3925-vaults-seed-json'
HERE = Path(__file__).resolve().parent
mod = runpy.run_path('research/work-items/RE-010-i3925-vaults-visitors/check.py')
v, reg, extents, frame, read, relative, one, hits, masked, place, refs = (
    mod[k] for k in 'v reg extents frame read relative one hits masked place refs'.split())
N = 3391
CALLS = {0x2867730:(0x2863220,2816), 0x4447c70:(0x4443c50,2816)}
LITERALS = {i:mod['LITERALS'][key] for i,key in
            [(0,'VaultRelationship'),(1,'Child'),(4,'Normal'),(44,'missing'),(49,'duplicate')]}
LITERALS[11] = LITERALS[42] = b'childAddresses'


def objects(out, wanted):
    for path in sorted((out/'release/deps').glob('alt_trading_json_w2_bin-*.rcgu.o')):
        obj = path.read_bytes()
        if not obj.startswith(b'\x7fELF') or not any(k in obj for k in wanted):
            continue
        elf = ELFFile(io.BytesIO(obj))
        tab = elf.get_section_by_name('.symtab')
        for sym in tab.iter_symbols():
            if not sym['st_size'] or sym['st_info']['type'] != 'STT_FUNC':
                continue
            if sym.name.encode() not in wanted:
                continue
            sec = elf.get_section(sym['st_shndx'])
            assert sym['st_value'] == 0 and sym['st_size'] == sec.data_size
            rela = elf.get_section_by_name('.rela'+sec.name)
            slots = []
            for r in rela.iter_relocations() if rela else ():
                s = tab.get_symbol(r['r_info_sym'])
                assert r['r_info_type'] in (2, 4, 9), (sym.name,r)
                slots.append(dict(offset=r['r_offset'], type=r['r_info_type'], addend=r['r_addend'],
                                  symbol=s.name or elf.get_section(s['st_shndx']).name))
            yield sym.name, sec.data(), slots


def labels(out, section, symbol):
    for file in sorted((out/'release/deps').glob('alt_trading_json_w2_bin-*.rcgu.o')):
        raw = file.read_bytes()
        if section.encode() not in raw:
            continue
        elf = ELFFile(io.BytesIO(raw))
        rs = elf.get_section_by_name('.rela'+section)
        if not rs:
            continue
        assert elf.get_section_by_name(section).data()==bytes(132)
        offsets = []
        for r in rs.iter_relocations():
            s = elf.get_section_by_name('.symtab').get_symbol(r['r_info_sym'])
            assert r['r_info_type']==2 and r['r_offset']==4*len(offsets)
            assert elf.get_section(s['st_shndx']).name=='.text.'+symbol and s['st_value']==0
            offsets.append(r['r_addend']-r['r_offset'])
        assert len(offsets)==33 and all(0<=x<N for x in offsets)
        yield tuple(offsets)


def build(out):
    mem = (out/'release/alt_trading_json_w2_bin').read_bytes()
    tab = ELFFile(io.BytesIO(mem)).get_section_by_name('.symtab')
    syms = sorted((s for s in tab.iter_symbols() if s['st_size']==N and
                   'VaultRelationship' in s.name and '__Seed' in s.name),key=lambda s:s['st_value'])
    sym, other = syms
    start = sym['st_value']
    info = extents(mem)[start]
    (_,body,slots), = objects(out,[sym.name.encode()])
    (_,second,rs), = objects(out,[other.name.encode()])
    assert not masked(body,slots,second)
    assert info['end']==start+N and len(slots)==76 and masked(body,slots,read(mem,start,N))
    names = {}
    for i,r in enumerate(slots):
        r['role'] = names.setdefault(r['symbol'],i)
        assert r['addend']==(2 if i in (12,39) else -4), (i,r)
    assert len(names)==37 and slots[69]['symbol']=='_Unwind_Resume'
    for i,lit in LITERALS.items():
        assert read(mem,relative(mem,start+slots[i]['offset']),len(lit))==lit
    for i,line,col in ((52,570,9),(54,570,9),(56,1445,17),(58,1434,17)):
        loc = relative(mem,start+slots[i]['offset'])
        assert read(mem,loc+16,8)==struct.pack('<II',line,col)
    jumps, = labels(out,slots[8]['symbol'],sym.name)
    j = relative(mem,start+slots[8]['offset'])
    assert tuple(j+x-start for x in struct.unpack('<33i',read(mem,j,132)))==jumps
    lookup = {s.removeprefix('.text.'):i for s,i in names.items() if s.startswith(('_R','_ZN','.text.'))}
    helpers = {lookup[s]:(b,rs) for s,b,rs in objects(out,[s.encode() for s in lookup])}
    assert set(helpers)==set(lookup.values()) and len(helpers)==22
    return mem,info,sym.name,body,slots,helpers,jumps,second,rs


def find_table(data, a, jumps):
    ro = ELFFile(io.BytesIO(data)).get_section_by_name('.rodata')
    base = ro['sh_addr']
    assert base%4==0
    words = memoryview(ro.data()).cast('i')
    return one(base+4*i for i,x in enumerate(words) if i+33<=len(words) and
               base+4*i+x==a+jumps[0] and
               tuple(base+4*i+y-a for y in words[i:i+33])==jumps)


def predict(data, fdes, helpers, jumps, a):
    caller, length = CALLS[a]
    cs = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    cs.detail = True
    rel = refs(data)

    def size(q):
        return fdes[q]['end']-q if q in fdes else 0

    def edges(q):
        assert q not in CALLS
        for i in cs.disasm(read(data,q,size(q)),q):
            if 'rip' in i.op_str:
                yield i.address+i.size+i.disp
            elif i.mnemonic=='call' and i.operands[0].type==capstone.CS_OP_IMM:
                yield i.operands[0].imm

    assert all(read(data,x,N)==bytes(N) for x in CALLS)
    call, = [i.address for i in cs.disasm(read(data,caller,length),caller)
             if i.mnemonic=='call' and i.operands[0].type==capstone.CS_OP_IMM and i.operands[0].imm==a]
    parent = set(edges(caller))
    assert size(caller)==length
    opts = {k:set(hits(data,fdes,*fn)) for k,fn in helpers.items()}
    dest = {6:one(x for x in parent if size(x)==102)}
    for k in (9,13,18,43,45):
        dest[k] = one(parent & opts[k])
    dest[2] = one(x for x in fdes if size(x)==1592 and dest[6] in set(edges(x)))
    any_edges = set(edges(dest[2]))
    for k in (7,19,22,26,34):
        dest[k] = one(any_edges & opts[k])
    dest[30] = one(x for x in any_edges if size(x)==71)
    dest[66] = one(x for x in opts[66] if dest[22] in set(edges(x)))
    drops = sorted(x for x in opts[27] if dest[22] in set(edges(x)))
    dest[27] = one(set(drops)-any_edges)
    dest[17] = one(x for x in opts[17] if x+112==dest[6])
    for k in (25,53,57,72):
        dest[k] = one(x for x in any_edges if rel.get(x) in opts[k])
    dest[10] = one(x for x in any_edges if size(rel.get(x))==619)
    dest[20] = one(x for x in set(edges(dest[66])) if x in rel)
    dest[69] = one(x for x in parent & any_edges if read(data,x,2)==b'\xff\x25')
    number = set(edges(dest[17]))
    assert dest[25] in number
    dest[24] = one(number-{dest[25]})
    assert read(data,dest[24],32)==struct.pack('<4Q',0,0,1,0)
    fmt = rel[dest[24]+24]
    desc = b'struct variant VaultRelationship::Parent'
    assert read(data,one(edges(fmt)),len(desc))==desc

    def location(pool,n,line,col,suffix):
        return one(x for x in pool if x in rel and read(data,x+8,16)==struct.pack('<QII',n,line,col)
                   and read(data,rel[x],n).endswith(suffix))
    dest[52] = location(parent,60,570,9,b'serde_json/src/read.rs')
    dest[54] = location(any_edges,60,570,9,b'serde_json/src/read.rs')
    dest[56] = location(any_edges,58,1445,17,b'serde_json/src/de.rs')
    dest[58] = location(any_edges,58,1434,17,b'serde_json/src/de.rs')
    dest[8] = find_table(data,a,jumps)
    buffered = one(x for x in parent if size(x)==199)
    for k in (0,1,4):
        dest[k] = one(x for x in edges(buffered) if read(data,x,len(LITERALS[k]))==LITERALS[k])
    for k in (44,49):
        dest[k] = one(x for x in parent if read(data,x,len(LITERALS[k]))==LITERALS[k])
    ro = ELFFile(io.BytesIO(data)).get_section_by_name('.rodata')
    copies = [ro['sh_addr']+m.start() for m in re.finditer(LITERALS[11],ro.data())]
    text = ELFFile(io.BytesIO(data)).get_section_by_name('.text')
    raw = text.data()
    # RIP-relative ModRM form (mod=00, r/m=101). A byte census only.
    refs_by_copy = {x:[] for x in copies}
    for m in re.finditer(rb'[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]',raw[:-4]):
        i = m.end()
        pc = text['sh_addr']+i
        x = pc+4+struct.unpack_from('<i',raw,i)[0]
        if x in refs_by_copy:
            refs_by_copy[x].append(pc)
    unreferenced = [x for x in copies if not refs_by_copy[x]]
    assert len(unreferenced)==2 and len(copies)==12
    dest[11] = min(unreferenced,key=lambda x:abs(x-dest[0]))
    dest[42] = min(copies,key=lambda x:abs(x-dest[0]))
    pretty = one(x for x in fdes if size(x)==607 and abs(x-a)<0x8000 and dest[42] in set(edges(x)))
    assert dest[11]!=dest[42]
    # Filter sequence specializations by shared callees and remaining E8 callers.
    seq = {x for x in fdes if size(x) in (1304,1351) and
           {dest[k] for k in (6,18,26,34)} <= set(edges(x))}
    calls = {x:[] for x in sorted(seq)}
    for m in re.finditer(b'\xe8',raw[:-4]):
        i = m.start()
        pc = text['sh_addr']+i
        x = pc+5+struct.unpack_from('<i',raw,i+1)[0]
        if x in calls:
            calls[x].append(pc)
    dest[35] = one(x for x in seq if not calls[x])
    got = {k:rel[dest[k]] for k in (10,20,25,53,57,72)}
    gaps = {k:(len(helpers[k][0]),size(got.get(k,dest[k]))) for k in opts if
            got.get(k,dest[k]) not in opts[k]}
    assert set(gaps)==({2,6,10,30} if dest[35] in opts[35] else {2,6,10,30,35})
    print(hex(a),'sequence',hex(dest[35]),'other E8 counts',list(map(len,calls.values())),
          'table',hex(dest[8]),'helper gaps',sorted(gaps.items()))
    return dest,dict(call=call,buffered=buffered,sequence_refs=calls,formatter=fmt,
                     literal_refs=refs_by_copy,pretty=pretty,error_drops=drops,
                     helper_gaps=gaps,hits={k:len(z) for k,z in opts.items()},got=got)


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
    # ULEB 184 from offset 4. Include two following zero bytes separately.
    lsda = read(mem,src['lsda'],190)
    assert lsda[:7] == bytes.fromhex('ff9bb80101b201')
    assert lsda[7+178:] == bytes.fromhex('7f00000000')
    assert lsda == read(target,dst['lsda'],len(lsda))
    # Decode all four ULEBs per call-site record, including the final
    # uncovered tail. Offsets and landing pads must stay inside this FDE.
    from elftools.common.construct_utils import ULEB128
    stream = io.BytesIO(lsda[7:185])
    value = ULEB128('')
    sites = []
    last = 0
    while stream.tell()<178:
        a,n,pad,action = [value.parse_stream(stream) for _ in range(4)]
        assert last<=a<a+n<=N and pad<N and action in (0,1)
        sites.append((a,n,pad,action))
        last = a+n
    assert last==N and stream.tell()==178
    print('LSDA call sites',len(sites),'last end',last)
    return dict(cie=cie.hex(),fde=fde.hex(),lsda=lsda.hex())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('dirs',type=Path,nargs=2)
    ap.add_argument('--register',action='store_true')
    ap.add_argument('--write',action='store_true')
    args = ap.parse_args()
    assert len({x.resolve() for x in args.dirs})==2
    result = build(args.dirs[0])
    assert result==build(args.dirs[1])
    mem,src,name,body,slots,helpers,jumps,second,other_slots = result
    print(v.TARGET_SHA256,'equal ELF builds',v.sha(mem),'object body',v.sha(body))
    data = v.load_target()
    fdes = extents(data)
    text = ELFFile(io.BytesIO(data)).get_section_by_name('.text')
    blank = bytearray(data)
    for a in CALLS:
        assert fdes[a]['end']==a+N and fdes[a]['section']=='.text'
        pos = a-text['sh_addr']+text['sh_offset']
        blank[pos:pos+N] = bytes(N)
    predictions = {a:predict(bytes(blank),fdes,helpers,jumps,a) for a in CALLS}
    del blank
    assert sorted(hits(data,fdes,body,slots))==sorted(CALLS)
    assert not hits(data,fdes,second,other_slots)
    print('other equal-size seed',v.sha(second),'no masked hits')
    existing = reg.load()['windows']
    records, windows, packed = [], [], b''
    for a,(caller,_) in CALLS.items():
        dest,proof = predictions[a]
        assert set(dest)=={r['role'] for r in slots}
        code = place(body,slots,a,dest)
        raw = read(data,a,N)
        assert code==raw and hits(data,fdes,code,[])==[a]
        for k in dest:
            assert place(body,slots,a,{**dest,k:dest[k]+1})!=raw
        for k,candidates in ((11,proof['literal_refs']),(42,proof['literal_refs']),
                             (35,proof['sequence_refs']),(27,proof['error_drops'])):
            for x in candidates:
                if x!=dest[k]:
                    assert place(body,slots,a,{**dest,k:x})!=raw
        print('other literals, sequences and drops rejected')
        table = read(data,dest[8],132)
        rebuilt = struct.pack('<33i',*(a+x-dest[8] for x in jumps))
        assert table==rebuilt
        for i in range(33):
            assert table!=struct.pack('<33i',*(a+x-dest[8]+int(j==i) for j,x in enumerate(jumps)))
        other = one(set(CALLS)-{a})
        assert place(body,slots,a,predictions[other][0])!=raw and read(data,other,N)!=code
        for wrong in (read(data,a+1,N),raw[:-1],bytes([raw[0]^1])+raw[1:]):
            assert not masked(body,slots,wrong)
        personality = relative(data,fdes[caller]['cie']+19)-4
        assert refs(data)[personality]==0x5cad7b0
        saved = unwind(mem,src,data,fdes[a],personality)
        before = sum(x==y for x,y in zip(body,raw))
        print(hex(proof['call']),'->',hex(a),hex(a+N),before,'->',N,'slots',len(slots),
              'roles',len(dest),'table labels',jumps,
              'shift, short, flip, other copy, wrong labels and destinations rejected')
        records.append(dict(start=a,end=a+N,caller=caller,placed_sha256=v.sha(code),destinations=dest,
                            proof=proof,table=table.hex(),raw_before=before,raw_after=N,
                            target_frame=fdes[a],unwind=saved))
        source = dict(path=PACKET+'/placed.bin',encoding='binary',offset=len(packed),length=N,body_sha256=v.sha(code))
        old, = [w for w in existing if w['target']=='node115' and w['start']<a+N and w['end']>a]
        if old.get('placement_evidence')==PACKET+'/records.json':
            old = old['prior_candidate']
        assert old['id']==f'node115-i3925-p01-{a:x}' and old['component']=='vaults'
        assert old['start']==a and old['end']==a+N and old['target_body_sha256']==v.sha(code)
        prior = old['source']
        offset = prior.get('offset',0)
        assert prior['body_sha256']==v.sha(body) and Path(prior['path']).read_bytes()[offset:offset+N]==body
        row = dict(old,prior_candidate=old,source=source,placement_evidence=PACKET+'/records.json',
                   boundary_basis=f'Full .text FDE and Rust STT_FUNC, call from {hex(caller)}, unique placed hit and unwind replay')
        del row['relocations']
        windows.append(row)
        packed += code
    doc = dict(target_sha256=v.TARGET_SHA256,symbol=name,object_sha256=v.sha(body),source_frame=src,jump_labels=jumps,slots=slots,
               helper_sizes={k:len(b) for k,(b,rs) in helpers.items()},records=records)
    files = {'placed.bin':packed,'object.bin':body,'records.json':(json.dumps(doc,sort_keys=True,indent=1)+'\n').encode()}
    for path,b in files.items():
        if args.write:
            (HERE/path).write_bytes(b)
        assert (HERE/path).read_bytes()==b
    if args.register:
        reg.replace_windows(windows,
                           evidence={PACKET+'/'+k:v.sha(files[k]) for k in ('placed.bin','records.json')})


if __name__=='__main__':
    main()

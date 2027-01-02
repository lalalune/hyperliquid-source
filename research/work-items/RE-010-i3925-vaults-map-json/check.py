"""Rebuild and place two node #115 VaultRelationship JSON map visitors."""
import argparse
import io
import json
import runpy
import struct
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

PACKET = 'research/work-items/RE-010-i3925-vaults-map-json'
HERE = Path(__file__).resolve().parent
mod = runpy.run_path('research/work-items/RE-010-i3925-vaults-visitors/check.py')
v, reg, extents, frame, read, relative, one, hits, masked, place, refs, objects = (
    mod[k] for k in 'v reg extents frame read relative one hits masked place refs objects'.split())
N = 2816
CALLS = {0x2863220:(0x1ed3f10,1025), 0x4443c50:(0x40737f0,1106)}
LITERALS = {i:mod['LITERALS'][key] for i,key in
            [(0,'type'),(2,'data'),(5,'VaultRelationship'),(35,'missing'),(45,'duplicate')]}


def labels(out, section, symbol):
    for file in sorted((out/'release/deps').glob('alt_state_decode_bin-*.rcgu.o')):
        raw = file.read_bytes()
        if section.encode() not in raw:
            continue
        elf = ELFFile(io.BytesIO(raw))
        rs = elf.get_section_by_name('.rela'+section)
        if not rs:
            continue
        assert elf.get_section_by_name(section).data()==bytes(16)
        offsets = []
        for r in rs.iter_relocations():
            s = elf.get_section_by_name('.symtab').get_symbol(r['r_info_sym'])
            assert r['r_info_type']==2 and r['r_offset']==4*len(offsets)
            assert elf.get_section(s['st_shndx']).name=='.text.'+symbol and s['st_value']==0
            offsets.append(r['r_addend']-r['r_offset'])
        assert len(offsets)==4 and all(0<=x<N for x in offsets)
        yield tuple(offsets)


def build(out):
    mem = (out/'release/alt_state_decode_bin').read_bytes()
    tab = ELFFile(io.BytesIO(mem)).get_section_by_name('.symtab')
    sym, = [s for s in tab.iter_symbols() if s['st_size']==N and
            'VaultRelationship' in s.name and 'visit_map' in s.name]
    start = sym['st_value']
    info = extents(mem)[start]
    (_,body,slots), = objects(out,[sym.name.encode()])
    assert info['end']==start+N and len(slots)==71 and masked(body,slots,read(mem,start,N))
    names = {}
    for i,r in enumerate(slots):
        assert r['addend']==-4
        r['role'] = names.setdefault(r['symbol'],i)
    assert len(names)==25 and slots[69]['symbol']=='_Unwind_Resume'
    for i,lit in LITERALS.items():
        assert read(mem,relative(mem,start+slots[i]['offset']),len(lit))==lit
    mod['variant_array'](mem,refs(mem),relative(mem,start+slots[6]['offset']))
    jumps, = labels(out,slots[30]['symbol'],sym.name)
    j = relative(mem,start+slots[30]['offset'])
    assert tuple(j+x-start for x in struct.unpack('<4i',read(mem,j,16)))==jumps
    lookup = {s.removeprefix('.text.'):i for s,i in names.items() if s.startswith(('_R','.text.'))}
    helpers = {lookup[s]:(b,rs) for s,b,rs in objects(out,[s.encode() for s in lookup])}
    assert set(helpers)==set(lookup.values())=={1,3,4,7,8,9,19,23,29,32,34,36,38,42,56,70}
    return mem,info,sym.name,body,slots,helpers,jumps


def find_table(data, a, jumps):
    ro = ELFFile(io.BytesIO(data)).get_section_by_name('.rodata')
    base = ro['sh_addr']
    assert base%4==0
    words = memoryview(ro.data()).cast('i')
    return one(base+4*i for i,x in enumerate(words) if i+4<=len(words) and
               base+4*i+x==a+jumps[0] and
               tuple(base+4*i+y-a for y in words[i:i+4])==jumps)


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
    seq = one(x for x in parent if size(x)==226)
    se = set(edges(seq))
    opts = {k:set(hits(data,fdes,*fn)) for k,fn in helpers.items()}
    dest = {19:one(x for x in se if size(x)==3391)}
    seed = set(edges(dest[19]))
    for k in (1,4,34,36,38):
        dest[k] = one(seed & opts[k])
    dest[7] = one(x for x in parent & seed if size(x)==102)
    dest[23] = one(x for x in opts[23] if dest[7] in set(edges(x)))
    dest[32] = one(x for x in opts[32] if dest[1] in set(edges(x)))
    dest[3] = one(set(edges(dest[32])) & opts[3])
    dest[8] = one(x for x in opts[8] if dest[7] in set(edges(x)) and
                  any(y in se and size(y)==378 for y in edges(x)))
    # Content's sequence and map visitors both recurse into the same reader.
    recursive = {}
    for x in fdes:
        if size(x) not in (1676,1767):
            continue
        es = set(edges(x))
        if dest[7] not in es or not any(size(y)==256 for y in parent & es):
            continue
        back = {size(y):y for y in es if size(y) in (538,1079) and x in set(edges(y))}
        if len(back)==2:
            recursive[x] = back
    dest[9] = one(recursive)
    dest[5] = one(x for x in seed if read(data,x,17)==LITERALS[5])
    dest[29] = one(x for x in opts[29] if dest[5] in set(edges(x)))
    sibling = one(x for x in mod['MAP'] if dest[5] in set(edges(x)))
    rmp = set(edges(sibling))
    for k,lit in LITERALS.items():
        dest[k] = one(x for x in rmp if read(data,x,len(lit))==lit)
    dest[6] = one(x for x in rmp if rel.get(x)==dest[5]+17)
    variants = mod['variant_array'](data,rel,dest[6])
    dest[42] = one(rmp & opts[42])
    dest[30] = find_table(data,a,jumps)
    dest[55] = one(x for x in parent & seed if x in rel and
                   read(data,x+8,16)==struct.pack('<QII',60,570,9))
    dest[69] = one(x for x in parent & seed if read(data,x,2)==b'\xff\x25')
    for k in (56,70):
        dest[k] = one(x for x in parent & seed if rel.get(x) in opts[k])
    gaps = {k:(len(helpers[k][0]),size(dest[k])) for k in opts if
            (rel[dest[k]] if k in (56,70) else dest[k]) not in opts[k]}
    assert set(gaps)==({7,19} if length==1025 else {7,9,19})
    print(hex(a),'sequence',hex(seq),'sibling',hex(sibling),'table',hex(dest[30]),'helper gaps',sorted(gaps.items()))
    return dest,dict(call=call,sequence=seq,sibling=sibling,recursive=recursive,variants=variants,
                     helper_gaps=gaps,hits={k:len(z) for k,z in opts.items()},
                     got={k:rel[dest[k]] for k in (56,70)})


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
    # ULEB 148 from offset 4. Include four following zero bytes separately.
    lsda = read(mem,src['lsda'],156)
    assert lsda[:7] == bytes.fromhex('ff9b9401018c01')
    assert lsda[7+140:] == bytes.fromhex('7f0000000000000000')
    assert lsda == read(target,dst['lsda'],len(lsda))
    # Decode all four ULEBs per call-site record, including the final
    # uncovered tail. Offsets and landing pads must stay inside this FDE.
    from elftools.common.construct_utils import ULEB128
    stream = io.BytesIO(lsda[7:147])
    value = ULEB128('')
    sites = []
    last = 0
    while stream.tell()<140:
        a,n,pad,action = [value.parse_stream(stream) for _ in range(4)]
        assert last<=a<a+n<=N and pad<N and action in (0,1)
        sites.append((a,n,pad,action))
        last = a+n
    assert last==N and stream.tell()==140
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
    mem,src,name,body,slots,helpers,jumps = result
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
        table = read(data,dest[30],16)
        rebuilt = struct.pack('<4i',*(a+x-dest[30] for x in jumps))
        assert table==rebuilt
        for i in range(4):
            assert table!=struct.pack('<4i',*(a+x-dest[30]+int(j==i) for j,x in enumerate(jumps)))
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
        assert old['id']==f'node115-state-json-readers-{a:x}' and old['component']=='vaults'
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

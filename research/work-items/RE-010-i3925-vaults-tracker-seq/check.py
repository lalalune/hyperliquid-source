"""Static reconstruction of the #115 SubAccountTracker sequence visitor."""
import argparse
import io
import json
import re
import runpy
import struct
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

PACKET = 'research/work-items/RE-010-i3925-vaults-tracker-seq'
HERE = Path(__file__).resolve().parent
mod = runpy.run_path('research/work-items/RE-010-i3925-vaults-visitors/check.py')
v, reg, extents, frame, read, relative, one, hits, masked, place, refs, objects = (
    mod[k] for k in 'v reg extents frame read relative one hits masked place refs objects'.split())
A, N, CALLER = 0x2f96470, 882, 0x318db60


def build(out):
    mem = (out/'release/alt_state_decode_bin').read_bytes()
    tab = ELFFile(io.BytesIO(mem)).get_section_by_name('.symtab')
    sym, = [s for s in tab.iter_symbols() if s['st_size']==N and
            'SubAccountTracker' in s.name and 'visit_seq' in s.name]
    start = sym['st_value']
    info = extents(mem)[start]
    (_,body,slots), = objects(out,[sym.name.encode()])
    assert info['end']==start+N and len(slots)==23 and masked(body,slots,read(mem,start,N))
    names = {}
    for i,r in enumerate(slots):
        assert r['addend']==-4
        r['role'] = names.setdefault(r['symbol'],i)
    assert slots[8]['symbol']=='_rjem_sdallocx' and slots[19]['symbol']=='_Unwind_Resume'
    assert 'SubAccount' in slots[3]['symbol'] and 'SubAccount' not in slots[4]['symbol']
    lookup = {s.removeprefix('.text.'):i for s,i in names.items() if s.startswith(('_R','.text.'))}
    helpers = {lookup[s]:(b,rs) for s,b,rs in objects(out,[s.encode() for s in lookup])}
    assert set(helpers)==set(lookup.values())=={2,3,4,12,18,20,22}
    return mem,info,sym.name,body,slots,helpers


def predict(data, fdes, helpers):
    cs = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    cs.detail = True
    rel = refs(data)

    def size(a):
        return fdes[a]['end']-a if a in fdes else 0

    def edges(a):
        assert a!=A
        for i in cs.disasm(read(data,a,size(a)),a):
            if 'rip' in i.op_str:
                yield i.address+i.size+i.disp
            elif i.mnemonic=='call' and i.operands[0].type==capstone.CS_OP_IMM:
                yield i.operands[0].imm

    def location(x,n,line,col):
        return x in rel and read(data,x+8,16)==struct.pack('<QII',n,line,col)

    parent = set(edges(CALLER))
    assert A in parent and size(CALLER)==8461
    assert read(data,A,N)==bytes(N)
    opts = {k:hits(data,fdes,*fn) for k,fn in helpers.items()}
    dest = {}
    for k in (2,18,20):
        dest[k] = one(parent.intersection(opts[k]))
    for k in (12,22):
        dest[k] = one(x for x in parent if rel.get(x) in opts[k])
    dest[0] = one(x for x in parent if x in rel and read(data,rel[x],40)==b'struct SubAccountTracker with 2 elements')
    dest[1] = one(x for x in parent if read(data,x,24)==struct.pack('<QQQ',0,16,8))
    dest[19] = one(x for x in parent if read(data,x,2)==b'\xff\x25')
    cleanup = set(edges(dest[20]))
    assert dest[18] in cleanup
    dest[8] = one(parent & cleanup & set(edges(dest[18])))
    assert size(rel[dest[8]])
    for k,line,col in ((15,2489,9),(16,169,43)):
        dest[k] = one(x for x in cleanup if location(x,69,line,col))
        assert read(data,rel[dest[k]],69).endswith(b'hashbrown-0.15.2/src/raw/mod.rs')
    section = ELFFile(io.BytesIO(data)).get_section_by_name('.data.rel.ro')
    start = section['sh_addr']
    locs = sorted(x for x in rel if start<=x<=start+section.data_size-24 and location(x,64,1096,17) and
                  read(data,rel[x],64).endswith(b'serde_core/src/de/value.rs'))
    assert len(locs)==6
    dest[11] = min(locs,key=lambda x:abs(dest[15]-x))
    pairs = [x for x in parent if size(x)==2433]
    assert len(pairs)==2 and opts[3]==opts[4]
    text = ELFFile(io.BytesIO(data)).get_section_by_name('.text')
    raw = text.data()
    called = {text['sh_addr']+m.start()+5+struct.unpack_from('<i',raw,m.start()+1)[0]
              for m in re.finditer(b'\xe8',raw) if m.start()+5<=len(raw)}
    tables = {}
    for pair in pairs:
        es = set(edges(pair))
        k = 3 if dest[20] in es else 4
        table = one(next(edges(x)) for x in es if size(x) in (122,132))
        assert read(data,table,24)==struct.pack('<QQQ',0,0,1)
        tables[k] = (pair,table,rel[table+24])
        candidates = [x for x in opts[k] if next(edges(x))==table]
        print('table',hex(table),'candidates',[(hex(x),x in called) for x in candidates])
        dest[k] = one(x for x in candidates if x not in called)
    assert tables[3][2]==tables[4][2] and tables[3][1]!=tables[4][1]
    print('two SeqMap tables',[(hex(p),hex(t),hex(m)) for p,t,m in sorted(tables.values())])
    print('value.rs locations',list(map(hex,locs)),'nearest',hex(dest[11]))
    return dest,dict(tables=tables,locations=locs,expected_method=rel[dest[1]+24],
                     hits={k:len(z) for k,z in opts.items()},got={k:rel[dest[k]] for k in (8,12,22)})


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
    # ULEB 49 from offset 3. Include four following zero bytes separately.
    lsda = read(mem,src['lsda'],56)
    assert lsda[:5] == bytes.fromhex('ff9b31012d')
    assert lsda[5+45:] == bytes.fromhex('7f0000000000')
    assert lsda == read(target,dst['lsda'],len(lsda))
    # Decode all four ULEBs per call-site record, including the final
    # uncovered tail. Offsets and landing pads must stay inside this FDE.
    from elftools.common.construct_utils import ULEB128
    stream = io.BytesIO(lsda[5:50])
    value = ULEB128('')
    sites = []
    last = 0
    while stream.tell()<45:
        a,n,pad,action = [value.parse_stream(stream) for _ in range(4)]
        assert last<=a<a+n<=N and pad<N and action in (0,1)
        sites.append((a,n,pad,action))
        last = a+n
    assert last==N and stream.tell()==45
    print('LSDA call sites',len(sites),'last end',last)
    return dict(cie=cie.hex(),fde=fde.hex(),lsda=lsda.hex())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('dirs',type=Path,nargs=3)
    ap.add_argument('--register',action='store_true')
    ap.add_argument('--write',action='store_true')
    args = ap.parse_args()
    assert len({x.resolve() for x in args.dirs})==3
    result = build(args.dirs[0])
    assert result==build(args.dirs[1])
    mem,src,name,body,slots,helpers = result
    ctrl,_,_,bad,badslots,_ = build(args.dirs[2])
    data = v.load_target()
    fdes = extents(data)
    raw = read(data,A,N)
    print(v.TARGET_SHA256,'equal builds',v.sha(mem),'control',v.sha(ctrl))
    assert fdes[A]['end']==A+N and hits(data,fdes,body,slots)==[A]
    diff = [j for j in range(N) if j not in v.mask_of(badslots) and bad[j]!=raw[j]]
    assert len(diff)==83 and not hits(data,fdes,bad,badslots)
    print('control non-relocation differences',len(diff),'from',diff[0],'through',diff[-1])
    for a in (0x1811450,0x47e8c70):
        assert fdes[a]['end']==a+903 and not masked(body,slots,read(data,a,903))
    text = ELFFile(io.BytesIO(data)).get_section_by_name('.text')
    pos = A-text['sh_addr']+text['sh_offset']
    blank = bytearray(data)
    blank[pos:pos+N] = bytes(N)
    dest,proof = predict(bytes(blank),fdes,helpers)
    assert set(dest)=={r['role'] for r in slots}
    code = place(body,slots,A,dest)
    assert code==raw and hits(data,fdes,code,[])==[A]
    for k in dest:
        assert place(body,slots,A,{**dest,k:dest[k]+1})!=raw
    swap = place(body,slots,A,{**dest,3:dest[4],4:dest[3]})
    delta = [j for j in range(N) if swap[j]!=raw[j]]
    assert delta
    for x in proof['locations']:
        assert (place(body,slots,A,{**dest,11:x})==raw)==(x==dest[11])
    for wrong in (read(data,A+1,N),raw[:-1],bytes([raw[0]^1])+raw[1:]):
        assert not masked(body,slots,wrong)
    personality = relative(data,fdes[CALLER]['cie']+19)-4
    assert refs(data)[personality]==0x5cad7b0
    saved = unwind(mem,src,data,fdes[A],personality)
    before = sum(x==y for x,y in zip(body,raw))
    print(hex(A),hex(A+N),before,'->',N,'slots',len(slots),'roles',len(dest),
          'swapped map differences',delta,'shift, short, flip, wrong locations and destinations rejected')
    doc = dict(target_sha256=v.TARGET_SHA256,start=A,end=A+N,caller=CALLER,symbol=name,
               object_sha256=v.sha(body),placed_sha256=v.sha(code),slots=slots,destinations=dest,
               proof=proof,control_differences=diff,swapped=delta,raw_before=before,
               raw_after=N,target_frame=fdes[A],unwind=saved)
    files = {'placed.bin':code,'object.bin':body,'control.bin':bad,
             'records.json':(json.dumps(doc,sort_keys=True,indent=1)+'\n').encode()}
    for path,b in files.items():
        if args.write:
            (HERE/path).write_bytes(b)
        assert (HERE/path).read_bytes()==b
    old, = [w for w in reg.load()['windows'] if w['target']=='node115' and w['start']<A+N and w['end']>A]
    if old['evidence']==PACKET+'/records.json':
        old = old['prior_candidate']
    assert old['id']=='serde-family-b-2f96470' and old['component']=='vaults'
    assert old['start']==A and old['end']==A+N and old['target_body_sha256']==v.sha(code)
    source = old['source']
    off = source['offset']
    assert source['body_sha256']==v.sha(body) and Path(source['path']).read_bytes()[off:off+N]==body
    print('same object as',old['id'],v.sha(body))
    if args.register:
        row = dict(old,prior_candidate=old,evidence=PACKET+'/records.json',
                   source=dict(path=PACKET+'/placed.bin',encoding='binary',offset=0,length=N,body_sha256=v.sha(code)),
                   boundary_basis='Complete node #115 FDE and rebuilt STT_FUNC, unique placed hit and unwind replay, caller 0x318db60')
        del row['relocations']
        reg.replace_windows([row],evidence={PACKET+'/'+k:v.sha(files[k]) for k in ('placed.bin','records.json')})


if __name__=='__main__':
    main()

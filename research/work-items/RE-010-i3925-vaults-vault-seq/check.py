"""Static reconstruction of the #115 Vault sequence visitor."""
import argparse
import io
import json
import re
import runpy
import struct
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

PACKET = 'research/work-items/RE-010-i3925-vaults-vault-seq'
HERE = Path(__file__).resolve().parent
mod = runpy.run_path('research/work-items/RE-010-i3925-vaults-visitors/check.py')
v, reg, extents, frame, read, relative, one, hits, masked, place, refs = (
    mod[k] for k in 'v reg extents frame read relative one hits masked place refs'.split())
N = 2584
CALLS = {0x17fc1c0:(0x1aec430,15730), 0x2f80510:(0x3112830,15139), 0x47d33a0:(0x498ca00,15730)}


def objects(out, wanted):
    for path in sorted((out/'release/deps').glob('family_b_bin-*.rcgu.o')):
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


def build(out):
    mem = (out/'release/family_b_bin').read_bytes()
    tab = ELFFile(io.BytesIO(mem)).get_section_by_name('.symtab')
    sym, = [s for s in tab.iter_symbols() if s['st_size']==N and
            '5VaultN' in s.name and 'visit_seq' in s.name]
    start = sym['st_value']
    info = extents(mem)[start]
    (_,body,slots), = objects(out,[sym.name.encode()])
    assert info['end']==start+N and len(slots)==59 and masked(body,slots,read(mem,start,N))
    names = {}
    for i,r in enumerate(slots):
        assert r['addend']==-4
        r['role'] = names.setdefault(r['symbol'],i)
    lookup = {s.removeprefix('.text.'):i for s,i in names.items() if s.startswith(('_R','.text.'))}
    helpers = {lookup[s]:(b,rs) for s,b,rs in objects(out,[s.encode() for s in lookup])}
    assert len(helpers)==len(lookup)==14
    assert slots[12]['symbol']=='_rjem_sdallocx' and slots[58]['symbol']=='_Unwind_Resume'
    assert 'VaultUserState' in slots[8]['symbol'] and 'VaultStatus' in slots[35]['symbol']
    assert len(v.mask_of(slots))==236
    unresolved = sorted(s.name for s in tab.iter_symbols() if s['st_shndx']=='SHN_UNDEF' and s.name.startswith('_rjem_'))
    assert unresolved==['_rjem_'+x for x in ('calloc','malloc','mallocx','rallocx','realloc','sdallocx')]
    return mem,info,sym.name,body,slots,helpers


def predict(data, fdes, helpers, a):
    caller, length = CALLS[a]
    cs = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    cs.detail = True
    rel = refs(data)

    def size(a):
        return fdes[a]['end']-a if a in fdes else 0

    def edges(a):
        assert a not in CALLS
        for i in cs.disasm(read(data,a,size(a)),a):
            if 'rip' in i.op_str:
                yield i.address+i.size+i.disp
            elif i.mnemonic=='call' and i.operands[0].type==capstone.CS_OP_IMM:
                yield i.operands[0].imm

    def location(x,n,line,col):
        return x in rel and read(data,x+8,16)==struct.pack('<QII',n,line,col)

    call, = [i.address for i in cs.disasm(read(data,caller,length),caller)
             if i.mnemonic=='call' and i.operands[0].type==capstone.CS_OP_IMM and i.operands[0].imm==a]
    parent = set(edges(caller))
    assert a in parent and size(caller)==length
    assert all(read(data,x,N)==bytes(N) for x in CALLS)
    opts = {k:hits(data,fdes,*fn) for k,fn in helpers.items()}
    dest = {}
    dest[0] = one(x for x in parent if x in rel and read(data,rel[x],29)==b'struct Vault with 13 elements')
    dest[1] = one(x for x in parent if read(data,x,24)==struct.pack('<QQQ',0,16,8))
    dest[2] = one(parent.intersection(opts[2]))
    dest[58] = one(x for x in parent if read(data,x,2)==b'\xff\x25')
    for k in (33,55):
        dest[k] = one(x for x in parent if rel.get(x) in opts[k])
    error = one(x for x in edges(dest[2]) if size(x)==154 and x in parent)
    maps = set(edges(one(x for x in parent if size(x)==2073)))
    relationship = set(edges(one(x for x in parent if size(x)==2137)))
    dest[31] = one(x for x in parent & maps if size(x) in (43,171))
    dest[36] = one(parent.intersection(relationship,opts[36]))
    dest[12] = one(set(edges(dest[31])).intersection(parent))
    assert size(rel[dest[12]])>0
    table = one(next(edges(x)) for x in maps if size(x) in (116,126))
    rel_table = one(next(edges(x)) for x in relationship if size(x) in (116,126))

    def descriptor(t):
        if size(rel.get(t+24))!=25 or read(data,t,24)!=struct.pack('<QQQ',0,0,1):
            return
        method = rel[t+24]
        b = read(data,method,25)
        if b[:14]!=bytes.fromhex('488b3e488b4608488b4018488d35') or b[18]!=186 or b[-2:]!=b'\xff\xe0':
            return
        n = int.from_bytes(b[19:23],'little')
        if n<=64:
            return read(data,relative(data,method+14),n)

    counts = {}
    tables = {}
    options = {}
    for k,label in ((3,b'a string'),(5,b'tuple struct Time'),(6,b'tuple struct User'),
                    (8,b'a map or a sequence of tuples')):
        candidates = [q for q in opts[k] if error in edges(q) and descriptor(next(edges(q)))==label]
        options[k] = len(candidates)
        if k==8:
            candidates = [q for q in candidates if next(edges(q))==table]
        if len(candidates)>1:
            assert k==5 and len(candidates)==2
            text = ELFFile(io.BytesIO(data)).get_section_by_name('.text')
            raw = text.data()
            counts = dict.fromkeys(candidates,0)
            for m in re.finditer(b'\xe8',raw):
                i = m.start()
                if i+5<=len(raw):
                    q = text['sh_addr']+i+5+struct.unpack_from('<i',raw,i+1)[0]
                    if q in counts:
                        counts[q] += 1
            assert sorted(counts.values())==[1,39]
            print('Time E8 candidates',[(hex(x),n) for x,n in counts.items()])
            candidates = [max(counts,key=counts.get)]
        dest[k] = one(candidates)
        tables[k] = next(edges(dest[k]))

    # Only accept a location shared by byte visitors on both sides.
    neighbours = {}
    for q in sorted(fdes):
        if q not in CALLS and abs(q-a)<8192 and fdes[q]['section']=='.text':
            used = [x for x in edges(q) if location(x,64,1096,17)]
            if used:
                neighbours[q] = one(used)
    dest[32] = one(neighbours.values())
    assert min(neighbours)<a<max(neighbours)
    assert read(data,rel[dest[32]],64).endswith(b'serde_core/src/de/value.rs')
    for k in (23,25):
        dest[k] = one(x for x in opts[k] if dest[32] in edges(x))
    inline = []
    for q in fdes:
        if abs(q-dest[23])<65536 and q not in CALLS:
            if {error,dest[32],dest[33]}<=set(edges(q)):
                inline.append(q)
    for k,label in ((24,b'a boolean'),(27,b'adjacently tagged enum VaultRelationship'),(35,b'enum VaultSpotMode')):
        found = {}
        # When LLVM inlines the visitor, the table load is in next_element itself.
        for q in opts[k]+inline:
            es = set(edges(q))
            if not {dest[32],dest[33]}<=es:
                continue
            t = next(edges(q))
            if size(t) in (114,125):
                t = next(edges(t))
            elif error not in es:
                continue
            if descriptor(t)==label:
                found[q] = t
        dest[k] = one(found)
        tables[k] = found[dest[k]]
    assert tables[27]==rel_table
    matched = {k:dest[k] in opts[k] for k in helpers}
    proof = dict(call=call,time_counts=counts,inline_candidates=sorted(inline),options=options,neighbours=neighbours,
                 methods={k:(t,rel[t+24],descriptor(t).decode()) for k,t in tables.items()},
                 expected_method=rel[dest[1]+24],error=error,
                 helpers={k:(len(helpers[k][0]),size(rel.get(dest[k],dest[k])),matched[k] or
                             rel.get(dest[k]) in opts[k]) for k in helpers},
                 got={k:rel[dest[k]] for k in (12,33,55)})
    print(hex(a),'visitor candidates',options,'neighbours',len(neighbours),
          'helper gaps',{k:z[:2] for k,z in proof['helpers'].items() if not z[2]})
    return dest,proof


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
    # ULEB 97 from offset 3. Include four following zero bytes separately.
    lsda = read(mem,src['lsda'],104)
    assert lsda[:5] == bytes.fromhex('ff9b61015c')
    assert lsda[5+92:] == bytes.fromhex('7f000000000000')
    assert lsda == read(target,dst['lsda'],len(lsda))
    # Decode all four ULEBs per call-site record, including the final
    # uncovered tail. Offsets and landing pads must stay inside this FDE.
    from elftools.common.construct_utils import ULEB128
    stream = io.BytesIO(lsda[5:97])
    value = ULEB128('')
    sites = []
    last = 0
    while stream.tell()<92:
        a,n,pad,action = [value.parse_stream(stream) for _ in range(4)]
        assert last<=a<a+n<=N and pad<N and action in (0,1)
        sites.append((a,n,pad,action))
        last = a+n
    assert last==N and stream.tell()==92
    print('LSDA call sites',len(sites),'last end',last)
    return dict(cie=cie.hex(),fde=fde.hex(),lsda=lsda.hex(),sites=sites)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('dirs',type=Path,nargs=2)
    ap.add_argument('--register',action='store_true')
    ap.add_argument('--write',action='store_true')
    args = ap.parse_args()
    assert len({x.resolve() for x in args.dirs})==2
    result = build(args.dirs[0])
    assert result==build(args.dirs[1])
    mem,src,name,body,slots,helpers = result
    print(v.TARGET_SHA256,'equal static links',v.sha(mem),'object body',v.sha(body))
    data = v.load_target()
    fdes = extents(data)
    text = ELFFile(io.BytesIO(data)).get_section_by_name('.text')
    blank = bytearray(data)
    for a in CALLS:
        assert fdes[a]['end']==a+N and fdes[a]['section']=='.text'
        pos = a-text['sh_addr']+text['sh_offset']
        blank[pos:pos+N] = bytes(N)
    predictions = {a:predict(bytes(blank),fdes,helpers,a) for a in CALLS}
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
        swap = place(body,slots,a,{**dest,3:dest[6],6:dest[3]})
        delta = [j for j in range(N) if swap[j]!=raw[j]]
        assert delta
        for q in proof['time_counts']:
            assert (place(body,slots,a,{**dest,5:q})==raw)==(q==dest[5])
        for r in slots:
            flipped = bytearray(raw)
            flipped[r['offset']] ^= 1
            assert masked(body,slots,flipped) and code!=flipped
        for other in set(CALLS)-{a}:
            assert place(body,slots,a,predictions[other][0])!=raw and read(data,other,N)!=code
        for wrong in (read(data,a+1,N),raw[:-1],bytes([raw[0]^1])+raw[1:]):
            assert not masked(body,slots,wrong)
        personality = relative(data,fdes[caller]['cie']+19)-4
        assert refs(data)[personality]==0x5cad7b0
        saved = unwind(mem,src,data,fdes[a],personality)
        before = sum(x==y for x,y in zip(body,raw))
        print(hex(proof['call']),'->',hex(a),hex(a+N),before,'->',N,'slots',len(slots),
              'roles',len(dest),'swapped string/user differences',delta,
              'shift, short, flip, other copy, wrong destinations and 59 field mutations rejected')
        records.append(dict(start=a,end=a+N,caller=caller,placed_sha256=v.sha(code),destinations=dest,
                            proof=proof,swapped=delta,raw_before=before,raw_after=N,
                            target_frame=fdes[a],unwind=saved))
        source = dict(path=PACKET+'/placed.bin',encoding='binary',offset=len(packed),length=N,body_sha256=v.sha(code))
        old, = [w for w in existing if w['target']=='node115' and w['start']<a+N and w['end']>a]
        if old['evidence']==PACKET+'/records.json':
            old = old['prior_candidate']
        assert old['id']==f'serde-family-b-{a:x}' and old['component']=='vaults'
        assert old['start']==a and old['end']==a+N and old['target_body_sha256']==v.sha(code)
        prior = old['source']
        off = prior['offset']
        assert prior['body_sha256']==v.sha(body) and Path(prior['path']).read_bytes()[off:off+N]==body
        row = dict(old,prior_candidate=old,evidence=PACKET+'/records.json',source=source,
                   boundary_basis=f'Complete node #115 FDE and rebuilt STT_FUNC, unique placed hit and unwind replay, caller {hex(caller)}')
        del row['relocations']
        windows.append(row)
        packed += code
    doc = dict(target_sha256=v.TARGET_SHA256,symbol=name,object_sha256=v.sha(body),source_frame=src,slots=slots,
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

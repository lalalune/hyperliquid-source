"""Static comparison of #115 SubAccountTracker MessagePack readers."""
import argparse
import io
import json
import re
import runpy
import struct
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

PACKET = 'research/work-items/RE-010-i3925-vaults-tracker-rmp'
HERE = Path(__file__).resolve().parent
prior = runpy.run_path('research/work-items/RE-010-i3925-vaults-visitors/check.py')
v, reg, extents, frame, read, relative, one, hits, masked, place, BASE = (
    prior[k] for k in 'v reg extents frame read relative one hits masked place BASE'.split())
BASE = BASE.parent / 'RE-008-alt-exchange-book-records'
STARTS = (0x318db60, 0x4c0b3f0)
N = 8461
TITLE = b'struct SubAccountTracker with 2 elements'
KEYS = (b'user_to_sub_accounts', b'sub_account_to_master')
OFFSETS = (0,900,972)
LITERALS = {15:KEYS[0][:16],16:KEYS[0][16:] + bytes(12),20:KEYS[1][:16],
            21:KEYS[1][-16:],23:KEYS[0],42:KEYS[1],
            25:prior['LITERALS']['missing'],67:prior['LITERALS']['duplicate']}

def origin(pos):
    return max(x for x in OFFSETS if x<=pos)


def section(data, name):
    return ELFFile(io.BytesIO(data)).get_section_by_name(name)


def jump_bytes(start, table, labels):
    # Three relative jump tables share a single .rodata section.
    return struct.pack('<468i', *(start+x-table-origin(i*4)
                                for i, x in enumerate(labels)))


def build(out):
    mem = (out/'release/alt_state_decode_bin').read_bytes()
    sym, = [x for x in section(mem,'.symtab').iter_symbols()
            if x['st_size']==N and 'SubAccountTracker' in x.name]
    name = sym.name
    assert 'ReadRefReader' in name and 'any_inner' in name
    (_,body,slots), = prior['objects'](out,[name.encode()])
    start = sym['st_value']
    src = extents(mem)[start]
    assert src['end']-start == sym['st_size'] == N and masked(body, slots, read(mem, start, N))
    names = {}
    for i, r in enumerate(slots):
        r['role'] = names.setdefault(r['symbol'], i)
        assert r['addend'] == ({3:896,5:968}.get(i,-4))
    assert all(slots[i]['role']==1 for i in (1,3,5))
    labels = []
    for path in sorted((out/'release/deps').glob('alt_state_decode_bin-*.rcgu.o')):
        obj = path.read_bytes()
        if not obj.startswith(b'\x7fELF') or slots[1]['symbol'].encode() not in obj:
            continue
        elf = ELFFile(io.BytesIO(obj))
        sec = elf.get_section_by_name(slots[1]['symbol'])
        if sec is None:
            continue
        assert sec.data() == bytes(1872) and not labels
        tab = elf.get_section_by_name('.symtab')
        for r in elf.get_section_by_name('.rela'+sec.name).iter_relocations():
            pos = r['r_offset']
            s = tab.get_symbol(r['r_info_sym'])
            assert elf.get_section(s['st_shndx']).name == '.text.'+name
            assert r['r_info_type'] == 2 and pos == len(labels)*4
            labels.append(r['r_addend'] - (pos-origin(pos)))
    table = relative(mem, start+slots[1]['offset'])
    for i,off in zip((1,3,5),OFFSETS):
        assert relative(mem,start+slots[i]['offset'])==table+off
    assert read(mem, table, 1872) == jump_bytes(start, table, labels)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    assert set(labels) <= {i.address for i in cs.disasm(body, 0)}
    lookup = {s.removeprefix('.text.'):i for s,i in names.items() if s.startswith(('_R','.text.'))}
    functions = {}
    for s,b,rs in prior['objects'](out, [k.encode() for k in lookup]):
        assert functions.setdefault(lookup[s], (b,rs)) == (b,rs)
    assert functions.keys() == set(lookup.values())
    for i,lit in LITERALS.items():
        assert read(mem,relative(mem,start+slots[i]['offset']),len(lit)) == lit
    assert slots[94]['symbol']=='_Unwind_Resume' and slots[37]['symbol']=='memcpy'
    assert slots[35]['symbol']=='_rjem_sdallocx'
    assert 'SubAccount' in slots[8]['symbol'] and 'SubAccount' not in slots[7]['symbol']
    address = relative(mem,start+slots[27]['offset'])
    assert read(mem,prior['refs'](mem)[address],len(TITLE))==TITLE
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
            elif ins.mnemonic in ('call','jmp') and ins.operands[0].type == capstone.CS_OP_IMM:
                yield ins.operands[0].imm

    def literal(x, value):
        return x < 0x1000000 and read(data,x,len(value)) == value

    opts = {k:hits(data,fdes,*fn) for k,fn in functions.items()}
    text = section(data,'.text')
    raw, base = text.data(), text['sh_addr']
    called = {base+m.start()+5+struct.unpack_from('<i',raw,m.start()+1)[0]
              for m in re.finditer(b'\xe8',raw) if m.start()+5<=len(raw)}
    unused = {k:sorted(set(opts[k])-called) for k in (7,11,12,19,36,40,57)}
    assert opts[7]==opts[8] and [len(xs) for xs in unused.values()]==[4,2,2,2,2,2,2]
    # A third, shorter reader also names both keys and the struct.
    lower = 0x18c1e80
    low = set(edges(lower))
    assert size(lower)==8286 and any(x in rel and literal(rel[x],TITLE) for x in low)
    common = {k:one(x for x in low if literal(x,LITERALS[k]) and (k in (25,67) or x%16==0)) for k in (15,16,20,21,25,67)}
    for k in (2,6,13,62,74,100):
        common[k] = one(x for x in low if rel.get(x) in opts[k])
    assert common[6]==common[2]+8
    common[94] = one(x for x in low if read(data,x,2)==b'\xff\x25')
    common[35] = one(x for x in low if size(rel.get(x)) and x in set(edges(one(opts[34]))))
    common[37] = one(x for x in low if x in set(edges(one(low.intersection(opts[26])))))
    # Transfer just the instruction shape of lower-region drops. No bytes
    # from these witnesses enter the linked reader.
    def twins(n):
        t = one(x for x in low if size(x)==n)
        body = read(data,t,n)
        mask = [dict(offset=i.address+i.disp_offset) for i in cs.disasm(body,0) if 'rip' in i.op_str]
        return set(hits(data,fdes,body,mask))-{t}

    hashes, buckets = twins(156), twins(171)
    ro = section(data,'.rodata')
    raw, base = ro.data(), ro['sh_addr']
    results = []
    for idx,a in enumerate(STARTS):
        caller = one(x for x in fdes if size(x) in (62530,60709) and a in set(edges(x)))
        wrapper = one(x for x in fdes if size(x)==222 and a in set(edges(x)))
        ce = set(edges(caller))
        dest = dict(common)
        assert {dest[k] for k in (13,25,35,37,62,67,74,94,100)} <= ce
        for k in (9,24,26):
            dest[k] = one(ce.intersection(opts[k]))
        dest[17] = one(x for x in ce if size(x)==56)
        dest[58] = one(x for x in ce if size(x) in (546,547))
        de = set(edges(dest[58]))
        dest[95] = one(x for x in de if size(x) in (228,229))
        dest[114] = one(x for x in de if size(x)==180)
        dest[0] = one(x for x in ce if x in rel and literal(rel[x],b'failed to fill whole buffer'))
        assert read(data,dest[0]+8,16)==struct.pack('<QQ',27,37)
        for k,line in ((4,621),(61,588),(77,569)):
            dest[k] = one(x for x in ce if x in rel and
                          read(data,x+8,16)==struct.pack('<QII',61,line,17) and
                          read(data,rel[x],61).endswith(b'rmp-serde/src/decode.rs'))
        dest[10] = one(x for x in opts[10] if dest[0] in set(edges(x)))
        assert len(opts[14])==3 and opts[14][0] in low
        dest[14] = opts[14][idx+1]
        for k in (11,12,19,36,40,57):
            dest[k] = unused[k][idx]
            assert dest[26] in set(edges(dest[k]))
        vt = {}
        for k in (11,12,19,36,40,57):
            tab = next(edges(dest[k]))
            assert read(data,tab,24)==struct.pack('<3Q',0,0,1)
            msg = b'field identifier' if k in (11,12,19) else b'struct SubAccountTracker'
            assert size(rel[tab+24])==25
            assert literal(relative(data,rel[tab+24]+14),msg)
            assert read(data,rel[tab+24]+19,4)==struct.pack('<I',len(msg))
            vt[k] = (tab,rel[tab+24])
        dest[31] = one(x for x in fdes if size(x) in (882,903) and x not in called
                       and dest[95] in set(edges(x)))
        seq = set(edges(dest[31]))
        dest[27] = one(x for x in seq if x in rel and literal(rel[x],TITLE))
        dest[28] = one(x for x in seq if read(data,x,24)==struct.pack('<3Q',0,16,8))
        dest[29] = one(seq.intersection(opts[29]))
        dest[97] = one(x for x in seq if size(x) in (351,352))
        assert dest[95] in set(edges(dest[97]))
        dest[23] = rel[dest[27]]-sum(map(len,KEYS))
        dest[42] = dest[23]+len(KEYS[0])
        assert all(literal(dest[k],LITERALS[k]) for k in (23,42))
        for k,drop in ((7,114),(8,97)):
            dest[k] = one(x for x in unused[7] if dest[drop] in set(edges(x)))
            assert {dest[j] for j in (0,4,61,77)} <= set(edges(dest[k]))
        dest[34] = one(buckets if idx else opts[34])
        dest[33] = one(x for x in hashes if len(de & set(edges(x)))>=4)
        cleanup = one(x for x in edges(dest[17]) if 200 <= size(x) <= 220)
        dest[92] = one(x for x in fdes if size(x)==68 and x not in called and relative(data,x+7)==dest[58] and cleanup in set(edges(x)))
        assert read(data,dest[92]+5,2)==b'\x0f\x81'
        assert read(data,dest[27]+8,8)==struct.pack('<Q',len(TITLE))
        assert base%4==0
        dest[1] = one(base+4*j for j,(x,) in enumerate(struct.iter_unpack('<i',raw[:len(raw)//4*4]))
                      if base+4*j+x == a+labels[0] and raw[4*j:4*j+1872]==jump_bytes(a,base+4*j,labels))
        helpers = {k:dict(object=len(b),target=size(dest[k]),masked=dest[k] in opts[k])
                   for k,(b,_) in functions.items() if k not in (2,6,13,62,74,100)}
        gaps = {k for k,z in helpers.items() if not z['masked']}
        assert gaps==({17,31,33,58,92,97,114} if idx==0 else {31,33,34,58,95,97,114})
        print(hex(a),'helper gaps',[(k,z['object'],z['target']) for k,z in helpers.items() if not z['masked']])
        results.append(dict(destinations=dest,caller=caller,wrapper=wrapper,vtables=vt,
                            helpers=helpers,unused=unused,expected_method=rel[dest[28]+24],
                            got={k:rel[dest[k]] for k in (2,6,13,35,62,74,100)}))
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
    # ULEB 236 from offset 4. Include four following zero bytes separately.
    lsda = read(mem,src['lsda'],244)
    assert lsda[:7] == bytes.fromhex('ff9bec0101e701')
    assert lsda[7+231:] == bytes.fromhex('7f0000000000')
    assert lsda == read(target,dst['lsda'],len(lsda))
    # Decode all four ULEBs per call-site record, including the final
    # uncovered tail. Offsets and landing pads must stay inside this FDE.
    from elftools.common.construct_utils import ULEB128
    stream = io.BytesIO(lsda[7:238])
    value = ULEB128('')
    sites = []
    last = 0
    while stream.tell()<231:
        a,n,pad,action = [value.parse_stream(stream) for _ in range(4)]
        assert last<=a<a+n<=N and pad<N and action in (0,1)
        sites.append((a,n,pad,action))
        last = a+n
    assert last==N and stream.tell()==231
    print('LSDA call sites',len(sites),'last end',last)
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
    print('Both bodies erased. Helper masked hits by first slot',sorted(counts.items()))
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
        assert len(dest)==47
        assert set(dest)=={r['role'] for r in slots}
        raw = read(data,a,N)
        code = place(body,slots,a,dest)
        assert code==raw and hits(data,fdes,code,[])==[a] and v.sha(code)==w['target_body_sha256']
        assert not masked(body,slots,read(data,a+1,N)) and not masked(body,slots,raw[:-1])
        assert not masked(body,slots,bytes([raw[0]^1])+raw[1:])
        assert place(body,slots,a,proof[1-i]['destinations'])!=raw
        for k in dest:
            assert place(body,slots,a,{**dest,k:dest[k]+1})!=raw
        for j in range(len(labels)):
            bad = labels.copy()
            bad[j] += 1
            assert jump_bytes(a,dest[1],bad)!=read(data,dest[1],1872)
        swapped = dict(dest)
        swapped[7],swapped[8] = dest[8],dest[7]
        alternative = place(body,slots,a,swapped)
        diff = [j for j in range(N) if raw[j]!=alternative[j]]
        assert len(diff)==12 and set(diff) <= {r['offset']+k for r in slots if r['role'] in (7,8) for k in range(4)}
        print(hex(a),'swapped SeqMaps rejected at offsets',diff)
        proof[i]['alternate_differences'] = diff
        saved = unwind(mem,src,data,fdes[a],personality)
        before = sum(x==y for x,y in zip(body,raw))
        assert before==w['raw_equal_bytes']
        print(hex(a),hex(a+N),before,'->',N,'slots',len(slots),'tables',hex(dest[1]),
              'visit_seq',hex(dest[31]),'drops',hex(dest[58]),hex(dest[92]),
              'CIE/FDE placed, LSDA span 244 equal, wrong copy, short, shift, flip, bad destinations and labels rejected')
        rows.append(dict(start=a,end=a+N,proof=proof[i],unwind=saved,target_frame=fdes[a],
                         object_sha256=v.sha(body),placed_sha256=v.sha(code),raw_before=before,raw_after=N))
        old, = [r for r in registry if r['target']=='node115' and r['start']<a+N and r['end']>a]
        if old.get('placement_evidence')==PACKET+'/records.json':
            old = old['prior_candidate']
        assert old['id']==f'node115-alt-decode8-{a:x}' and old['component']=='vaults'
        assert old['start']==a and old['end']==a+N and old['source']['body_sha256']==v.sha(body)
        assert old['target_body_sha256']==v.sha(code)
        source = dict(path=PACKET+'/placed.bin',encoding='binary',offset=len(packed),
                      length=N,body_sha256=v.sha(code))
        update = dict(old,source=source,prior_candidate=old,placement_evidence=PACKET+'/records.json',
                      boundary_basis='Complete #115 FDE and rebuilt STT_FUNC, held-out placement and unwind replay in RE-010-i3925-vaults-tracker-rmp')
        del update['relocations']
        updates.append(update)
        packed += code
    assert len(slots)==118 and len(packed)==16922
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

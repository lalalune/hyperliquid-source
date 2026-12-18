"""Static comparison of #115 Vault MessagePack reader."""
import argparse
import io
import json
import re
import runpy
import struct
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

PACKET = 'research/work-items/RE-010-i3925-vaults-vault-rmp'
HERE = Path(__file__).resolve().parent
prior = runpy.run_path('research/work-items/RE-010-i3925-vaults-visitors/check.py')
v, reg, extents, frame, read, relative, one, hits, masked, place, BASE = (
    prior[k] for k in 'v reg extents frame read relative one hits masked place BASE'.split())
BASE = BASE.parent / 'RE-002-node115-serde-family-b'
seq = runpy.run_path('research/work-items/RE-010-i3925-vaults-vault-seq/check.py')
STARTS = (0x3112830,)
N = 15139
TITLE = b'struct Vault with 13 elements'
OFFSETS = (0,900,972,1872)
KEYS = dict(zip((35,52,56,60,64,68,72,76,80,155,82,163,143),
                b'name description create_time vault_user leader user_states leader_commission is_closed lockup_duration allow_deposits relationship always_close_on_withdraw s'.split()))
LITERALS = {**KEYS,37:prior['LITERALS']['missing'],125:prior['LITERALS']['duplicate']}


def origin(pos):
    return max(x for x in OFFSETS if x<=pos)


def section(data, name):
    return ELFFile(io.BytesIO(data)).get_section_by_name(name)


def jump_bytes(start, table, labels):
    # Four relative jump tables share a single .rodata section.
    return struct.pack('<482i', *(start+x-table-origin(i*4)
                                for i, x in enumerate(labels)))


def build(out):
    mem = (out/'release/family_b_bin').read_bytes()
    sym, = [x for x in section(mem,'.symtab').iter_symbols()
            if x['st_size']==N and '5VaultN' in x.name]
    name = sym.name
    assert 'ReadRefReader' in name and 'any_inner' in name
    (_,body,slots), = seq['objects'](out,[name.encode()])
    start = sym['st_value']
    src = extents(mem)[start]
    assert src['end']-start == sym['st_size'] == N and masked(body, slots, read(mem, start, N))
    names = {}
    for i, r in enumerate(slots):
        r['role'] = names.setdefault(r['symbol'], i)
        assert r['addend'] == ({3:896,5:968,7:1868}.get(i,-4))
    assert all(slots[i]['role']==1 for i in (1,3,5,7))
    labels = []
    for path in (out/'release/deps').glob('family_b_bin-*.rcgu.o'):
        obj = path.read_bytes()
        if not obj.startswith(b'\x7fELF') or slots[1]['symbol'].encode() not in obj:
            continue
        elf = ELFFile(io.BytesIO(obj))
        sec = elf.get_section_by_name(slots[1]['symbol'])
        if sec is None:
            continue
        assert sec.data() == bytes(1928) and not labels
        tab = elf.get_section_by_name('.symtab')
        for r in elf.get_section_by_name('.rela'+sec.name).iter_relocations():
            pos = r['r_offset']
            s = tab.get_symbol(r['r_info_sym'])
            assert elf.get_section(s['st_shndx']).name == '.text.'+name
            assert r['r_info_type'] == 2 and pos == len(labels)*4
            labels.append(r['r_addend'] - (pos-origin(pos)))
    table = relative(mem, start+slots[1]['offset'])
    for i,off in zip((1,3,5,7),OFFSETS):
        assert relative(mem,start+slots[i]['offset'])==table+off
    assert read(mem, table, 1928) == jump_bytes(start, table, labels)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    assert set(labels) <= {i.address for i in cs.disasm(body, 0)}
    lookup = {s.removeprefix('.text.'):i for s,i in names.items() if s.startswith(('_R','.text.'))}
    functions = {}
    for s,b,rs in seq['objects'](out, [k.encode() for k in lookup]):
        assert functions.setdefault(lookup[s], (b,rs)) == (b,rs)
    assert functions.keys() == set(lookup.values())
    for i,lit in LITERALS.items():
        assert read(mem,relative(mem,start+slots[i]['offset']),len(lit)) == lit
    assert slots[233]['symbol']=='_Unwind_Resume' and slots[47]['symbol']=='memcpy'
    assert slots[93]['symbol']=='_rjem_sdallocx'
    assert 'VaultUserState' in slots[19]['symbol'] and 'VaultStatus' in slots[13]['symbol']
    address = relative(mem,start+slots[32]['offset'])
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
    a, = STARTS
    assert read(data,a,N)==bytes(N)
    caller, wrapper = 0x33ad3f0,0x375ffd0
    p = set(edges(caller))
    assert size(caller)==3256 and size(wrapper)==1264 and a in p and a in set(edges(wrapper))
    for x in (0x33ad8a2,0x3760107):
        assert read(data,x,1)==b'\xe8' and relative(data,x+1)==a
    low = set(edges(0x1aec430))
    dest = {}
    for k in (2,6,24,30,104,182,217):
        dest[k] = one(q for q in low if rel.get(q) in opts[k])
    assert dest[6]==dest[2]+8
    dest[0] = one(x for x in p if x in rel and literal(rel[x],b'failed to fill whole buffer'))
    dest[233] = one(x for x in p if read(data,x,2)==b'\xff\x25')
    dest[47] = one(x for x in p & low if x not in rel and x>0x6400000 and read(data,x,8)==bytes(8))
    for k in (35,37,125):
        dest[k] = one(q for q in low if literal(q,LITERALS[k]))
    region = {k:[x for x in h if 0x2e00000<=x<0x47d0000] for k,h in opts.items()}
    unused = {k:[x for x in region[k] if x not in called] for k in (10,19,23,25,26,29,46,50,89,176)}
    for k,choices in unused.items():
        dest[k] = one(choices)
    for k in (8,20,21,22,81,117,118,119):
        dest[k] = one(region[k])
    for k,label in ((12,b'User'),(15,b'Time')):
        dest[k] = one(x for x in region[k] if literal(next(edges(x)),label))
    dest[13] = one(edges(dest[176]))
    assert size(dest[13])==549 and dest[0] in set(edges(dest[13]))
    dest[9] = one(x for x in opts[9] if dest[0] in set(edges(x)))
    boolean = one(x for x in edges(dest[118]) if x in rel and size(rel[x]))
    choices = [x for x in opts[11] if {dest[0],boolean}<=set(edges(x))]
    counts = dict.fromkeys(choices,0)
    for m in re.finditer(b'\xe8',raw):
        i = m.start()
        if i+5<=len(raw):
            x = base+i+5+struct.unpack_from('<i',raw,i+1)[0]
            if x in counts:
                counts[x] += 1
    print('Boolean candidates',[(hex(x),n) for x,n in counts.items()])
    assert sorted(counts.values())==[1,108]
    dest[11] = max(counts,key=counts.get)
    assert dest[22] in set(edges(dest[119])) and dest[30] in set(edges(dest[22]))
    dest[34] = one(p.intersection(opts[34]))
    dest[36] = one(set(edges(dest[81])).intersection(opts[36]))
    dest[38] = one(set(edges(dest[34])).intersection(opts[38]))
    vt = {}
    for k in (10,23,29,46,50,89):
        tab = next(edges(dest[k]))
        assert read(data,tab,24)==struct.pack('<3Q',0,0,1)
        msg = b'field identifier' if k in (10,23,29) else b'struct Vault'
        assert size(rel[tab+24])==25 and dest[38] in set(edges(dest[k]))
        assert literal(relative(data,rel[tab+24]+14),msg)
        assert read(data,rel[tab+24]+19,4)==struct.pack('<I',len(msg))
        vt[k] = (tab,rel[tab+24])
    # The other two parent FDEs each call a sequence visitor and
    # invalid_length in the same relative order in their helper region.
    distances = []
    for x in (0x1aec430,0x498ca00):
        es = set(edges(x))
        distances.append(one(q for q in es if size(q)==2584)-one(es.intersection(opts[34])))
    dest[40] = dest[34]+one(distances)
    assert size(dest[40])==2584 and read(data,dest[40],2584)==bytes(2584)
    assert dest[40] not in called
    addr = rel[dest[0]]+32+sum(map(len,list(KEYS.values())[1:]))
    dest[32] = one(x for x in rel if rel[x]==addr and read(data,x+8,8)==struct.pack('<Q',len(TITLE)))
    assert literal(addr,TITLE)
    dest[33] = dest[32]-32
    assert read(data,dest[33],24)==struct.pack('<3Q',0,16,8)
    addr = rel[dest[32]]
    for k,word in reversed(list(KEYS.items())[1:]):
        addr -= len(word)
        assert literal(addr,word)
        dest[k] = addr
    assert addr==rel[dest[0]]+32
    maps = set(edges(dest[19]))
    for k,line,col in ((4,621,17),(103,588,17),(186,569,17),(211,574,61)):
        dest[k] = one(x for x in maps if x in rel and read(data,x+8,16)==struct.pack('<QII',61,line,col)
                      and read(data,rel[x],61).endswith(b'rmp-serde/src/decode.rs'))
    dest[95] = one(x for x in maps if size(x)==171)
    dest[107] = one(set(edges(dest[21])).intersection(opts[107]))
    dest[177] = one(x for x in p if size(x)==367 and dest[107] in set(edges(x)))
    dest[93] = one(x for x in set(edges(dest[95])).intersection(edges(dest[177])) if x in rel)
    dest[27] = one(x for x in p & maps if size(x)==56)
    cleanup = one(x for x in edges(dest[27]) if size(x)==209)
    dest[214] = one(x for x in fdes if size(x)==66 and read(data,x+3,2)==b'\x0f\x85'
                    and relative(data,x+5)==dest[177] and cleanup in set(edges(x)))
    tree = one(x for x in edges(dest[95]) if size(x)==938)
    assert tree in set(edges(dest[177]))
    dest[109] = one(x for x in region[107] if tree in set(edges(x)))
    ro = section(data,'.rodata')
    raw,base = ro.data(),ro['sh_addr']
    assert base%4==0
    dest[1] = one(base+4*j for j,(x,) in enumerate(struct.iter_unpack('<i',raw[:len(raw)//4*4]))
                  if base+4*j+x == a+labels[0] and raw[4*j:4*j+1928]==jump_bytes(a,base+4*j,labels))
    got = {k:rel[dest[k]] for k in (2,6,24,30,93,104,182,217)}
    helpers = {k:dict(object=len(b),target=size(got.get(k,dest[k])),masked=got.get(k,dest[k]) in opts[k])
               for k,(b,_) in functions.items()}
    # The sequence visitor is hidden too. Compare it only after both placements.
    assert not helpers[40]['masked']
    helpers[40]['masked'] = None
    elf = ELFFile(io.BytesIO(data))
    imports = {}
    for section_name,slot,kind,symbol in (('.rela.dyn',dest[47],6,'memcpy'),
                                          ('.rela.plt',relative(data,dest[233]+2),7,'_Unwind_Resume')):
        rela = elf.get_section_by_name(section_name)
        syms = elf.get_section(rela['sh_link'])
        idx = one(info>>32 for addr,info,_ in struct.iter_unpack('<QQq',rela.data())
                  if addr==slot and (info&0xffffffff)==kind)
        assert syms.get_symbol(idx).name==symbol
        imports[symbol] = slot
    print('External slots',[(k,hex(x)) for k,x in imports.items()])
    return [dict(destinations=dest,caller=caller,wrapper=wrapper,vtables=vt,boolean_counts=counts,
                 helpers=helpers,imports=imports,unused=unused,expected_method=rel[dest[33]+24],got=got)], {k:len(xs) for k,xs in opts.items()}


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
    # ULEB 288 from offset 4. Include four following zero bytes separately.
    lsda = read(mem,src['lsda'],296)
    assert lsda[:7] == bytes.fromhex('ff9ba002019902')
    assert lsda[7+281:] == bytes.fromhex('7f00000000000000')
    assert lsda == read(target,dst['lsda'],len(lsda))
    # Decode all four ULEBs per call-site record, including the final
    # uncovered tail. Offsets and landing pads must stay inside this FDE.
    from elftools.common.construct_utils import ULEB128
    stream = io.BytesIO(lsda[7:288])
    value = ULEB128('')
    sites = []
    last = 0
    while stream.tell()<281:
        a,n,pad,action = [value.parse_stream(stream) for _ in range(4)]
        assert last<=a<a+n<=N and pad<N and action in (0,1)
        sites.append((a,n,pad,action))
        last = a+n
    assert last==N and stream.tell()==281
    print('LSDA call sites',len(sites),'last end',last)
    return dict(cie=cie.hex(),fde=fde.hex(),lsda=lsda.hex(),sites=sites)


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
    blank = bytearray(data)
    text = section(data,'.text')
    for a in STARTS:
        pos = text['sh_offset']+a-text['sh_addr']
        assert fdes[a]['end']==a+N
        blank[pos:pos+N] = bytes(N)
    for q in seq['CALLS']:
        off = text['sh_offset']+q-text['sh_addr']
        blank[off:off+2584] = bytes(2584)
    proof, counts = predict(bytes(blank),fdes,functions,labels)
    # Insert only the independently placed parent before resolving the
    # three children, without consulting any of the four target bodies.
    dest = proof[0]['destinations']
    blank[pos:pos+N] = place(body,slots,a,dest)
    child = seq['build'](args.dirs[0])
    assert child==seq['build'](args.dirs[1])
    child_proof = {}
    for q in seq['CALLS']:
        bindings,_ = seq['predict'](bytes(blank),fdes,child[5],q)
        child_proof[q] = place(child[3],child[4],q,bindings)
    for q,code in child_proof.items():
        assert code==read(data,q,2584)
    assert functions[40]==(child[3],[{k:v for k,v in r.items() if k!='role'} for r in child[4]])
    assert masked(*functions[40],child_proof[dest[40]])
    helpers = proof[0]['helpers']
    helpers[40]['masked'] = True
    gaps = sorted(k for k,z in helpers.items() if not z['masked'])
    assert gaps==[13,27,95,109,177,214]
    print('helper gaps',[(k,helpers[k]['object'],helpers[k]['target']) for k in gaps])
    print('Joint replay',[(hex(q),v.sha(code)) for q,code in child_proof.items()])
    print('Parent and three children erased. Helper masked hits by first slot',sorted(counts.items()))
    print('No remaining E8 references',proof[0]['unused'])
    assert hits(data,fdes,body,slots) == list(STARTS)
    census = json.loads((BASE/'census.json').read_bytes())
    assert census['target_sha256']==v.TARGET_SHA256
    registry = reg.load()['windows']
    rows, updates, packed = [], [], b''
    personality = relative(data,fdes[0x33ad3f0]['cie']+19)-4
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
        assert len(dest)==66
        assert set(dest)=={r['role'] for r in slots}
        raw = read(data,a,N)
        code = place(body,slots,a,dest)
        assert code==raw and hits(data,fdes,code,[])==[a] and v.sha(code)==w['target_body_sha256']
        assert not masked(body,slots,read(data,a+1,N)) and not masked(body,slots,raw[:-1])
        assert not masked(body,slots,bytes([raw[0]^1])+raw[1:])
        assert all(fdes[x]['end']==x+15730 and not masked(body,slots,read(data,x,15730)) for x in (0x1aec430,0x498ca00))
        for x in proof[i]['boolean_counts']:
            assert (place(body,slots,a,{**dest,11:x})==raw)==(x==dest[11])
        for k in dest:
            assert place(body,slots,a,{**dest,k:dest[k]+1})!=raw
        for j in range(len(labels)):
            bad = labels.copy()
            bad[j] += 1
            assert jump_bytes(a,dest[1],bad)!=read(data,dest[1],1928)
        swapped = dict(dest)
        swapped[12],swapped[15] = dest[15],dest[12]
        alternative = place(body,slots,a,swapped)
        diff = [j for j in range(N) if raw[j]!=alternative[j]]
        assert diff and set(diff) <= {r['offset']+k for r in slots if r['role'] in (12,15) for k in range(4)}
        print(hex(a),'swapped User/Time rejected at offsets',diff)
        proof[i]['alternate_differences'] = diff
        saved = unwind(mem,src,data,fdes[a],personality)
        before = sum(x==y for x,y in zip(body,raw))
        assert before==w['raw_equal_bytes']
        print(hex(a),hex(a+N),before,'->',N,'slots',len(slots),'tables',hex(dest[1]),
              'visit_seq',hex(dest[40]),'drops',hex(dest[177]),hex(dest[214]),
              'CIE/FDE placed, LSDA span 296 equal, wrong length, short, shift, flip, bad destinations and labels rejected')
        rows.append(dict(start=a,end=a+N,proof=proof[i],unwind=saved,target_frame=fdes[a],
                         object_sha256=v.sha(body),placed_sha256=v.sha(code),raw_before=before,raw_after=N))
        old, = [r for r in registry if r['target']=='node115' and r['start']<a+N and r['end']>a]
        if old.get('evidence')==PACKET+'/records.json':
            old = old['prior_candidate']
        assert old['id']==f'serde-family-b-{a:x}' and old['component']=='vaults'
        assert old['start']==a and old['end']==a+N and old['source']['body_sha256']==v.sha(body)
        assert old['target_body_sha256']==v.sha(code)
        source = dict(path=PACKET+'/placed.bin',encoding='binary',offset=len(packed),
                      length=N,body_sha256=v.sha(code))
        update = dict(old,source=source,prior_candidate=old,evidence=PACKET+'/records.json',
                      boundary_basis='Complete #115 FDE and rebuilt STT_FUNC, held-out placement and unwind replay in RE-010-i3925-vaults-vault-rmp')
        del update['relocations']
        updates.append(update)
        packed += code
    assert len(slots)==235 and len(packed)==N and len(v.mask_of(slots))==940
    doc = dict(target_sha256=v.TARGET_SHA256,symbol=name,slots=slots,labels=labels,records=rows,
               helper_hits=counts,personality_slot=personality,personality_function=function)
    files = {'object.bin':body,'placed.bin':packed,'records.json':(json.dumps(doc,sort_keys=True,indent=1)+'\n').encode()}
    for path,content in files.items():
        if args.write:
            (HERE/path).write_bytes(content)
        assert (HERE/path).read_bytes()==content
    if args.register:
        reg.replace_windows(updates,evidence={PACKET+'/'+k:v.sha(b) for k,b in files.items()})


if __name__ == '__main__':
    main()

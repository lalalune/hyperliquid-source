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

PACKET = 'research/work-items/RE-010-i3925-vaults-outer-rmp'
HERE = Path(__file__).resolve().parent
prior = runpy.run_path('research/work-items/RE-010-i3925-vaults-visitors/check.py')
v, reg, extents, frame, read, relative, one, hits, masked, place = (
    prior[k] for k in 'v reg extents frame read relative one hits masked place'.split())
seq = runpy.run_path('research/work-items/RE-010-i3925-vaults-vault-seq/check.py')
CALLERS = {
    0x1aec430:(0x1afa960,0x27b6c90,0x1afae12,0x27b6dc7,0x1690000,0x2e00000),
    0x498ca00:(0x4899630,0x5990870,0x4899ae2,0x59909a7,0x47d0000,0x5c00000),
}
STARTS = tuple(CALLERS)
N = 15730
TITLE = b'struct Vault with 13 elements'
OFFSETS = (0,900,972,1872)
KEYS = dict(zip((9,54,58,62,66,70,74,78,82,157,84,165,141),
                b'name description create_time vault_user leader user_states leader_commission is_closed lockup_duration allow_deposits relationship always_close_on_withdraw s'.split()))
LITERALS = {**KEYS,11:prior['LITERALS']['missing'],127:prior['LITERALS']['duplicate']}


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
        assert r['addend'] == ({3:896,23:968,25:1868}.get(i,-4))
    assert all(slots[i]['role']==1 for i in (1,3,23,25))
    labels = []
    for path in sorted((out/'release/deps').glob('family_b_bin-*.rcgu.o')):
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
    for i,off in zip((1,3,23,25),OFFSETS):
        assert relative(mem,start+slots[i]['offset'])==table+off
    assert read(mem, table, 1928) == jump_bytes(start, table, labels)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    assert set(labels) <= {i.address for i in cs.disasm(body, 0)}
    lookup = {s.removeprefix('.text.'):i for s,i in names.items() if s.startswith(('_R','.text.'))}
    functions = {}
    for s,b,rs in seq['objects'](out, [k.encode() for k in lookup]):
        role = lookup[s]
        if role==179:
            # Two private drop symbols have the same spelling in separate CGUs.
            q = relative(mem,start+slots[role]['offset'])
            n = extents(mem)[q]['end']-q
            print('Vault drop object',len(b),'linked extent',n)
            if n!=len(b):
                continue
            assert masked(b,rs,read(mem,q,n))
        assert functions.setdefault(role,(b,rs))==(b,rs)
    assert functions.keys() == set(lookup.values())
    for i,lit in LITERALS.items():
        assert read(mem,relative(mem,start+slots[i]['offset']),len(lit)) == lit
    assert slots[235]['symbol']=='_Unwind_Resume' and slots[21]['symbol']=='memcpy'
    assert slots[38]['symbol']=='_rjem_sdallocx'
    assert 'VaultUserState' in slots[37]['symbol'] and 'VaultStatus' in slots[31]['symbol']
    address = relative(mem,start+slots[6]['offset'])
    assert read(mem,prior['refs'](mem)[address],len(TITLE))==TITLE
    return mem, src, name, body, slots, labels, functions


def predict(data, fdes, functions, labels, a):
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
    caller, wrapper, site, other, lo, hi = CALLERS[a]
    assert all(read(data,q,N)==bytes(N) for q in STARTS)
    p = set(edges(caller))
    assert size(caller)==3256 and size(wrapper)==1264 and a in p and a in set(edges(wrapper))
    for x in (site,other):
        assert read(data,x,1)==b'\xe8' and relative(data,x+1)==a
    assert read(data,0x3112830,15139)==bytes(15139)
    tracker = set(edges(0x18c1e80))
    dest = {}
    for k in (43,106,184,219):
        dest[k] = one(q for q in p & tracker if rel.get(q) in opts[k])
    dest[49] = one(q for q in rel if rel[q] in opts[49])
    # Each helper has three masked hits. Only one pair of GOT slots is adjacent.
    dest[2] = one(q for q in rel if rel[q] in opts[2] and rel.get(q+8) in opts[24])
    dest[24] = dest[2]+8
    dest[0] = one(x for x in p if x in rel and literal(rel[x],b'failed to fill whole buffer'))
    dest[235] = one(x for x in p if read(data,x,2)==b'\xff\x25')
    dest[21] = one(x for x in p & tracker if x not in rel and x>0x6400000 and read(data,x,8)==bytes(8))
    for k in (11,127):
        dest[k] = one(q for q in tracker if literal(q,LITERALS[k]))
    region = {k:[x for x in h if lo<=x<hi] for k,h in opts.items()}
    unused = {k:[x for x in region[k] if x not in called] for k in (20,28,37,42,44,45,48,52,91,178,216)}
    for k,choices in unused.items():
        dest[k] = one(choices)
    for k in (5,8,22,39,40,83,119,120,121):
        dest[k] = one(region[k])
    for k,label in ((30,b'User'),(16,b'Time')):
        dest[k] = one(x for x in region[k] if literal(next(edges(x)),label))
    dest[31] = one(edges(dest[178]))
    assert dest[31] in opts[31] and dest[0] in set(edges(dest[31]))
    dest[27] = one(x for x in opts[27] if dest[0] in set(edges(x)))
    boolean = one(x for x in edges(dest[120]) if x in rel and size(rel[x]))
    choices = [x for x in opts[29] if {dest[0],boolean}<=set(edges(x))]
    counts = dict.fromkeys(choices,0)
    for m in re.finditer(b'\xe8',raw):
        i = m.start()
        if i+5<=len(raw):
            x = base+i+5+struct.unpack_from('<i',raw,i+1)[0]
            if x in counts:
                counts[x] += 1
    print('Boolean candidates',[(hex(x),n) for x,n in counts.items()])
    dest[29] = one(x for x,n in counts.items() if n>100)
    dest[41] = one(set(edges(dest[121])).intersection(opts[41]))
    assert dest[49] in set(edges(dest[41])) and dest[8] in p
    dest[10] = one(set(edges(dest[83])).intersection(opts[10]))
    dest[12] = one(set(edges(dest[8])).intersection(opts[12]))
    vt = {}
    for k in (28,42,48,20,52,91):
        tab = next(edges(dest[k]))
        assert read(data,tab,24)==struct.pack('<3Q',0,0,1)
        msg = b'field identifier' if k in (28,42,48) else b'struct Vault'
        assert size(rel[tab+24])==25 and dest[12] in set(edges(dest[k]))
        assert literal(relative(data,rel[tab+24]+14),msg)
        assert read(data,rel[tab+24]+19,4)==struct.pack('<I',len(msg))
        vt[k] = (tab,rel[tab+24])
    pretty = 0x28ba160 if a==0x1aec430 else 0x4d7ea60
    assert size(pretty)==976
    dest[9] = one(q for q in edges(pretty) if literal(q,LITERALS[9]))
    # Identify the visitor through the separate 16-CGU object, never
    # through the destination list of its earlier placement.
    packet = Path(seq['PACKET'])
    visitor = (packet/'object.bin').read_bytes()
    records = json.loads((packet/'records.json').read_bytes())
    assert len(visitor)==2584 and v.sha(visitor)==records['object_sha256']
    dest[14] = one(x for x in hits(data,fdes,visitor,records['slots']) if lo<=x<hi)
    assert dest[14] not in called and dest[14]-dest[8]==0x680
    addr = rel[dest[0]]+32+sum(map(len,list(KEYS.values())[1:]))
    dest[6] = one(x for x in rel if rel[x]==addr and read(data,x+8,8)==struct.pack('<Q',len(TITLE)))
    assert literal(addr,TITLE)
    dest[7] = dest[6]-32
    assert read(data,dest[7],24)==struct.pack('<3Q',0,16,8)
    addr = rel[dest[6]]
    for k,word in reversed(list(KEYS.items())[1:]):
        addr -= len(word)
        assert literal(addr,word)
        dest[k] = addr
    assert addr==rel[dest[0]]+32
    maps = set(edges(dest[37]))
    for k,line,col in ((4,621,17),(105,588,17),(188,569,17),(213,574,61)):
        dest[k] = one(x for x in maps if x in rel and read(data,x+8,16)==struct.pack('<QII',61,line,col)
                      and read(data,rel[x],61).endswith(b'rmp-serde/src/decode.rs'))
    dest[97] = one(maps.intersection(opts[97]))
    dest[109] = one(set(edges(dest[40])).intersection(opts[109]))
    dest[179] = one(x for x in p if size(x)==269 and {dest[109],dest[22]}<=set(edges(x)))
    dest[38] = one(x for x in set(edges(dest[97])).intersection(edges(dest[179])) if x in rel)
    dest[46] = one((p & maps).intersection(opts[46]))
    assert dest[38] in set(edges(dest[216]))
    ro = section(data,'.rodata')
    raw,base = ro.data(),ro['sh_addr']
    assert base%4==0
    dest[1] = one(base+4*j for j,(x,) in enumerate(struct.iter_unpack('<i',raw[:len(raw)//4*4]))
                  if base+4*j+x == a+labels[0] and raw[4*j:4*j+1928]==jump_bytes(a,base+4*j,labels))
    got = {k:rel[dest[k]] for k in (2,24,43,49,38,106,184,219)}
    helpers = {k:dict(object=len(b),target=size(got.get(k,dest[k])),masked=got.get(k,dest[k]) in opts[k])
               for k,(b,_) in functions.items()}
    assert {k for k,h in helpers.items() if not h['masked']}=={14}
    print('Helper gaps',[(k,h) for k,h in sorted(helpers.items()) if not h['masked']])
    elf = ELFFile(io.BytesIO(data))
    imports = {}
    for section_name,slot,kind,symbol in (('.rela.dyn',dest[21],6,'memcpy'),
                                          ('.rela.plt',relative(data,dest[235]+2),7,'_Unwind_Resume')):
        rela = elf.get_section_by_name(section_name)
        syms = elf.get_section(rela['sh_link'])
        idx = one(info>>32 for addr,info,_ in struct.iter_unpack('<QQq',rela.data())
                  if addr==slot and (info&0xffffffff)==kind)
        assert syms.get_symbol(idx).name==symbol
        imports[symbol] = slot
    print('External slots',[(k,hex(x)) for k,x in imports.items()])
    return dict(destinations=dest,caller=caller,wrapper=wrapper,vtables=vt,boolean_counts=counts,
                 helpers=helpers,imports=imports,unused=unused,expected_method=rel[dest[7]+24],got=got), {k:len(xs) for k,xs in opts.items()}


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
    lsda = read(mem,src['lsda'],296)
    assert lsda[:7] == bytes.fromhex('ff9ba402019f02')
    assert lsda[294:] == b'\x7f\x00'
    assert lsda == read(target,dst['lsda'],len(lsda))
    # Decode all four ULEBs per call-site record, including the final
    # uncovered tail. Offsets and landing pads must stay inside this FDE.
    from elftools.common.construct_utils import ULEB128
    stream = io.BytesIO(lsda[7:294])
    value = ULEB128('')
    sites = []
    last = 0
    while stream.tell()<287:
        a,n,pad,action = [value.parse_stream(stream) for _ in range(4)]
        assert last<=a<a+n<=N and pad<N and action in (0,1)
        sites.append((a,n,pad,action))
        last = a+n
    assert last==N and stream.tell()==287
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
    pos = text['sh_offset']+0x3112830-text['sh_addr']
    blank[pos:pos+15139] = bytes(15139)
    proof = []
    for a in STARTS:
        item,counts = predict(bytes(blank),fdes,functions,labels,a)
        proof.append(item)
        print(hex(a),'unused candidates',item['unused'])
    assert hits(data,fdes,body,slots)==list(STARTS)
    assert all(fdes[a]['section']=='.text' for a in STARTS)
    print('Helper masked hits',sorted(counts.items()))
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
        dest = proof[i]['destinations']
        assert len(dest)==66
        assert set(dest)=={r['role'] for r in slots}
        raw = read(data,a,N)
        code = place(body,slots,a,dest)
        assert code==raw and hits(data,fdes,code,[])==[a]
        assert not masked(body,slots,read(data,a+1,N)) and not masked(body,slots,raw[:-1])
        assert not masked(body,slots,bytes([raw[0]^1])+raw[1:])
        assert not masked(body,slots,read(data,0x3112830,15139))
        for x in proof[i]['boolean_counts']:
            assert (place(body,slots,a,{**dest,29:x})==raw)==(x==dest[29])
        assert place(body,slots,a,proof[1-i]['destinations'])!=raw
        for k in dest:
            assert place(body,slots,a,{**dest,k:dest[k]+1})!=raw
        for j in range(len(labels)):
            bad = labels.copy()
            bad[j] += 1
            assert jump_bytes(a,dest[1],bad)!=read(data,dest[1],1928)
        swapped = dict(dest)
        swapped[30],swapped[16] = dest[16],dest[30]
        alternative = place(body,slots,a,swapped)
        diff = [j for j in range(N) if raw[j]!=alternative[j]]
        assert diff and set(diff) <= {r['offset']+k for r in slots if r['role'] in (30,16) for k in range(4)}
        print(hex(a),'swapped User/Time rejected at offsets',diff)
        proof[i]['alternate_differences'] = diff
        saved = unwind(mem,src,data,fdes[a],personality)
        before = sum(x==y for x,y in zip(body,raw))

        print(hex(a),hex(a+N),before,'->',N,'slots',len(slots),'tables',hex(dest[1]),
              'visit_seq',hex(dest[14]),'drops',hex(dest[179]),hex(dest[216]),
              'CIE/FDE placed, LSDA span 296 equal, wrong length, short, shift, flip, bad destinations and labels rejected')
        rows.append(dict(start=a,end=a+N,proof=proof[i],unwind=saved,target_frame=fdes[a],
                         object_sha256=v.sha(body),placed_sha256=v.sha(code),raw_before=before,raw_after=N))
        old, = [w for w in registry if w['target']=='node115' and w['start']<a+N and w['end']>a]
        if old.get('placement_evidence') == PACKET+'/records.json':
            old = old['prior_candidate']
        assert old['component']=='vaults' and old['start']==a and old['end']==a+N
        assert old['target_body_sha256']==v.sha(code) and old['source']['body_sha256']==v.sha(body)
        family = 'twin' if a==0x1aec430 else 'lockup'
        assert old['id']==f'node115-l1-vault-{family}-{a:x}'
        source = dict(path=PACKET+'/placed.bin',encoding='binary',offset=len(packed),
                      length=N,body_sha256=v.sha(code))
        update = dict(old,source=source,prior_candidate=old,placement_evidence=PACKET+'/records.json',
                      boundary_basis='Complete #115 FDE and rebuilt STT_FUNC, two erased readers, table and unwind replay')
        del update['relocations']
        updates.append(update)
        packed += code
    assert len(slots)==237 and len(packed)==2*N and len(v.mask_of(slots))==948
    doc = dict(target_sha256=v.TARGET_SHA256,symbol=name,slots=slots,labels=labels,records=rows,
               helper_hits=counts,personality_slot=personality,personality_function=function)
    files = {'object.bin':body,'placed.bin':packed,'records.json':(json.dumps(doc,sort_keys=True,indent=1)+'\n').encode()}
    for path,content in files.items():
        if args.write:
            (HERE/path).write_bytes(content)
        saved = (HERE/path).read_bytes()
        if path=='records.json':
            def stable(blob):
                record = json.loads(blob)
                for r in record['slots']:
                    r['symbol'] = re.sub(r'(?<=\.llvm\.)\d+|[0-9a-f]{32}', '<hash>',r['symbol'])
                return record
            assert stable(saved)==stable(content)
        else:
            assert saved==content
    if args.register:
        reg.replace_windows(updates,evidence={PACKET+'/'+k:v.sha((HERE/k).read_bytes()) for k in files})


if __name__ == '__main__':
    main()

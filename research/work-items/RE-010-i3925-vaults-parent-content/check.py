"""Static comparison of #115 VaultRelationship::Parent Content readers."""
import argparse
import io
import json
import re
import runpy
import struct
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

PACKET = 'research/work-items/RE-010-i3925-vaults-parent-content'
HERE = Path(__file__).resolve().parent
prior = runpy.run_path('research/work-items/RE-010-i3925-vaults-visitors/check.py')
v, reg, extents, frame, read, relative, one, hits, masked, place, BASE = (
    prior[k] for k in 'v reg extents frame read relative one hits masked place BASE'.split())
STARTS = (0x1fc9c30, 0x39586c0, 0x568dad0)
N = 3185
VISITS = (1, 2, 4, 5, 26, 27, *range(29, 42))
PARENT = b'struct variant VaultRelationship::Parent'
MESSAGE = b'MapAccess::next_value called before next_key'


def section(data, name):
    return ELFFile(io.BytesIO(data)).get_section_by_name(name)


def jump_bytes(start, table, labels):
    # Two relative jump tables share a single .rodata section.
    return struct.pack('<37i', *(start+x-table-(88 if i >= 22 else 0)
                                for i, x in enumerate(labels)))


def build(out):
    mem, visitors, helpers = prior['build'](out)
    body, slots = helpers[N]
    name = one(r['symbol'] for r in visitors[2786][2] if r['role'] == N)
    assert 'ContentDeserializer' in name and 'VaultRelationship' in name
    sym, = section(mem, '.symtab').get_symbol_by_name(name)
    start = sym['st_value']
    src = extents(mem)[start]
    assert src['end']-start == sym['st_size'] == N and masked(body, slots, read(mem, start, N))
    names = {}
    for i, r in enumerate(slots):
        r['role'] = names.setdefault(r['symbol'], i)
        assert r['addend'] == (84 if i == 7 else -4)
    assert slots[7]['role'] == 0
    labels = []
    for path in sorted((out/'release/deps').glob('alt_state_decode_bin-*.rcgu.o')):
        obj = path.read_bytes()
        if not obj.startswith(b'\x7fELF') or slots[0]['symbol'].encode() not in obj:
            continue
        elf = ELFFile(io.BytesIO(obj))
        sec = elf.get_section_by_name(slots[0]['symbol'])
        if sec is None:
            continue
        assert sec.data() == bytes(148) and not labels
        tab = elf.get_section_by_name('.symtab')
        for r in elf.get_section_by_name('.rela'+sec.name).iter_relocations():
            pos = r['r_offset']
            s = tab.get_symbol(r['r_info_sym'])
            assert elf.get_section(s['st_shndx']).name == '.text.'+name
            assert r['r_info_type'] == 2 and pos == len(labels)*4
            labels.append(r['r_addend'] - (pos if pos < 88 else pos-88))
    table = relative(mem, start+slots[0]['offset'])
    assert relative(mem, start+slots[7]['offset']) == table+88
    assert read(mem, table, 148) == jump_bytes(start, table, labels)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    assert set(labels) <= {i.address for i in cs.disasm(body, 0)}
    lookup = {s.removeprefix('.text.'):i for s,i in names.items() if s.startswith(('_R','.text.'))}
    functions = {}
    for s,b,rs in prior['objects'](out, [k.encode() for k in lookup]):
        assert functions.setdefault(lookup[s], (b,rs)) == (b,rs)
    assert functions.keys() == set(lookup.values())
    for i,lit in ((18,b'childAddresses'),(47,MESSAGE),(20,prior['LITERALS']['missing']),
                  (45,prior['LITERALS']['duplicate'])):
        assert read(mem,relative(mem,start+slots[i]['offset']),len(lit)) == lit
    assert slots[6]['symbol'] == '_rjem_sdallocx' and slots[56]['symbol'] == '_Unwind_Resume'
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
              if size(t) == 25 and read(data,p-24,32) == struct.pack('<4Q',0,0,1,0)}
    fields = {p for p,t in tables.items() if literal(t,b'field identifier')}
    parents = sorted(p for p,t in tables.items() if literal(t,PARENT))
    assert len(parents) == 3 and len(fields) == 1560
    # Two sibling readers share field vtables. The third table has no other LEA.
    unused = fields.copy()
    text = section(data,'.text')
    raw, base = text.data(), text['sh_addr']
    for m in re.finditer(rb'(?=[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d])',raw):
        x = m.start()
        unused.discard(base+x+7+struct.unpack_from('<i',raw,x+3)[0])
    last = one(unused)
    ro = section(data,'.rodata')
    raw, base = ro.data(), ro['sh_addr']
    messages = [base+m.start() for m in re.finditer(re.escape(MESSAGE),raw)]
    locations = sorted(p for p,t in rel.items() if t < 0x1000000 and
                       read(data,p+8,16) == struct.pack('<QII',61,1716,31) and
                       read(data,t,61).endswith(b'serde/src/private/de.rs'))
    assert len(messages) == len(locations) == 3
    children = [base+m.start() for m in re.finditer(b'childAddresses',raw)]
    results = []
    for idx, a in enumerate(STARTS):
        seq, caller = prior['SEQ'][idx], prior['MAP'][idx]
        assert size(seq)==556 and size(caller)==2786 and a in set(edges(caller))
        parent = one(x for x in edges(seq) if size(x)==4972)
        pe = set(edges(parent))
        dest = {16:one(set(edges(seq)) & set(opts[16])), 47:messages[idx], 48:locations[idx]}
        dest[18] = min(children,key=lambda x:abs(x-dest[47]))
        for k in (17,19,21):
            dest[k] = one(pe.intersection(opts[k]))
        for k,lit in ((20,'missing'),(45,'duplicate')):
            dest[k] = one(x for x in pe if literal(x,prior['LITERALS'][lit]))
        for k in VISITS:
            candidates = {x for x in opts[k] if next(edges(x)) == parents[idx]}
            if k == 2:
                assert len(candidates)==3 and len(candidates & pe)==2
                candidates -= pe
            dest[k] = one(candidates)
            assert dest[21] in set(edges(dest[k]))
        dest[22] = one(x for x in opts[22] if dest[16] in set(edges(x)))
        end = set(edges(dest[22]))
        for k in (8,24):
            dest[k] = one(end.intersection(opts[k]))
        dest[62] = one(x for x in opts[62] if {dest[8],dest[24]} <= set(edges(x)))
        dest[13] = one(x for x in opts[13] if {dest[8],dest[21]} <= set(edges(x)))
        dest[50] = one(edges(dest[17]))
        assert size(dest[50])==938 and dest[50] not in opts[50]
        dest[11] = one(x for x in fdes if size(x) in (866,1225)
                       and {dest[17],dest[50],dest[13],dest[16]} <= set(edges(x)))
        assert (dest[11] in opts[11]) == (idx<2)
        tree = set(edges(dest[11]))
        dest[3] = one(tree.intersection(opts[3]))
        dest[15] = one(x for x in tree if x+24 in rel and size(rel[x+24]) == 82
                       and read(data,x,32) == struct.pack('<4Q',0,8,8,0))
        dest[6] = one(set(edges(dest[50])) & set(edges(dest[3])))
        dest[52] = one(x for x in end if rel.get(x) in opts[52])
        dest[56] = one(x for x in end if read(data,x,2)==b'\xff\x25')
        dest[49] = one(p for p,t in rel.items() if t in opts[49])
        sibling = None
        if idx<2:
            sibling = one(x for x in fdes if size(x)==2899 and parents[idx] in set(edges(x)))
            refs = set(edges(sibling))
            dest[12] = one(fields & refs)
            assert all(dest[k] in refs for k in (3,6,8,17,18,19,20,24,45,47,48,49,50,52,56,62))
        else:
            dest[12] = last
        assert base%4==0
        dest[0] = one(base+4*j for j,(x,) in enumerate(struct.iter_unpack('<i',raw[:len(raw)//4*4]))
                      if base+4*j+x == a+labels[0] and raw[4*j:4*j+148]==jump_bytes(a,base+4*j,labels))
        results.append(dict(destinations=dest,parent=parent,caller=caller,sequence=seq,
                            sibling=sibling,parent_table=parents[idx],parent_method=rel[parents[idx]+24],
                            field_method=rel[dest[12]+24],unused_field=last,
                            got={k:rel[dest[k]] for k in (6,49,52)},length_method=rel[dest[15]+24]))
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
    # Type-table base +144 from offset 4. Call sites occupy bytes 7..143.
    lsda = read(mem,src['lsda'],4+144+1)
    assert lsda[:7] == bytes.fromhex('ff9b9001018801')
    assert lsda[7+136:] == bytes.fromhex('7f0000000000'), lsda[143:].hex()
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
    print('1560 field tables, one without other LEAs',hex(proof[2]['unused_field']))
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
            assert jump_bytes(a,dest[0],bad)!=read(data,dest[0],148)
        saved = unwind(mem,src,data,fdes[a],personality)
        before = sum(x==y for x,y in zip(body,raw))
        assert before==w['raw_equal_bytes']
        print(hex(a),hex(a+N),before,'->',N,'slots',len(slots),'tables',hex(dest[0]),
              'field',hex(dest[12]),'tree',hex(dest[11]),fdes[dest[11]]['end']-dest[11],
              'CIE/FDE placed, LSDA 149 equal, wrong copy, short, shift, flip, bad destinations and labels rejected')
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
                      boundary_basis='Complete #115 FDE and rebuilt STT_FUNC, held-out placement and unwind replay in RE-010-i3925-vaults-parent-content')
        del update['relocations']
        updates.append(update)
        packed += code
    assert len(slots)==66 and len(packed)==9555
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

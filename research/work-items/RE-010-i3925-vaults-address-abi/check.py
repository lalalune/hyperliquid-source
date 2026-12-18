"""RE-010 #3925. Rebuild the subaccount seed and ABI call together."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
WORK = Path('research/work-items')
lib = runpy.run_path(str(WORK/'RE-010-i3925-vaults-visitors/check.py'))
v, extents, frame, refs, read, one, relative, masked, hits, place = (
    lib[k] for k in 'v extents frame refs read one relative masked hits place'.split())
BIN = 'hl_i3925_subacct_abi'
SEED, ABI = 0x366aca0, 0x44e8140
TAG = b'createSubAccount'
TERMS = {
    'seed': 'new_sub_account_user', 'encode': 'AbiEncode$GT$6encode',
    'get': 'IndexMap$LT$K$C$V$C$S$GT$3get17',
    'token': 'drop_in_place$LT$ethabi..token..token..Token',
    'vector': 'Vec$LT$ethabi..token..token..Token$GT$$GT$17',
    'update': 'Hasher$GT$6update', 'finalize': 'Hasher$GT$8finalize',
    'probe': 'RawTable$LT$T$C$A$GT$4find17',
    'handle_error': 'raw_vec12handle_error', 'handle_alloc_error': '18handle_alloc_error',
    'panic': '16panic_in_cleanup', 'ethabi': 'ethabi7encoder6encode17',
    'hash': 'IndexMap$LT$K$C$V$C$S$GT$4hash17',
}
ROLES = {
    'seed': 'get malloc tag encode update memcpy finalize sdallocx malloc handle_error sdallocx Resume',
    'token': 'table token token token sdallocx token panic token panic token sdallocx Resume panic',
    'vector': 'token sdallocx token sdallocx Resume panic',
    'encode': 'malloc ethabi token sdallocx handle_alloc_error vector panic token panic sdallocx Resume',
}


def build(root):
    path = root/'x86_64-unknown-linux-gnu/release'
    data = (path/BIN).read_bytes()
    elf = ELFFile(io.BytesIO(data))
    fs = extents(data)
    syms = [s for s in elf.get_section_by_name('.symtab').iter_symbols()
            if s['st_info']['type']=='STT_FUNC' and s['st_size']]
    names = {}
    for role,part in TERMS.items():
        matches = [s for s in syms if part in s.name]
        if role=="hash":
            get = one(x for key,x,n in names.values() if key=="get")
            matches = [s for s in matches if s["st_value"]==relative(data,get+0x6d)]
        s, = matches
        names[s.name] = role,s['st_value'],s['st_size']
    models = {}
    for obj in sorted((path/'deps').glob(BIN+'-*.rcgu.o')):
        blob = obj.read_bytes()
        if not any(name.encode() in blob for name in names):
            continue
        o = ELFFile(io.BytesIO(blob))
        tab = o.get_section_by_name('.symtab')
        for name,(role,q,n) in names.items():
            for s in tab.get_symbol_by_name(name) or []:
                if not s['st_size']:
                    continue
                sec = o.get_section(s['st_shndx'])
                assert s['st_value']==0 and s['st_size']==sec.data_size==n==fs[q]['end']-q
                assert role not in models
                rs = []
                rela = o.get_section_by_name('.rela'+sec.name)
                for r in rela.iter_relocations() if rela else ():
                    ref = tab.get_symbol(r['r_info_sym'])
                    symbol = ref.name or o.get_section(ref['st_shndx']).name
                    rs.append(dict(offset=r['r_offset'],symbol=symbol,addend=r['r_addend'],
                                   type=r['r_info_type']))
                assert masked(sec.data(),rs,read(data,q,n))
                models[role] = dict(symbol=name,frame=fs[q],body=sec.data(),slots=rs)
                if role=='token':
                    table = o.get_section_by_name(rs[0]['symbol'])
                    assert table.data()==bytes(36)
                    labels = []
                    for i,r in enumerate(o.get_section_by_name('.rela'+table.name).iter_relocations()):
                        sym = tab.get_symbol(r['r_info_sym'])
                        assert sym['st_shndx']==s['st_shndx'] and sym['st_value']==0
                        assert r['r_info_type']==2 and r['r_offset']==4*i
                        labels.append(r['r_addend']-4*i)
                    assert len(labels)==9 and all(0<=n<s['st_size'] for n in labels)
                    models[role]['labels'] = labels
    assert set(models)==set(TERMS)
    for key,order in ROLES.items():
        d = models[key]
        for r,role in zip(d['slots'],order.split(),strict=True):
            r['role'] = role
            assert r['addend']==-4
            field = d['frame']['start']+r['offset']
            addr = relative(data,field)
            if role=='table':
                assert r['type']==2 and read(data,addr,36)==jump_table(d,d['frame']['start'],addr)
            elif role=='tag':
                assert r['type']==2 and read(data,addr,16)==TAG
            elif role in ('get','encode','token','vector'):
                assert r['type']==4 and r['symbol']==models[role]['symbol']
                assert addr==models[role]['frame']['start']
            elif role=='Resume':
                assert r['type']==4 and r['symbol']=='_Unwind_Resume'
            else:
                assert r['type']==9 and r['symbol']==(
                    models[role]['symbol'] if role in models else 'memcpy' if role=='memcpy' else '_rjem_'+role)
    return data,models


def jump_table(model,start,address):
    return struct.pack('<9i',*(start+x-address for x in model['labels']))


def predict(data,fs,models):
    assert read(data,SEED,695)==bytes(695) and read(data,ABI,389)==bytes(389)
    pool = {k:hits(data,fs,d['body'],d['slots']) for k,d in models.items() if k not in ("seed","encode")}
    elf = ELFFile(io.BytesIO(data))
    rel = refs(data)
    def got(addr):
        return one(k for k,x in rel.items() if x==addr)
    def imported(section,kind,name):
        t = elf.get_section_by_name(section)
        syms = elf.get_section(t['sh_link'])
        return one(r['r_offset'] for r in t.iter_relocations()
                   if r['r_info_type']==kind and syms.get_symbol(r['r_info_sym']).name==name)
    def link(addr,name):
        return one(relative(data,addr+r['offset']) for r in models['vector']['slots']
                   if name in r['symbol'])
    def unique(key):
        return one(pool[key])

    # Source-identified constructor and entry from the creation replay.
    assert fs[0x366a620]['end']==0x366ac91
    assert rel[relative(data,0x366a6e8)]==SEED
    get = relative(data,0x366a67c)
    assert get in pool['get']
    hash_fn = relative(data,get+0x6d)
    probe = relative(data,get+0x91)
    assert hash_fn in pool['hash'] and probe in pool['probe']
    assert hash_fn==relative(data,0x366a782)
    resume = relative(data,0x366ac8d)
    assert read(data,resume,2)==b'\xff\x25'
    assert relative(data,resume+2)==imported('.rela.plt',7,'_Unwind_Resume')
    personality = relative(data,fs[0x366a620]['cie']+19)-4
    assert rel[personality]==0x5cad7b0
    assert data.count(TAG)==1
    ro = elf.get_section_by_name('.rodata')
    tag = ro['sh_addr']+ro.data().index(TAG)
    # Nearest vector cleanup that calls the rebuilt Token cleanup twice.
    vectors = {x:link(x,'drop_in_place') for x in pool['vector']}
    vec = min((x for x,y in vectors.items() if y in pool['token']),key=lambda x:abs(x-ABI))
    # Independent jemalloc builds identify the two allocator slots.
    alloc = (WORK/'RE-002-node115-jemalloc-source-link/linked-code.bin').read_bytes()
    def allocator(offset,n):
        body = alloc[offset:offset+n]
        return got(one(hits(data,fs,body,[])))
    handle = unique('handle_error')
    fail = one(x for x in pool['handle_alloc_error'] if fs[x]['end']==handle)
    bindings = dict(get=get,tag=tag,encode=ABI,malloc=allocator(50066,194),
                    sdallocx=allocator(84307,165),memcpy=imported('.rela.dyn',6,'memcpy'),
                    Resume=resume,token=vectors[vec],vector=vec,handle_alloc_error=got(fail))
    for key in ('update','finalize','panic','ethabi','handle_error'):
        bindings[key] = got(unique(key))
    assert link(vec,'sdallocx')==bindings['sdallocx']
    assert link(vec,'panic_in_cleanup')==bindings['panic']
    assert link(vec,'Resume')==resume
    # Locate the table from the nine compiler labels without the Token LEA.
    blob = ro.data()
    base = ro['sh_addr']
    assert base%4==0
    token = models['token']
    first = bindings['token']+token['labels'][0]
    bindings['table'] = one(base+4*i for i,(delta,) in enumerate(
        struct.iter_unpack('<i',blob[:len(blob)//4*4])) if base+4*i+delta==first
        and blob[4*i:4*i+36]==jump_table(token,bindings['token'],base+4*i))
    plain = {k:rel.get(x,x) for k,x in bindings.items()}
    plain.update(hash=hash_fn,probe=probe)
    return bindings,dict(personality=personality,pool=pool,vectors=vectors,resolved=plain)


def unwind(mem,src,target,dst,personality):
    cie = bytearray(frame(mem,src,'cie'))
    fde = bytearray(frame(mem,src,'fde'))
    other = frame(target,dst,'fde')
    assert cie[18]==0x9b and fde[16]==4
    for data,f in ((mem,src),(target,dst)):
        assert relative(data,f['fde']+8)-4==f['start']
        assert relative(data,f['fde']+17)-4==f['lsda']
        assert f['fde']+4-struct.unpack('<I',read(data,f['fde']+4,4))[0]==f['cie']
    struct.pack_into('<i',cie,19,personality-dst['cie']-19)
    struct.pack_into('<Ii',fde,4,dst['fde']+4-dst['cie'],dst['start']-dst['fde']-8)
    struct.pack_into('<i',fde,17,dst['lsda']-dst['fde']-17)
    assert cie==frame(target,dst,'cie')
    extra = len(fde)-len(other)
    assert extra in (0,4) and fde[4:]==other[4:]+bytes(extra)
    p = src['lsda']
    header = read(mem,p,4)
    assert header in (b'\xff\xff\x01\x1c',b'\xff\x9b\x29\x01',b'\xff\x9b\x2d\x01',b'\xff\x9b\x15\x01')
    n = 4+header[3] if header[1]==255 else 3+header[2]
    lsda = read(mem,p,n)
    assert lsda==read(target,dst['lsda'],n)
    return dict(cie=cie.hex(),placed_fde=fde.hex(),target_fde=other.hex(),
                extra_dw_cfa_nops=extra,lsda=lsda.hex())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs',nargs=2,type=Path)
    parser.add_argument('--write',action='store_true')
    args = parser.parse_args()
    mem,models = build(args.dirs[0])
    assert (mem,models)==build(args.dirs[1])
    data = v.load_target()
    fs = extents(data)
    print(v.TARGET_SHA256,'two equal builds',v.sha(mem))
    text = ELFFile(io.BytesIO(data)).get_section_by_name('.text')
    blank = bytearray(data)
    for a,n in [(SEED,695),(ABI,389)]:
        assert fs[a]['end']==a+n
        off = a-text['sh_addr']+text['sh_offset']
        blank[off:off+n] = bytes(n)
    dest,proof = predict(bytes(blank),fs,models)
    print('bindings',{k:hex(x) for k,x in dest.items()})
    # Neither prior object is a placement input.
    assert models['seed']['body']==(WORK/'RE-007-node115-vaults-identity-batch-1/bodies.bin').read_bytes()[:695]
    assert models['encode']['body']==(WORK/'RE-001-i3925-vaults-subaccount-abi-encode/bodies.bin').read_bytes()
    obj,packed = b'',b''
    addresses = dict(seed=SEED,encode=ABI,token=dest['token'],vector=dest['vector'])
    for key,d in models.items():
        a = addresses[key] if key in addresses else proof['resolved'][key]
        body,slots = d.pop('body'),d['slots']
        n = len(body)
        target = read(data,a,n)
        assert fs[a]['end']==a+n and masked(body,slots,target)
        assert all(r['type'] in (2,4,9) and r['addend']==-4 for r in slots)
        assert all(body[r['offset']:r['offset']+4]==bytes(4) for r in slots)
        mask = v.mask_of(slots)
        assert 4*len(slots)==len(mask)
        before = sum(x==y for x,y in zip(body,target))
        d.update(start=a,end=a+n,offset=len(obj),object_sha256=v.sha(body),
                 target_sha256=v.sha(target),target_frame=fs[a],raw_before=before)
        obj += body
        if key not in addresses:
            d['observed_targets'] = [relative(data,a+r['offset']) for r in slots]
            print(key,hex(a),before,n,'fields',len(slots),'masked hits',len(proof['pool'][key]))
            continue
        assert hits(data,fs,body,slots)==proof['pool'].get(key,[a])
        code = place(body,slots,a,dest)
        assert code==target and hits(data,fs,code,[])==[a]
        assert not masked(body,slots,target[:-1]) and not masked(body,slots,read(data,a+1,n))
        for j in range(n):
            bad = bytearray(target)
            bad[j] ^= 1
            assert masked(body,slots,bad)==(j in mask) and code!=bad
        for r in slots:
            role = r['role']
            assert place(body,slots,a,dest | {role:dest[role]+1})!=target
            for x in proof['pool'].get(role,[]):
                if r['type']==4 and x!=dest[role]:
                    assert place(body,slots,a,dest | {role:x})!=target
        saved = unwind(mem,d['frame'],data,fs[a],proof['personality'])
        d.update(unwind=saved,placed_offset=len(packed),placed_sha256=v.sha(code),raw_after=n)
        packed += code
        print(key,hex(a),hex(a+n),before,'->',n,'raw','fields',len(slots),
              'LSDA',len(saved['lsda'])//2,'bytes, extra FDE nops',saved['extra_dw_cfa_nops'])
    print('wrong bindings, alternative direct callees, shifts, truncation and single-bit changes rejected')
    doc = dict(target_sha256=v.TARGET_SHA256,models=models,dest=dest,proof=proof)
    files = {'object.bin':obj,'placed.bin':packed,
             'records.json':(json.dumps(doc,sort_keys=True,indent=1)+'\n').encode()}
    for name,b in files.items():
        if args.write:
            (HERE/name).write_bytes(b)
        assert (HERE/name).read_bytes()==b


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('run with assertions enabled')
    main()

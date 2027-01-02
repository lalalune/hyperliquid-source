"""RE-010 #3925. Place the subaccount rename and validation FDEs together."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
WORK = Path('research/work-items')
base = runpy.run_path(str(WORK/'RE-001-i3925-vaults-subaccount-modify-cleanup/verify.py'))
lib = runpy.run_path(str(WORK/'RE-010-i3925-vaults-visitors/check.py'))
v, extents, frame, refs, read, one, relative, masked, hits, place = (
    lib[k] for k in 'v extents frame refs read one relative masked hits place'.split())
MOD, VALID = 0x366b0d0, 0x366b350
NAMES = {MOD:'modify_sub_account', VALID:'validate_name'}
SIZES = {MOD:640, VALID:425}
CREATE = 0x366a620
ROLES = {MOD:['get_mut','sdallocx','validate_name','sdallocx','sdallocx','sdallocx','Resume'],
         VALID:['to_lowercase','3get17','to_lowercase','to_lowercase','bcmp']+['sdallocx']*4+['Resume']}


def build(root):
    path = root/'x86_64-unknown-linux-gnu/release'
    mem = (path/'hl_i3925_b1_bin').read_bytes()
    elf = ELFFile(io.BytesIO(mem))
    syms = elf.get_section_by_name('.symtab')
    fs = extents(mem)
    result = {}
    for a,name in NAMES.items():
        sym, = [s for s in syms.iter_symbols() if name in s.name and s['st_info']['type']=='STT_FUNC']
        q = sym['st_value']
        assert sym['st_size'] == fs[q]['end']-q == SIZES[a]
        for obj in sorted((path/'deps').glob('hl_i3925_b1_bin-*.rcgu.o')):
            data = obj.read_bytes()
            if sym.name.encode() not in data:
                continue
            o = ELFFile(io.BytesIO(data))
            tab = o.get_section_by_name('.symtab')
            for s in tab.get_symbol_by_name(sym.name) or []:
                if not s['st_size']:
                    continue
                assert a not in result
                section = o.get_section(s['st_shndx'])
                assert s['st_value']==0 and section.data_size==s['st_size']==SIZES[a]
                rs = []
                rela = o.get_section_by_name('.rela'+section.name)
                for r, role in zip(rela.iter_relocations(), ROLES[a], strict=True):
                    ref = tab.get_symbol(r['r_info_sym'])
                    symbol = ref.name or o.get_section(ref['st_shndx']).name
                    assert role in symbol and r['r_addend']==-4
                    assert r['r_info_type']==(9 if role in ('to_lowercase','bcmp','sdallocx') else 4)
                    rs.append(dict(offset=r['r_offset'], type=r['r_info_type'], addend=-4,
                                   symbol=symbol, role=role))
                assert masked(section.data(), rs, read(mem,q,SIZES[a]))
                result[a] = (sym.name, section.data(), rs, fs[q])
    assert result[MOD][2][2]['symbol'] == '.text.'+result[VALID][0]
    assert relative(mem,result[MOD][3]['start']+result[MOD][2][2]['offset']) == result[VALID][3]['start']
    return mem, result


def predict(mem, fs):
    assert all(read(mem,a,n)==bytes(n) for a,n in SIZES.items())
    rel = refs(mem)
    cs = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    cs.detail = True

    def size(a):
        return fs[a]['end']-a if a in fs else 0

    def edges(a):
        assert a not in SIZES
        for i in cs.disasm(read(mem,a,size(a)),a):
            if 'rip' in i.op_str:
                yield i.address, i.address+i.size+i.disp
            elif i.mnemonic=='call' and i.operands[0].type==capstone.CS_OP_IMM:
                yield i.address, i.operands[0].imm

    caller = dict(edges(0x2c03970))
    assert caller[0x2c03e05]==0x64e6a58 and rel[caller[0x2c03e05]]==MOD
    src = dict(edges(CREATE))
    assert size(CREATE)==1649 and src[0x366a988]==VALID
    drop = one(x for x in src.values() if list(src.values()).count(x)==4 and size(rel.get(x))==165)
    resume = src[0x366ac8c]
    assert read(mem,resume,2)==b'\xff\x25'
    elf = ELFFile(io.BytesIO(mem))
    def imported(section, kind, name):
        table = elf.get_section_by_name(section)
        symbols = elf.get_section(table['sh_link'])
        return one(r['r_offset'] for r in table.iter_relocations()
                   if r['r_info_type']==kind and symbols.get_symbol(r['r_info_sym']).name==name)
    assert relative(mem,resume+2) == imported('.rela.plt',7,'_Unwind_Resume')
    lower = one(slot for slot,fn in rel.items() if size(fn)==3233)
    get = one(x for x in src.values() if size(x)==205)
    common = one(x for _,x in edges(get) if size(x)==363)
    assert common in src.values()
    probe = one(x for _,x in edges(get) if size(x)==300)
    pool = {a:dict(edges(a)) for a in fs if size(a)==205}
    family = {a:set(e.values()) for a,e in pool.items() if common in e.values()}
    assert len(family)==7
    same_probe = sorted(a for a,e in family.items() if probe in e)
    loc = one(x for _,x in edges(get) if x in rel and read(mem,x+8,16)==struct.pack('<QII',57,762,26))
    assert read(mem,rel[loc],57).endswith(b'/src/map.rs')
    other = loc+24
    assert rel[other]==rel[loc] and read(mem,other+8,16)==struct.pack('<QII',57,820,30)
    mutable = one(a for a in same_probe if other in family[a])
    assert len(same_probe)==3 and mutable!=get
    dest = {'get_mut':mutable, '3get17':get, 'validate_name':VALID, 'sdallocx':drop,
            'Resume':resume, 'to_lowercase':lower, 'bcmp':imported('.rela.dyn',6,'bcmp')}
    personality = relative(mem,fs[CREATE]['cie']+19)-4
    assert rel[personality]==0x5cad7b0
    return dest, dict(candidates=same_probe, family={k:sorted(e) for k,e in family.items()},
                      locations=[loc,other], lower=rel[lower], release=rel[drop], personality=personality)


def unwind(mem, src, target, dst, personality):
    cie = bytearray(frame(mem,src,'cie'))
    fde = bytearray(frame(mem,src,'fde'))
    assert cie[18]==0x9b and fde[16]==4
    for data,f in ((mem,src),(target,dst)):
        assert relative(data,f['fde']+8)-4==f['start']
        assert relative(data,f['fde']+17)-4==f['lsda']
        assert f['fde']+4-struct.unpack('<I',read(data,f['fde']+4,4))[0]==f['cie']
    struct.pack_into('<i',cie,19,personality-dst['cie']-19)
    struct.pack_into('<Ii',fde,4,dst['fde']+4-dst['cie'],dst['start']-dst['fde']-8)
    struct.pack_into('<i',fde,17,dst['lsda']-dst['fde']-17)
    assert cie==frame(target,dst,'cie') and fde==frame(target,dst,'fde')
    header = read(mem,src['lsda'],4)
    assert header[:3]==b'\xff\xff\x01' and header[3]<128
    table = read(mem,src['lsda'],4+header[3])
    assert table==read(target,dst['lsda'],len(table))
    def sites(data,f):
        q = f['start']
        _, calls, _ = base['decode_fde'](data,q)
        return [(a-q,n,p-q if p else 0) for a,n,p in calls]
    calls = sites(mem,src)
    assert calls==sites(target,dst)
    return dict(cie=cie.hex(),fde=fde.hex(),lsda=table.hex(),sites=calls)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('root',type=Path)
    parser.add_argument('--write',action='store_true')
    args = parser.parse_args()
    mem, models = build(args.root/'b1')
    assert (mem,models)==build(args.root/'b2')
    data = v.load_target()
    fs = extents(data)
    text = ELFFile(io.BytesIO(data)).get_section_by_name('.text')
    blank = bytearray(data)
    for a,n in SIZES.items():
        assert fs[a]['end']==a+n
        off = a-text['sh_addr']+text['sh_offset']
        blank[off:off+n] = bytes(n)
    dest, proof = predict(bytes(blank),fs)
    # Cross-check separate builds after prediction. These supply no placement inputs.
    helpers = {}
    for addr,packet,offset in [
            (dest['3get17'],'indexmap-vector-reads-link',349),
            (dest['get_mut'],'indexmap-vector-reads-link',904),
            (0x4717440,'indexmap-hash-calls-link',734),
            (0x3ee6c20,'hashbrown-raw-link',3254),
            (proof['lower'],'thinlto-constant-references',0),
            (proof['release'],'jemalloc-source-link',84307)]:
        path = WORK/('RE-002-node115-'+packet)/'linked-code.bin'
        n = fs[addr]['end']-addr
        content = path.read_bytes()[offset:offset+n]
        slots = []
        actual = read(data,addr,n)
        if addr == proof['lower']:
            source = json.loads(path.with_name('linked-comparison.json').read_bytes())
            slots = source['records'][0]['relocations']
            assert len(slots) == 9 and all(r['width']==4 for r in slots) and content!=actual
        assert masked(content,slots,actual)
        helpers[addr] = dict(path=str(path),offset=offset,length=n,sha256=v.sha(content),
                             raw_equal=content==actual,slots=slots)
    print(v.TARGET_SHA256,'two identical builds',v.sha(mem))
    print('separate helper builds',len(helpers),sum(x['length'] for x in helpers.values()),'bytes')
    print('map candidates',list(map(hex,proof['candidates'])),{k:hex(x) for k,x in dest.items()})
    old = (WORK/'RE-007-node115-vaults-identity-batch-1/bodies.bin').read_bytes()
    assert models[VALID][1]==old[695:1120]
    obj, packed, rows = b'', b'', []
    for a,n in SIZES.items():
        name,b,rs,src = models[a]
        raw = read(data,a,n)
        assert hits(data,fs,b,rs)==[a]
        code = place(b,rs,a,dest)
        assert code==raw and hits(data,fs,code,[])==[a]
        assert not masked(b,rs,raw[:-1]) and not masked(b,rs,read(data,a+1,n))
        mask = v.mask_of(rs)
        for j in range(n):
            bad = bytearray(raw)
            bad[j] ^= 1
            assert masked(b,rs,bad)==(j in mask)
        for r in rs:
            k = r['role']
            assert place(b,rs,a,dest | {k:dest[k]+1})!=raw
        if a==MOD:
            for x in proof['candidates']:
                assert (place(b,rs,a,dest | {'get_mut':x})==raw)==(x==dest['get_mut'])
        saved = unwind(mem,src,data,fs[a],proof['personality'])
        before = sum(x==y for x,y in zip(b,raw))
        print(hex(a),hex(a+n),len(rs),'fields',before,'->',n,'raw',v.sha(code),'sites',saved['sites'])
        rows.append(dict(start=a,end=a+n,offset=len(obj),symbol=name,source_frame=src,target_frame=fs[a],
                         fields=rs,object_sha256=v.sha(b),placed_sha256=v.sha(code),unwind=saved,
                         raw_before=before,raw_after=n))
        obj += b
        packed += code
    print('wrong bindings, alternate lookups, shifts, truncation and non-field corruption rejected')
    doc = dict(target_sha256=v.TARGET_SHA256,proof=proof,dest=dest,helpers=helpers,records=rows)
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

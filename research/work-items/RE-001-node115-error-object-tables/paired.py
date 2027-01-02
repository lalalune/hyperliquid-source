"""Cross-check two #115 ErrorObject table families with the locked upstream type."""
import os
from replay import (ELFFile, HERE, SHA, delta, ends, frames, img, io, json, hashlib,
                    Path, read, struct, subprocess, sys, tempfile, unwind, eh_frame_records)


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


PACKETS = Path('research/work-items')
RPC = PACKETS / 'RE-002-node115-dep-vendored-crates-jsonrpsee-types-proof'
JSON = PACKETS / 'RE-002-node115-json-variant-debug-link/probe'
DROPS = (0x16ba050,0x5bd79f0)
PRIMARY = (0x64094b8,0x64bebe8)
# In order of primary-table relocations, skipping the secondary table itself.
METHODS = (
    (DROPS[0],0x16bfe00,0x2f1ee20,0x16bb5b0,0x16bb5d0,0x16bb590,0x1704b60,0x16bb5c0),
    (DROPS[1],0x5bd7cf0,0x2f1ee20,0x5bd7ac0,0x5bd7ae0,0x5bd7ab0,0x5bddb20,0x5bd7ad0),
)
ROLES = ('drop_in_place','Debug','Display','source','type_id','description','cause','provide')
FIELDS = (
    ((0x6409420,0,0x16bfbb0),(0x6409440,0x16b9a60,0x16ea530),(0x6409460,0,0x172e950)),
    ((0x64becb0,0,0x5bd7af0),(0x64becd0,0x5bd79d0,0x5bdace0),(0x64becf0,0,0x5bd9800)),
)
ID = 0x4526c0
FRONT = {a for row in METHODS for a in row}
frames.update({r['start']:r for r in eh_frame_records(img.data)[1] if r['start'] in FRONT})


def build_deps():
    flags=[]
    for path,name,digest in [
            (RPC,'jsonrpsee_types','06307a0ee2174f085f6a3cd114bf10d44f0cbe4e3050fee0c52635762de5ca8f'),
            (JSON,'tikv_jemallocator','ca5f4f19f424a22a4b6db3525e96823a4fc350a049cf6c305da5259ebd274c35')]:
        assert hashlib.sha256((path/'Cargo.lock').read_bytes()).hexdigest()==digest
        out=Path('work/paired')/name
        env=os.environ.copy()
        if path==RPC:
            env.update(CARGO_PROFILE_RELEASE_LTO='thin',CARGO_PROFILE_RELEASE_STRIP='symbols',
                       CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS='true')
        subprocess.run(['cargo','+1.95.0','build','--release','--offline','--locked','-j3',
                        '--manifest-path',path/'Cargo.toml','--target-dir',out],check=True,env=env)
        deps=(out/'release/deps').resolve()
        lib,=deps.glob('lib'+name+'-*.rlib')
        flags.extend(['-L','dependency='+str(deps),'--extern',name+'='+str(lib)])
    return flags


def build(flags):
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        subprocess.run(['rustc','+1.95.0','--edition=2021','-Copt-level=3','-Coverflow-checks=yes',
                        '-Clto=thin','-Csave-temps','-Ccodegen-units=16',*flags,HERE/'locked.rs'],
                       cwd=tmp,check=True)
        return [p.read_bytes() for p in sorted(Path(tmp).glob('locked.*.rcgu.o'))
                if p.name.split('.')[1].split('-')[0] in ('locked','jsonrpsee_types','core')]


def rels(elf,sec):
    r=elf.get_section_by_name('.rela'+sec.name)
    return list(r.iter_relocations()) if r is not None else []


def callers():
    # Start from the two constructor LEAs, independently of the registry.
    sites=[]
    for start,pc,store,call,base,drop in [
            (0x16bffa0,0x16c04e1,'48894710',0x16c0589,PRIMARY[0],DROPS[0]),
            (0x5bd74a0,0x5bd784a,'49894610',0x5bd7977,PRIMARY[1],DROPS[1])]:
        assert start<=pc<call<ends[start]
        assert read(pc,3)==bytes.fromhex('488d05') and delta(read(pc,7),pc,3)==base
        assert read(pc+7,4)==bytes.fromhex(store)
        assert read(call,1)==bytes([232]) and delta(read(call,5),call,1)==drop
        assert {s for s,a in img.relative.items() if a==drop}=={base,base-32}
        sites.append([hex(x) for x in (start,ends[start],pc,base,call,drop)])
    # Find all complete bodies with this load shape and this constant.
    shape=read(METHODS[0][4],14)
    def same_load(buf,a):
        return len(buf)==14 and buf[:6]+buf[10:]==shape[:6]+shape[10:] and delta(buf,a,6)==ID
    ids={a for a,b in ends.items() if b-a==14 and same_load(read(a,14),a)}
    assert ids=={row[4] for row in METHODS}
    assert {s for s,a in img.relative.items() if a in ids}=={base+56 for base in PRIMARY}
    assert not same_load(shape,METHODS[1][4])
    assert read(ID,16).hex()=='67ca9ee6b1fdc2c5df25dc7b1896b99d'
    return sites


def check(objects):
    elfs=[ELFFile(io.BytesIO(raw)) for raw in objects]
    main,=[e for e in elfs if e.get_section_by_name('.text.erase')]
    definitions={}
    for elf in elfs:
        for sym in elf.get_section_by_name('.symtab').iter_symbols():
            if sym.name and type(sym['st_shndx']) is int and sym['st_info']['bind']!='STB_LOCAL':
                definitions.setdefault(sym.name,[]).append((elf,sym))

    def resolve(elf,r):
        sym=elf.get_section_by_name('.symtab').get_symbol(r['r_info_sym'])
        if sym['st_shndx']=='SHN_UNDEF':
            (elf,sym),=definitions[sym.name]
        sec=elf.get_section(sym['st_shndx'])
        return elf,sec,sym['st_value']

    def table(e,section,va,offsets):
        assert section.data()==read(va,section.data_size) and section.data_size==max(offsets)+8
        rows=rels(e,section)
        assert [r['r_offset'] for r in rows]==offsets
        assert _strict_all(r['r_info_type']==1 and r['r_addend']==0 for r in rows)
        assert [j for j in range(0,section.data_size,8) if va+j in img.relative]==offsets
        return {r['r_offset']:resolve(e,r) for r in rows}

    load,=rels(main,main.get_section_by_name('.text.erase'))
    assert load['r_info_type']==2 and load['r_addend']==-4
    e,t,pos=resolve(main,load)
    assert not pos and struct.unpack_from('<QQ',t.data(),8)==(56,8)
    records={}
    type_ids=set()
    for side,base in enumerate(PRIMARY):
        offsets=[0,24,32,40,48,56,64,72,80]
        slots=table(e,t,base,offsets)
        up,display,pos=slots.pop(40)
        assert not pos and img.relative[base+40]==base-32
        second=table(up,display,base-32,[0,24])
        for i,j in [(0,0),(24,32)]:
            assert second[i][1].name==slots[j][1].name
            assert img.relative[base-32+i]==img.relative[base+j]
        assert slots[48][1].name!=slots[72][1].name
        for (index,(elf,sec,pos)),a,role in zip(slots.items(),METHODS[side],ROLES,strict=True):
            assert img.relative[base+index]==a and not pos and role in sec.name
            if index<40:
                assert 'jsonrpsee_types..error..ErrorObject' in sec.name
            if a in records:
                assert index==32 and records[a]['section']==sec.name
                continue
            source=sec.data()
            target=read(a,ends[a]-a)
            assert len(target)==len(source)
            fn,=[s for s in elf.get_section_by_name('.symtab').iter_symbols()
                 if s['st_info']['type']=='STT_FUNC' and s['st_shndx']==elf.get_section_index(sec.name)]
            assert fn['st_size']==len(source) and fn['st_value']==0
            literals=(0x47c3b1,0x47c3bc,0x47c283) if not side else (0x941097,0x9410a2,0x941018)
            fields=FIELDS[side]
            dests={0:[0x64df4a0]*2,24:[literals[0],0x459e80,fields[0][0],0x64dfad0,literals[1],
                   fields[1][0],0x45a158,fields[2][0],0x46e92e,0x46e84c],
                   32:[0x2f1ea20,0x43b857,0x64df6f0],56:[ID],64:[literals[2]]}.get(index,[])
            binds=[]
            excluded=set()
            for r,d in zip(rels(elf,sec),dests,strict=True):
                off=r['r_offset']
                assert r['r_addend']==-4 and delta(target,a,off)==d
                sym=elf.get_section_by_name('.symtab').get_symbol(r['r_info_sym'])
                got={0x64df4a0:('_rjem_sdallocx',0x635de30),0x64dfad0:('DebugStruct5field',0x167d950),
                     0x64df6f0:('fmt5write',0x1680500)}
                assert r['r_info_type']==(9 if d in got else 2)
                info=[off,r['r_info_type'],hex(d)]
                if d in got:
                    tag,callee=got[d]
                    assert tag in sym.name and img.relative[d]==callee in ends
                    info.append(hex(callee))
                else:
                    unit,data,start=resolve(elf,r)
                    if d==ID:
                        value=data.data()[start:start+16]
                        assert len(value)==16 and value!=read(ID,16)
                        type_ids.add(value.hex())
                    elif d==0x2f1ea20:
                        assert 'Debug' in data.name and len(data.data())==ends[d]-d
                    elif d in [p for p,_,_ in fields]:
                        _,drop,method=next(row for row in fields if row[0]==d)
                        assert not start
                        fs=table(unit,data,d,[0,24] if drop else [24])
                        assert 'Debug' in fs[24][1].name and img.relative[d+24]==method
                        if drop:
                            assert 'drop_in_place' in fs[0][1].name and img.relative[d]==drop
                        info.extend([hex(drop),hex(method)])
                    else:
                        n={literals[0]:11,literals[1]:7,literals[2]:40,0x459e80:4,0x45a158:4,
                           0x46e92e:2,0x46e84c:1,0x43b857:2}[d]
                        assert data.data()[start:start+n]==read(d,n)
                binds.append(info)
                excluded.update(range(off,off+4))
            def valid(buf):
                return len(buf)==len(source) and all(i in excluded or x==y for i,(x,y) in
                    enumerate(zip(buf,source))) and all(delta(buf,a,row[0])==int(row[2],16) for row in binds)
            assert valid(target) and not valid(target[:-1])
            for offset in [0]+[row[0] for row in binds]:
                bad=bytearray(target)
                bad[offset]^=1
                assert not valid(bad)
            raw=sum(x==y for x,y in zip(source,target))
            print(hex(a),role,len(source),raw,len(source)-len(excluded),len(binds))
            records[a]=dict(start=hex(a),end=hex(ends[a]),section=sec.name,role=role,raw=raw,
                            source=source.hex(),target=target.hex(),fields=binds,cfi=unwind(elf,sec,a))
    assert set(records)==FRONT and len(records)==15 and len(type_ids)==1
    return dict(sha256=SHA,sites=callers(),source_id=type_ids.pop(),target_id=read(ID,16).hex(),rows=list(records.values()))


if __name__=='__main__':
    flags=build_deps()
    obj=build(flags)
    assert obj==build(flags)
    result=check(obj)
    path=HERE/'paired.json'
    if sys.argv[1:]==['--write']:
        path.write_text(json.dumps(result,indent=2)+'\n')
    else:
        assert result==json.loads(path.read_bytes())

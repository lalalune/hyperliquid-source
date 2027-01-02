"""Resolve the three storage allocations reached by the Error table scan."""
from replay import (ELFFile, HERE, SHA, delta, ends, frames, img, io, json, hashlib,
                    Path, read, struct, subprocess, sys, tempfile, unwind, eh_frame_records)
import os


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


PROBE=Path('research/work-items/RE-002-node115-url-source-link/probe')
DISPLAY=0x5d0a2e0
SITES=[(0x63f9948,0x14cace0,0x464cb0,0x14cb624),
       (0x640a1f0,0x16d4180,0x47cef0,0x16d44f4),
       (0x64446b0,0x2a00bb0,0x602db0,0x2a01824)]
frames.update({r['start']:r for r in eh_frame_records(img.data)[1]
               if r['start'] in [DISPLAY]+[s[1] for s in SITES]})


def build():
    path=Path('work/paired/url/release/deps').resolve()
    lib,=path.glob('liburl-*.rlib')
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        subprocess.run(['rustc','+1.95.0','--edition=2021','-Copt-level=3','-Coverflow-checks=yes',
           '-Clto=thin','-Csave-temps','-Ccodegen-units=16','--extern','url='+str(lib),
           '-L','dependency='+str(path),HERE/'url_error.rs'],cwd=tmp,check=True)
        return [p.read_bytes() for p in sorted(Path(tmp).glob('url_error.url*.rcgu.o'))]


def rels(elf,sec):
    return list(elf.get_section_by_name('.rela'+sec.name).iter_relocations())


def section(elf,r):
    sym=elf.get_section_by_name('.symtab').get_symbol(r['r_info_sym'])
    return elf.get_section(sym['st_shndx']),sym['st_value']


def compare(elf,sec,a,refs):
    source=sec.data()
    target=read(a,ends[a]-a)
    sym,=[s for s in elf.get_section_by_name('.symtab').iter_symbols() if
          s['st_info']['type']=='STT_FUNC' and s['st_shndx']==elf.get_section_index(sec.name)]
    assert sym['st_value']==0 and sym['st_size']==len(target)==len(source)
    assert 'url..parser..ParseError' in sym.name
    fields={}
    for r,dst in zip(rels(elf,sec),refs,strict=True):
        assert r['r_info_type']==2 and r['r_addend']==-4
        fields[r['r_offset']]=dst
    ignored={i for off in fields for i in range(off,off+4)}
    def accepts(body):
        return (len(body)==len(source) and all(i in ignored or x==y for i,(x,y) in enumerate(zip(source,body)))
                and all(delta(body,a,off)==dst for off,dst in fields.items()))
    assert accepts(target) and not accepts(target[:-1])
    for i in [0,*fields]:
        bad=bytearray(target)
        bad[i]^=1
        assert not accepts(bad)
    raw=sum(x==y for x,y in zip(source,target))
    print(hex(a),len(source),'raw',raw,'fixed',len(source)-len(ignored),'fields',len(fields))
    return dict(start=hex(a),end=hex(ends[a]),symbol=sym.name,source=source.hex(),target=target.hex(),
                fields={str(k):hex(v) for k,v in fields.items()},raw=raw,cfi=unwind(elf,sec,a))


def run():
    assert hashlib.sha256((PROBE/'Cargo.lock').read_bytes()).hexdigest()=='cb2e26304828c0b73aba301b642477ac64251851caa74499d3cbe00e4776c9b1'
    env=dict(os.environ,CARGO_PROFILE_RELEASE_LTO='thin',CARGO_PROFILE_RELEASE_STRIP='symbols',
             CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS='true')
    subprocess.run(['cargo','+1.95.0','build','--release','--locked','--offline','-j3',
                    '--manifest-path',PROBE/'Cargo.toml','--target-dir','work/paired/url'],env=env,check=True)
    objects=build()
    assert objects==build()
    elfs=[ELFFile(io.BytesIO(x)) for x in objects]
    e,=[u for u in elfs if u.get_section_by_name('.text.erase')]
    load,=rels(e,e.get_section_by_name('.text.erase'))
    table,pos=section(e,load)
    assert pos==0 and load['r_info_type']==2 and load['r_addend']==-4
    slots={r['r_offset']:r for r in rels(e,table)}
    assert list(slots)==list(range(24,88,8))
    assert _strict_all(r['r_info_type']==1 and r['r_addend']==0 for r in slots.values())
    debug,pos=section(e,slots[24])
    assert not pos and 'Debug' in debug.name
    secondary,pos=section(e,slots[40])
    sd,=rels(e,secondary)
    assert not pos and sd['r_offset']==24 and sd['r_info_sym']==slots[32]['r_info_sym']
    name=e.get_section_by_name('.symtab').get_symbol(slots[32]['r_info_sym']).name
    assert 'Display' in name
    de,=[u for u in elfs if u.get_section_by_name('.text.'+name)]
    display=de.get_section_by_name('.text.'+name)
    lengths,names=[section(e,r)[0] for r in rels(e,debug)]
    assert lengths.data_size==80 and names.data_size==40
    sizes=struct.unpack('<10Q',lengths.data())
    type_fn,_=section(e,slots[56])
    r,=rels(e,type_fn)
    data,pos=section(e,r)
    src_id=data.data()[pos:pos+16]
    target_id=read(0x453330,16)
    assert len(src_id)==16 and src_id!=target_id
    survey=json.loads((HERE/'tables.json').read_bytes())
    assert survey['sha256']==SHA
    assert [int(row[0],16) for row in survey['groups'][target_id.hex()]]==[s[0] for s in SITES]
    rows=[]
    for base,a,p,pc in SITES:
        assert read(pc,3)[:2] in (b'\x48\x8d',b'\x4c\x8d') and delta(read(pc,7),pc,3)==base
        assert table.data()==read(base,88) and secondary.data()==read(base-32,32)
        assert img.relative[base+40]==base-32 and img.relative[base+24]==a
        assert img.relative[base+32]==img.relative[base-8]==DISPLAY
        assert delta(read(img.relative[base+56],14),img.relative[base+56],6)==0x453330
        assert read(p,80)==lengths.data()
        strings=[]
        for i,r in enumerate(rels(e,names)):
            assert r['r_info_type']==2 and r['r_offset']==r['r_addend']==4*i
            literal,pos=section(e,r)
            addr=p+80+struct.unpack('<i',read(p+80+4*i,4))[0]
            text=literal.data()[pos:pos+sizes[i]]
            assert len(text)==sizes[i] and text==read(addr,sizes[i]) and text!=read(addr+1,sizes[i])
            strings.append([hex(addr),text.decode()])
        assert len(strings)==10 and strings[0][1]=='EmptyHost' and strings[-1][1]=='Overflow'
        assert all(read(p,80)!=read(x,80) for x in (0x7bd860,0x7d36b8))
        rows.append(dict(**compare(e,debug,a,[p,p+80]),names=strings,lea=hex(pc),base=hex(base)))
    first,*parts=rels(de,display)
    jumps,pos=section(de,first)
    assert not pos and jumps.data_size==40
    jump_table=0x950354
    arms=[]
    for i,r in enumerate(rels(de,jumps)):
        assert r['r_offset']==4*i and r['r_info_type']==2 and section(de,r)[0].name==display.name
        arm=DISPLAY+r['r_addend']-4*i
        assert DISPLAY<=arm<ends[DISPLAY]
        assert jump_table+struct.unpack('<i',read(jump_table+4*i,4))[0]==arm
        arms.append(hex(arm))
    assert len(arms)==len(parts)==10
    texts=[]
    for r in parts:
        literal,pos=section(de,r)
        off=r['r_offset']
        addr=delta(read(DISPLAY,269),DISPLAY,off)
        assert display.data()[off+4]==0xba
        size=struct.unpack_from('<I',display.data(),off+5)[0]
        text=literal.data()[pos:pos+size]
        assert size>0 and len(text)==size and text==read(addr,size) and text!=read(addr+1,size)
        texts.append([addr,text.decode()])
    rows.append(dict(**compare(de,display,DISPLAY,[jump_table]+[a for a,_ in texts]),arms=arms,texts=texts))
    return dict(sha256=SHA,source_id=src_id.hex(),target_id=target_id.hex(),rows=rows)


if __name__=='__main__':
    result=run()
    path=HERE/'url_error.json'
    if sys.argv[1:]==['--write']:
        path.write_text(json.dumps(result,indent=2)+'\n')
    else:
        assert result==json.loads(path.read_bytes())

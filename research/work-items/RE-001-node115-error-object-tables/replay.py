"""Node 115 ErrorObject descriptor and Debug-method replay. Run from repo root."""
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-001-node115-fde-component-ownership')
from ownership import Image, TARGET, SHA, load_fdes

HERE = Path(__file__).resolve().parent
img = Image(TARGET.read_bytes())
if not (hashlib.sha256(img.data).hexdigest()==SHA=='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'):
    raise AssertionError()
ends = dict(load_fdes(img.data))


def read(a,n):
    off = img.offset(a)
    return img.data[off:off+n]


def dependencies():
    manifest=Path('research/work-items/RE-002-node115-json-variant-debug-link/probe/Cargo.toml')
    out=Path('work/json10/dep').resolve()
    subprocess.run(['cargo','+1.95.0','build','--locked','--offline','--release','-j3',
                    '--manifest-path',manifest,'--target-dir',out], check=True)
    deps=out/'release/deps'
    flags=['-L','dependency='+str(deps)]
    for name in ['tikv_jemallocator','serde_json']:
        lib,=deps.glob('lib'+name+'-*.rlib')
        flags.extend(['--extern',name+'='+str(lib)])
    return flags


def build(flags,units):
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        subprocess.run(['rustc','+1.95.0','--edition=2021','-Copt-level=3','-Coverflow-checks=yes',
                        '-Clto=thin','-Csave-temps',f'-Ccodegen-units={units}', *flags, HERE/'probe.rs'], cwd=tmp, check=True)
        objs = [p.read_bytes() for p in sorted(Path(tmp).glob('probe.probe*.rcgu.o'))]
        core, = Path(tmp).glob('probe.core*.rcgu.o')
        return [*objs,core.read_bytes()]


def delta(code,base,off):
    return base+off+4+struct.unpack_from('<i',code,off)[0]


sys.path.insert(0,'tools')
from fde_extents import eh_frame_records
frames={r['start']:r for r in eh_frame_records(img.data)[1] if r['start'] in
        (0x1686bd0,0x1686b70,0x168aa10,0x5bd7af0,0x5bd7cf0,0x5bd79d0,0x5bd79f0,0x5bd9800,0x5bdaac0,0x5bdace0,0x5bdb4f0,0x2f1ee20,0x2f1ea20,0x5bd7ab0,0x2f1ec20,0x2f1f3c0,0x2f1f520,0x2f1f5c0,0x2f1eb20)}


def unwind(elf,sec,a):
    info=frames[a]
    if not (info['lsda'] is None):
        raise AssertionError()
    frame=elf.get_section_by_name('.eh_frame').data()
    syms=elf.get_section_by_name('.symtab')
    places=[r['r_offset']-8 for r in elf.get_section_by_name('.rela.eh_frame').iter_relocations()
            if syms.get_symbol(r['r_info_sym'])['st_shndx']==elf.get_section_index(sec.name)]
    off, = places
    def record(data,pos):
        return data[pos:pos+4+struct.unpack_from('<I',data,pos)[0]]
    src=record(frame,off)
    dst=record(img.data,img.offset(info['fde']))
    source_cie=record(frame,off+4-struct.unpack_from('<I',src,4)[0])
    target_cie=record(img.data,img.offset(info['cie']))
    if not (source_cie==target_cie):
        raise AssertionError()
    same=src[:4]+src[12:]==dst[:4]+dst[12:]
    if a in (0x1704b60, 0x5bddb20, 0x5d0a2e0):
        # The cause and URL Display FDEs end in four extra DW_CFA_nop bytes.
        if not (not same and (len(src),len(dst))==(24,20)):
            raise AssertionError()
        if not (src[:4]==bytes.fromhex('14000000') and dst[:4]==bytes.fromhex('10000000')):
            raise AssertionError()
        if not (src[12:]==dst[12:]+bytes(4)==struct.pack("<I",ends[a]-a)+bytes(8)):
            raise AssertionError()
    else:
        if not (same):
            raise AssertionError((hex(a),src.hex(),dst.hex()))
    print(hex(a),'CFI',same,len(src),len(dst))
    return dict(fde=hex(info['fde']),cie=hex(info['cie']),source=src.hex(),target=dst.hex(),fixed=same)


references = {}


def bind(va,name):
    if not (name and references.setdefault(va,name)==name):
        raise AssertionError()


def compare(elf,sec,a,targets,core=None):
    source=sec.data()
    t=read(a,ends[a]-a)
    if not (len(t)==len(source)):
        raise AssertionError()
    syms=elf.get_section_by_name('.symtab')
    fn, = [s for s in syms.iter_symbols() if s['st_info']['type']=='STT_FUNC' and
           elf.get_section(s['st_shndx']).name==sec.name and s['st_size']==len(t)]
    if not (fn['st_value']==0):
        raise AssertionError()
    bind(a,fn.name)
    bindings=[]
    masked=set()
    for r,dst in zip(elf.get_section_by_name('.rela'+sec.name).iter_relocations(),targets,strict=True):
        off=r['r_offset']
        kind=r['r_info_type']
        if not (r['r_addend']==-4 and delta(t,a,off)==dst):
            raise AssertionError()
        if not (kind==(4 if dst in (0x5bdb4f0,0x5bdaac0,0x2f1f520) else 9 if dst in (0x64dfad0,0x64df6f0,0x64df4a0,0x64df700,0x64e21f0,0x64e02e0,0x64dfa00) else 2)):
            raise AssertionError()
        sym=syms.get_symbol(r['r_info_sym'])
        label=sym.name or elf.get_section(sym['st_shndx']).name.removeprefix('.text.')
        if dst==0x64df6f0:
            if not ('fmt5write' in label and img.relative[dst]==0x1680500 in ends):
                raise AssertionError()
        elif dst==0x2f1ea20:
            bind(dst,elf.get_section(sym['st_shndx']).name.removeprefix('.text.'))
        elif dst==0x45a128:
            data=elf.get_section(sym['st_shndx']).data()
            if not (data[sym['st_value']:][:4]==read(dst,4)==b'    '):
                raise AssertionError()
        elif dst==0x64dfad0:
            if not ('DebugStruct5field' in label and img.relative[dst]==0x167d950 in ends):
                raise AssertionError()
        elif dst in (0x64df4a0,0x64df700,0x64e21f0,0x64e02e0,0x64dfa00):
            token,va={
                0x64df4a0:('_rjem_sdallocx',0x635de30),
                0x64df700:('Debug3fmt',0x1689750),
                0x64e21f0:('serde_json..raw..RawValue',0x5c55df0),
                0x64e02e0:('Display3fmt',0x1688c00),
                0x64dfa00:('pad_integral',0x167e9d0)
            }[dst]
            if not (token in label and img.relative[dst]==va in ends):
                raise AssertionError()
        elif dst in (0x5bdb4f0,0x5bdaac0,0x2f1f520):
            bind(dst,label)
            if not ('Debug' in label and dst in ends):
                raise AssertionError()
        elif dst in (0x46e7c4,0x46e7c5,0x46e7c2,0x46e84d,0x46e92e,0x46e84c,0x455d40,0x450b60,0x4790cd):
            literal={0x46e7c4:b'(',0x46e7c5:b'(\n',0x46e7c2:b',\n',0x46e84d:b')',
                     0x46e92e:b' }',0x46e84c:b'}',0x455d40:b'0123456789abcdef',
                     0x450b60:b'0123456789ABCDEF',0x4790cd:b'0x'}[dst]
            definition, = core.get_section_by_name('.symtab').get_symbol_by_name(label)
            pos=definition['st_value']
            if not (definition['st_size']==len(literal)):
                raise AssertionError()
            if not (core.get_section(definition['st_shndx']).data()[pos:pos+len(literal)]==read(dst,len(literal))==literal):
                raise AssertionError()
        elif dst==0x64078f8:
            if not (img.within(dst,'.data.rel.ro')):
                raise AssertionError()
            if core is not None:
                define, = core.get_section_by_name('.symtab').get_symbol_by_name(label)
                if not (core.get_section(define['st_shndx']).name=='.data.rel.ro.'+label):
                    raise AssertionError()
        else:
            data=elf.get_section(sym['st_shndx'])
            x=data.data()[sym['st_value']:]
            if dst in (0x940e44,0x644b90):
                if not (len(x)==32):
                    raise AssertionError()
                jump = elf.get_section_by_name('.rela'+data.name)
                if not (jump.num_relocations()==8):
                    raise AssertionError()
                for tag,entry in enumerate(jump.iter_relocations()):
                    if not (entry['r_offset']==4*tag and entry['r_info_type']==2):
                        raise AssertionError()
                    if not (elf.get_section(syms.get_symbol(entry['r_info_sym'])['st_shndx']).name==sec.name):
                        raise AssertionError()
                    arm=a+entry['r_addend']-4*tag
                    if not (arm==dst+struct.unpack('<i', read(dst+4*tag,4))[0] and a<=arm<ends[a]):
                        raise AssertionError()
                if not (not a<=dst+struct.unpack('<i',read(dst+32,4))[0]<ends[a]):
                    raise AssertionError()
            elif dst in (0x6461b90,0x6461bb0,0x6461bd0):
                if not (x[:24]==read(dst,24)):
                    raise AssertionError()
                for v in elf.get_section_by_name('.rela'+data.name).iter_relocations():
                    if not (v['r_info_type']==1 and v['r_addend']==0):
                        raise AssertionError()
                    symbol=syms.get_symbol(v['r_info_sym'])
                    name=symbol.name or elf.get_section(symbol['st_shndx']).name.removeprefix('.text.')
                    bind(img.relative[dst+v['r_offset']],name)
                if not (img.relative[dst+24]=={0x6461b90:0x2f1ec20,0x6461bb0:0x2f1f5c0,0x6461bd0:0x2f1f3c0}[dst]):
                    raise AssertionError()
                if not (img.relative.get(dst)==(0x2f1eb20 if dst==0x6461bb0 else None)):
                    raise AssertionError()
            elif dst in (0x64becb0,0x64becd0,0x64becf0):
                if not (x[:24]==read(dst,24)):
                    raise AssertionError()
                method=img.relative[dst+24]
                if not (method=={0x64becb0:0x5bd7af0,0x64becd0:0x5bdace0,0x64becf0:0x5bd9800}[dst] in ends):
                    raise AssertionError()
                entries=list(elf.get_section_by_name('.rela'+data.name).iter_relocations())
                if not ([v['r_offset'] for v in entries]==([0,24] if dst==0x64becd0 else [24])):
                    raise AssertionError()
                for v in entries:
                    if not (v['r_info_type']==1 and v['r_addend']==0):
                        raise AssertionError()
                    symbol=syms.get_symbol(v['r_info_sym'])
                    name=symbol.name or elf.get_section(symbol['st_shndx']).name.removeprefix('.text.')
                    bind(img.relative[dst+v['r_offset']],name)
                if dst==0x64becd0:
                    if not (img.relative[dst]==0x5bd79d0):
                        raise AssertionError()
                else:
                    if not (dst not in img.relative):
                        raise AssertionError()
                rel=entries[-1]
                method_sym=syms.get_symbol(rel['r_info_sym'])
                if dst==0x64becb0:
                    if not ('probe..Code' in elf.get_section(method_sym['st_shndx']).name):
                        raise AssertionError()
            else:
                n={0x459e80:4,0x45a158:4,0x4536d0:16,0x45a0c0:4,0x459fb0:4}.get(dst,len(x))
                if not (n>0 and read(dst,n)==x[:n]):
                    raise AssertionError()
        masked.update(range(off,off+4))
        bindings.append([off,kind,hex(dst)])
    def accepted(b):
        return (len(b)==len(source) and all(i in masked or x==y for i,(x,y) in enumerate(zip(b,source)))
                and all(delta(b,a,o)==int(d,16) for o,k,d in bindings))
    if not (accepted(t) and not accepted(t[:-1])):
        raise AssertionError()
    for index in [0]+[b[0] for b in bindings]:
        wrong=bytearray(t)
        wrong[index]^=1
        if not (not accepted(wrong)):
            raise AssertionError()
    raw=sum(x==y for x,y in zip(t,source))
    print(hex(a),len(t),'raw',raw,'fixed',len(t)-len(masked),'fields',len(bindings))
    return dict(unwind=unwind(elf,sec,a),start=hex(a),end=hex(ends[a]),source=source.hex(),target=t.hex(),bindings=bindings,raw=raw)


def trait_tables(elf):
    syms=elf.get_section_by_name('.symtab')
    def section(rel):
        return elf.get_section(syms.get_symbol(rel['r_info_sym'])['st_shndx'])
    def entries(sec):
        return list(elf.get_section_by_name('.rela'+sec.name).iter_relocations())
    def descriptor(sec,base,expected):
        if not (sec.data()==read(base,sec.data_size)):
            raise AssertionError()
        if not (sec.data_size==max(expected)+8):
            raise AssertionError()
        if not (struct.unpack_from('<QQ',sec.data(),8)==(56,8)):
            raise AssertionError()
        result={}
        for r in entries(sec):
            i=r['r_offset']
            if not (r['r_addend']==0 and r['r_info_type']==1 and i not in result):
                raise AssertionError()
            if not (img.relative[base+i]==expected[i]):
                raise AssertionError()
            result[i]=section(r)
        if not (result.keys()==expected.keys()):
            raise AssertionError()
        return result
    load,=entries(elf.get_section_by_name('.text.erase'))
    if not (load['r_info_type']==2 and load['r_addend']==-4):
        raise AssertionError()
    if not (elf.get_section_by_name('.text.display').data().hex()=='4889f8488b5628c3'):
        raise AssertionError()
    primary={0:0x5bd79f0,24:0x5bd7cf0,32:0x2f1ee20,40:0x64bebc8,48:0x5bd7ac0,
             56:0x5bd7ae0,64:0x5bd7ab0,72:0x5bddb20,80:0x5bd7ad0}
    slots=descriptor(section(load),0x64bebe8,primary)
    secondary=descriptor(slots[40],0x64bebc8,{0:primary[0],24:primary[32]})
    if not (secondary[0].name==slots[0].name and secondary[24].name==slots[32].name):
        raise AssertionError()
    # The probe folds default source and cause. The node emits two bodies.
    if not (slots[48].name==slots[72].name):
        raise AssertionError()
    for off in [48,72,80]:
        a=primary[off]
        if not (slots[off].data()==read(a,ends[a]-a)):
            raise AssertionError()
    # A distinct crate identity must not be treated as a matched TypeId.
    r,=entries(slots[56])
    if not (r['r_offset']==6 and r['r_addend']==-4 and r['r_info_type']==2):
        raise AssertionError()
    src=slots[56].data()
    dst=read(primary[56],ends[primary[56]]-primary[56])
    if not (src[:6]+src[10:]==dst[:6]+dst[10:] and delta(dst,primary[56],6)==0x4526c0):
        raise AssertionError()
    sym=syms.get_symbol(r['r_info_sym'])
    ident=section(r).data()[sym['st_value']:][:16]
    if not (len(ident)==16 and ident!=read(0x4526c0,16)):
        raise AssertionError()
    print('Error -> Display: +40, two folded slots, TypeId unequal')
    return slots,dict(slots={str(i):[hex(primary[i]),s.name,s.data().hex()] for i,s in slots.items()},
                      source_id=ident.hex(),target_id=read(0x4526c0,16).hex())


def run():
    if not (ends[0x2b93430]==0x2b938b3 and ends[0x5bd74a0]==0x5bd79af):
        raise AssertionError()
    if not (read(0x2b93583,2)==bytes.fromhex('ff15')):
        raise AssertionError()
    if not (read(0x5bd784a,3)==bytes.fromhex('488d05')):
        raise AssertionError()
    if not (read(0x5bd7851,4)==bytes.fromhex('49894610')):
        raise AssertionError()
    if not (read(0x5bd7977,1)==bytes.fromhex('e8')):
        raise AssertionError()
    if not (img.relative[0x64e77e8]==0x5bd74a0):
        raise AssertionError()
    if not (delta(read(0x2b93583,6),0x2b93583,2)==0x64e77e8):
        raise AssertionError()
    if not (delta(read(0x5bd784a,7),0x5bd784a,3)==0x64bebe8):
        raise AssertionError()
    if not (delta(read(0x5bd7977,5),0x5bd7977,1)==0x5bd79f0):
        raise AssertionError()
    for p in [0x64bebe8,0x64bebc8]:
        if not (img.relative[p]==0x5bd79f0 and struct.unpack('<QQ',read(p+8,16))==(56,8)):
            raise AssertionError()
    if not (img.relative[0x64bec10]==0x64bebc8):
        raise AssertionError()
    if not (img.relative[0x64bebe0]==img.relative[0x64bec08]==0x2f1ee20):
        raise AssertionError()
    if not (img.relative[0x64bec00]==0x5bd7cf0):
        raise AssertionError()
    if not (ends[0x5bd79f0]==0x5bd7a3a):
        raise AssertionError()
    if not (ends[0x2f1ee20]==0x2f1ee5a):
        raise AssertionError()
    for pc in (0x5bd7a0b,0x5bd7a32):
        if not (delta(read(pc,6),pc,2)==0x64df4a0):
            raise AssertionError()
    if not (img.relative[0x64df4a0]==0x635de30):
        raise AssertionError()
    flags=dependencies()
    obj=build(flags,16)
    if not (obj==build(flags,16)):
        raise AssertionError()
    *units,core=[ELFFile(io.BytesIO(data)) for data in obj]
    elf,=[unit for unit in units if unit.get_section_by_name('.text.render')]
    table, = [s for s in core.iter_sections() if s.name.startswith('.data.rel.ro.anon.')
              and s.data_size==48 and '.102.llvm.' in s.name]
    if not (table.data()[:24]==read(0x64078f8,24)==struct.pack('<QQQ',0,24,8)):
        raise AssertionError()
    if not (0x64078f8 not in img.relative):
        raise AssertionError()
    methods=[]
    for index,(r,role,va,refs) in enumerate(zip(
            core.get_section_by_name('.rela'+table.name).iter_relocations(),
            ('write_str','write_char','write_fmt'),(0x1686bd0,0x1686b70,0x168aa10),
            ([0x45a128],[0x45a128],[0x64078f8,0x64df6f0]), strict=True)):
        if not (r['r_info_type']==1 and r['r_addend']==0 and r['r_offset']==24+index*8):
            raise AssertionError()
        if not (img.relative[0x64078f8+r['r_offset']]==va):
            raise AssertionError()
        sym=core.get_section_by_name('.symtab').get_symbol(r['r_info_sym'])
        if not ('PadAdapter' in sym.name and role in sym.name):
            raise AssertionError()
        methods.append(compare(core,core.get_section(sym['st_shndx']),va,refs))
    code, = [s for s in elf.iter_sections() if s.name.startswith('.text.') and 'probe..Code' in s.name]
    drop,=[s for s in elf.iter_sections() if s.name.startswith('.text.') and 'drop_in_place' in s.name
           and 'probe..ErrorObject' in s.name]
    slots,upcast=trait_tables(elf)
    if not (slots[0].name==drop.name):
        raise AssertionError()
    rows=[compare(elf,drop,0x5bd79f0,[0x64df4a0]*2),
        compare(elf,code,0x5bd7af0,[0x940e44,0x941040,0x941066,0x94104a,0x941058,0x94108c,0x4536d0,
            0x941072,0x94107f,0x46e7c4,0x5bdb4f0,0x46e7c5,0x64078f8,0x5bdb4f0,0x46e7c2,0x46e84d],core),
        compare(elf,slots[24],0x5bd7cf0,
            [0x941097,0x459e80,0x64becb0,0x64dfad0,0x9410a2,0x64becd0,0x45a158,0x64becf0,0x46e92e,0x46e84c],core)]
    for va,refs in [
            (0x5bd79d0,[0x64df4a0]),
            (0x5bdace0,[0x64df700]),
            (0x5bd9800,[0x45a0c0,0x459fb0,0x46e7c4,0x5bdaac0,0x46e7c5,
                        0x64078f8,0x5bdaac0,0x46e7c2,0x46e84d]),
            (0x5bdaac0,[0x64e21f0]),
            (0x5bdb4f0,[0x64e02e0,0x455d40,0x450b60,0x4790cd,0x64dfa00])]:
        name='.text.'+references[va]
        unit,=[u for u in units if u.get_section_by_name(name)]
        rows.append(compare(unit,unit.get_section_by_name(name),va,refs,core))
    rows.append(compare(elf,slots[64],0x5bd7ab0,[0x941018]))
    obj=build(flags,1)
    if not (obj==build(flags,1)):
        raise AssertionError()
    *units,core=[ELFFile(io.BytesIO(data)) for data in obj]
    elf,=[unit for unit in units if unit.get_section_by_name('.text.render')]
    slots,_=trait_tables(elf)
    rows.append(compare(elf,slots[32],0x2f1ee20,[0x2f1ea20,0x43b857,0x64df6f0]))
    ref=elf.get_section_by_name('.text.'+references[0x2f1ea20])
    rows.append(compare(elf,ref,0x2f1ea20,
        [0x644c26,0x459e80,0x6461b90,0x64dfad0,0x644c31,0x6461bb0,0x45a158,0x6461bd0,0x46e92e,0x46e84c],core))
    for va,refs in [
            (0x2f1ec20,[0x644b90,0x644bcf,0x644bf5,0x644bd9,0x644be7,0x644c1b,0x4536d0,
                        0x644c01,0x644c0e,0x46e7c4,0x2f1f520,0x46e7c5,0x64078f8,0x2f1f520,0x46e7c2,0x46e84d]),
            (0x2f1f520,[0x64e02e0,0x455d40,0x450b60,0x4790cd,0x64dfa00]),
            (0x2f1f5c0,[0x64df700]),
            (0x2f1eb20,[0x64df4a0]),
            (0x2f1f3c0,[0x45a0c0,0x459fb0,0x46e7c4,0x64e21f0,0x46e7c5,
                        0x64078f8,0x64e21f0,0x46e7c2,0x46e84d])]:
        name='.text.'+references[va]
        unit,=[u for u in units if u.get_section_by_name(name)]
        rows.append(compare(unit,unit.get_section_by_name(name),va,refs,core))
    if not (len(slots[0].data())==63):
        raise AssertionError()
    upcast['outer_drop_mismatch']=dict(start='0x5bd79f0',source=slots[0].data().hex())
    return dict(sha256=SHA,pad_adapter=methods,rows=rows,upcast=upcast,
                symbols={hex(k):v for k,v in sorted(references.items())})


if __name__=='__main__':
    result=run()
    path=HERE/'records.json'
    if sys.argv[1:]==['--write']:
        path.write_text(json.dumps(result,indent=2)+'\n')
    else:
        if not (result==json.loads(path.read_bytes())):
            raise AssertionError()

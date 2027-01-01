"""Seven UTC-stamped writer instances in #115. MIT. Static only."""
import hashlib
import io
import json
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ITEMS = Path('research/work-items')
sys.path[:0] = ['tools', str(ITEMS/'RE-001-node115-fde-component-ownership')]
from ownership import Image, TARGET, SHA, load_fdes
from fde_extents import eh_frame_records


sys.path.insert(0,str(ITEMS/'RE-001-node115-eight-way-closure'))
import inventory as inv

WINDOW_PREFIX = 'node115-foundation-clocked-'
# Symbol, unique caller instruction, put<T> target and a required child edge.
FAMILY = {
    0x4e3dda0: ('7outcome',  0x59f8e0a, 0x50e8540, 0x59f6ce0),
    0x4e3e230: ('6replay',   0x5a7a772, 0x50e8120, 0x59f6ce0),
    0x4e3e890: ('8hashtext', 0x5a77d13, 0x50dfef0, 0x2eabb50),
    0x4e3f110: ('7address',  0x5a78368, 0x50e62e0, 0x51148e0),
    0x4e3f550: ('7request',  0x5a780a6, 0x50e4180, 0x4faea70),
    0x4e3f970: ('7failure',  0x5a78751, 0x50e1ef0, 0x4faea70),
    0x4e3fe00: ('6height',   0x5a3971b, 0x50e50b0, 0x51addb0),
}
KEYS = {a:r[0]+'17h' for a,r in FAMILY.items()}
SLOTS = {0x64e0990:0x1629690, 0x64e0f80:0x1546570, 0x64df4a0:0x635de30,
         0x64e0020:0x14c3b30, 0x64e0f88:0x64ffe50}
RESUME = ('_Unwind_Resume',0x63f0a50)
EXPECTED = {a:[
    ('3Utc3now',0x64e0990), ('6Writer6rolled',0x64e0f80), ('_rjem_sdallocx',0x64df4a0),
    ('5Liner3new',0x64e0020), ('drop_in_place$LT$base..records..Liner',0x4e507b0),
    ('7records3put',child), ('7metrics5FLUSH',0x64e0f88), ('5Liner4file',0x14c3950),
    ('9flush_buf',0x1533e80), ('io..error..Error$GT$',0x14c4d00), RESUME
] for a,(_,_,child,_) in FAMILY.items()}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read(image, a, n):
    if n < 0:
        raise ValueError(f"negative read length {n} at {a:#x}")
    pos = image.offset(a)
    out = image.data[pos:pos+n]
    if len(out) != n:
        raise ValueError(f"short read at {a:#x}: wanted {n} bytes, got {len(out)}")
    return out


def dest(data, va, offset):
    return va+offset+4+struct.unpack_from('<i',data,offset)[0]


def objects(paths):
    results = {}
    for p in sorted(paths):
        elf = ELFFile(io.BytesIO(p.read_bytes()))
        syms = elf.get_section_by_name('.symtab')
        for sym in syms.iter_symbols():
            if sym['st_info']['type'] != 'STT_FUNC' or not sym['st_size']:
                continue
            for a,key in KEYS.items():
                if '4node4diag' not in sym.name or key not in sym.name:
                    continue
                sec = elf.get_section(sym['st_shndx'])
                assert a not in results and sym['st_value']==0 and sym['st_size']==sec.data_size
                results[a]=(elf,sec,sym.name)
    assert results.keys()==KEYS.keys()
    return results


def unwind(img, elf, sec, row):
    syms = elf.get_section_by_name('.symtab')
    links = {r['r_offset']:syms.get_symbol(r['r_info_sym'])['st_shndx']
             for r in elf.get_section_by_name('.rela.eh_frame').iter_relocations()}
    off, = [o-8 for o,k in links.items() if k==elf.get_section_index(sec.name)]
    data = elf.get_section_by_name('.eh_frame').data()
    src = data[off:off+4+struct.unpack_from('<I',data,off)[0]]
    va = row['fde']
    tgt = read(img,va,4+int.from_bytes(read(img,va,4),'little'))
    assert dest(tgt,va,8)-4 == row['start']
    assert struct.unpack_from('<I',src,12)[0]==sec.data_size
    assert src[12:17]==tgt[12:17]
    lsda = b''
    skip = 17
    if row['lsda'] is not None:
        skip = 21
        assert dest(tgt,va,17)-4==row['lsda']
        tab = elf.get_section(links[off+17])
        assert tab.name == '.gcc_except_table.'+sec.name[6:]
        lsda = tab.data()
        assert lsda==read(img,row['lsda'],len(lsda))
    assert src[skip:].rstrip(b'\0') == tgt[skip:].rstrip(b'\0')
    return dict(row,source_hex=src.hex(),target_hex=tgt.hex(),lsda_hex=lsda.hex(),
                same_fixed=src[:4]==tgt[:4] and src[skip:]==tgt[skip:])


def compare(img, ends, rows, objs, a):
    elf,sec,name=objs[a]
    raw=sec.data()
    assert ends[a]==a+len(raw)
    target=read(img,a,len(raw))
    mask,bindings,relocations=set(),[],[]
    syms=elf.get_section_by_name('.symtab')
    for rel,(token,addr) in zip(elf.get_section_by_name('.rela'+sec.name).iter_relocations(),
                                EXPECTED[a],strict=True):
        sym=syms.get_symbol(rel['r_info_sym'])
        label=sym.name or elf.get_section(sym['st_shndx']).name.removeprefix('.text.')
        assert token in label and rel['r_addend']==-4
        o,t=rel['r_offset'],rel['r_info_type']
        assert raw[o:o+4]==bytes(4)
        if addr in SLOTS:
            assert t==9
            op=b'\xff\x15'
            if addr==0x64e0f88:
                op=b'\x48\x8b\x05'
            assert raw[o-len(op):o]==op
        else:
            assert t==4 and raw[o-1]==0xe8 and (addr in ends or addr==RESUME[1])
        bindings.append(dict(offset=o,symbol=re.sub(r'\.llvm\.\d+$','',label),
                             destination=addr,relative=SLOTS.get(addr)))
        relocations.append(dict(offset=o,type=t,size=4,addend=-4))
        mask.update(range(o,o+4))
    assert len(mask)==4*len(bindings)

    def valid(body):
        return (len(body)==len(raw) and all(i in mask or body[i]==x for i,x in enumerate(raw))
                and all(dest(body,a,r['offset'])==r['destination'] for r in bindings))

    assert not any(valid(read(img,other,516)) for other in FAMILY if other!=a)
    assert valid(target) and not valid(target[:-1]) and not valid(target+b'\0')
    for j in range(len(target)):
        bad=bytearray(target)
        bad[j]^=1
        assert not valid(bad)
    return dict(start=a,end=ends[a],symbol=re.sub(r'\.llvm\.\d+$','',name),
                source_body_sha256=sha(raw),target_body_sha256=sha(target),target_hex=target.hex(),
                relocations=relocations,bindings=bindings,frame=unwind(img,elf,sec,rows[a]),
                raw_equal=sum(x==y for x,y in zip(raw,target)),fixed=len(raw)-len(mask))


def build_delta(records,bodies_sha,census_sha):
    src,ev=[str(ITEMS/HERE.name/p) for p in ('bodies.bin','census.json')]
    windows=[]
    for j,(a,r) in enumerate(zip(FAMILY,records,strict=True)):
        assert a==r['start'] and r['end']-a==516
        windows.append(dict(id=WINDOW_PREFIX+f'{a:x}',component='foundation',target='node115',
            label=f'UTC rolling Writer {FAMILY[a][0][1:]} ({a:#x})',start=a,end=r['end'],target_body_sha256=r['target_body_sha256'],
            source_kind='first-party clean-room rebuild',evidence=ev,
            boundary_basis='Complete #115 FDE, incoming direct call, rustc 1.95.0 ThinLTO symbol and LSDA',
            source=dict(path=src,encoding='binary',offset=r['source_offset'],length=r['end']-a,
                        body_sha256=r['source_body_sha256']),
            relocations=dict(path=ev,pointer=['records',j,'relocations'])))
    return dict(windows=windows,evidence_sha256={src:bodies_sha,ev:census_sha})


def run(root):
    img=Image(TARGET.read_bytes())
    assert sha(img.data)==SHA
    ends=dict(load_fdes(img.data))
    rows={r['start']:r for r in eh_frame_records(img.data)[1] if r['start'] in KEYS}
    assert all(img.relative[k]==v for k,v in SLOTS.items()) and img.within(0x64ffe50,'.bss')
    edges,inc,loc,paths,_,slots,_,_,indirect,shape,strict=inv.graph(img,ends,{})
    assert {a for a in ends if shape[a]==shape[0x4e3dda0]}==set(KEYS)
    assert len({strict[a] for a in KEYS})==7
    objs=objects((root/'body').glob('*.o'))
    ctrl=objects((root/'target/release/deps').glob('hl-*.node-*.o'))
    children={}
    for p in (root/'body').glob('*.o'):
        elf=ELFFile(io.BytesIO(p.read_bytes()))
        for sym in elf.get_section_by_name('.symtab').iter_symbols():
            if sym['st_size'] and '7records3put17h' in sym.name and sym['st_info']['type']=='STT_FUNC':
                assert sym.name not in children
                children[sym.name]=elf.get_section(sym['st_shndx']).data()
    blob=b''
    records=[]
    for a,(_,pc,child,marker) in FAMILY.items():
        assert ends[a]==a+516 and not slots[a] and not indirect[a]
        src,=inc[a]
        assert (pc,'call',a,0) in edges[src]
        call=read(img,pc,5)
        assert call[0]==0xe8 and dest(call,pc,1)==a
        owner='node-runtime' if a==0x4e3fe00 else 'consensus'
        assert owner in paths[src]
        assert (a+348,'call',child,0) in edges[a]
        assert any(dst==marker for _,_,dst,_ in edges[child])
        rec=compare(img,ends,rows,objs,a)
        raw=objs[a][1].data()
        neg=ctrl[a][1].data()
        assert len(neg)==511
        rec.update(source_offset=len(blob),unit_return_hex=neg.hex(),
                   caller=[src,ends[src],pc,call.hex()],caller_locations=sorted(
                       [ip,va,path] for ip,va,path in loc[src] if path.startswith(('base/','node/'))))
        blob+=raw
        bind=rec['bindings'][5]
        assert bind['offset']==349 and bind['destination']==child
        probe=children.pop(bind['symbol'])
        assert len(probe)!=ends[child]-child
        rec['child']=dict(start=child,end=ends[child],symbol=bind['symbol'],
                          target_sha256=sha(read(img,child,ends[child]-child)),
                          source_hex=probe.hex(),incoming=sorted(inc[child]),
                          outgoing=sorted(edges[child]),slots=sorted(slots[child]))
        records.append(rec)
    assert len(set(r['source_body_sha256'] for r in records))==1
    return blob,dict(sha256=SHA,records=records)


def save(root,write):
    blob,doc=run(root)
    print('node 115',SHA)
    for r in doc['records']:
        c=r['child']
        print(hex(r['start']),516,'raw',r['raw_equal'],'fixed',r['fixed'],'fields',len(r['bindings']),
              'fixed CFI',r['frame']['same_fixed'],'LSDA',len(r['frame']['lsda_hex'])//2,
              'put',hex(c['start']),'source/target',len(c['source_hex'])//2,c['end']-c['start'])
    print('7 distinct symbols and targets, 1 shape. Rejected unit return, truncation, extension, mutations and sibling swaps.')
    for p,data in [('bodies.bin',blob),('census.json',(json.dumps(doc,indent=2)+'\n').encode())]:
        if write:
            (HERE/p).write_bytes(data)
        else:
            assert (HERE/p).read_bytes()==data


if __name__=='__main__':
    assert __debug__
    assert sha((ITEMS/'RE-012-node115-json-line-writer/MANIFEST.sha256').read_bytes())=='619d0048ba46273c8c878c020f4435945310087374f4d823d26cfb972f48185b'
    assert sha((ITEMS/'RE-001-node115-liner-inputs/inputs.rs').read_bytes())=='c675b70483beb459f228817476158cb01b4f4ebc118b68912079a66427259bf5'
    with tempfile.TemporaryDirectory(dir='work') as d:
        subprocess.run(['bash',HERE/'build.sh',d],check=True)
        save(Path(d),sys.argv[1:]==['--write'])

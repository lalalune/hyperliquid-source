"""Node #115 consensus replay projections. Static only. MIT."""
import importlib.util
import io
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
LINER = HERE.parent/'RE-001-node115-liner-inputs'
WINDOW_PREFIX = 'node115-consensus-replay-writer-'
OUTPUT, INPUT = 0x54283f0, 0x54284b0
# Caller site, GOT, description, transport wrapper, two-pass encoder.
ROWS = {OUTPUT:('output',0x2af8443,0x64e7510,0x9255b2,0x5861b30,0x4e45e70),
        INPUT:('input',0x2af808c,0x64e7500,0x9255c9,0x5861cb0,0x4e452c0)}


def build_delta(records,bodies_sha,census_sha):
    prefix='research/work-items/'+HERE.name+'/'
    src,ev=prefix+'bodies.bin',prefix+'census.json'
    windows=[]
    for j,(a,r) in enumerate(zip(ROWS,records,strict=True)):
        if not (a==r['start'] and r['end']-a==(179,448)[j]):
            raise AssertionError()
        windows.append(dict(id=WINDOW_PREFIX+f'{a:x}',component='consensus',target='node115',
            label=f'Consensus replay {ROWS[a][0]} writer ({a:#x})',start=a,end=r['end'],
            target_body_sha256=r['target_body_sha256'],source_kind='first-party clean-room rebuild',
            evidence=ev,boundary_basis='Complete #115 FDE, consensus state caller, rustc 1.95.0 ThinLTO symbol, literal and LSDA',
            source=dict(path=src,encoding='binary',offset=r['source_offset'],length=r['end']-a,
                        body_sha256=r['source_body_sha256']),
            relocations=dict(path=ev,pointer=['records',j,'relocations'])))
    return dict(windows=windows,evidence_sha256={src:bodies_sha,ev:census_sha})


def find(paths):
    results={}
    for p in paths:
        e=l.ELFFile(io.BytesIO(p.read_bytes()))
        for s in e.get_section_by_name('.symtab').iter_symbols():
            for a,(name,*_) in ROWS.items():
                if '6replay'+str(len(name))+name+'17h' not in s.name or not s['st_size']:
                    continue
                sec=e.get_section(s['st_shndx'])
                if not (s['st_value']==0 and s['st_info']['type']=='STT_FUNC'):
                    raise AssertionError()
                if not (sec.data_size==s['st_size'] and a not in results):
                    raise AssertionError()
                results[a]=(e,sec)
    if not (ROWS.keys()==results.keys()):
        raise AssertionError()
    return results


def tables(img,e,sec):
    syms=e.get_section_by_name('.symtab')
    name='.rodata.'+sec.name[6:]
    if not (e.get_section_by_name(name).data()==bytes(52)):
        raise AssertionError()
    rows=[]
    for j,r in enumerate(e.get_section_by_name('.rela'+name).iter_relocations()):
        if not (r['r_info_type']==2 and r['r_offset']==4*j):
            raise AssertionError()
        if not (syms.get_symbol(r['r_info_sym'])['st_shndx']==e.get_section_index(sec.name)):
            raise AssertionError()
        slot=0x923e80+4*j
        base=0x923e80 if j<9 else 0x923ea4
        target=INPUT+r['r_addend']-(slot-base)
        raw=l.read(img,slot,4)
        if not (INPUT<=target<INPUT+sec.data_size):
            raise AssertionError()
        if not (base+struct.unpack('<i',raw)[0]==target):
            raise AssertionError()
        if not (base+struct.unpack('<i',bytes([raw[0]^1])+raw[1:])[0]!=target):
            raise AssertionError()
        rows.append([slot,base,r['r_addend'],target,raw.hex()])
    if not (len(rows)==len({r[3] for r in rows})==13):
        raise AssertionError()
    return rows


def encoder(img,ends,va,child):
    packet=l.ITEMS/'RE-012-node115-transport-encode-and-diag-twins'
    rec,=[r for r in json.loads((packet/'windows.json').read_bytes())['records'] if r['start']==va]
    body=l.read(img,va,383)
    src=bytes.fromhex(Path(rec['source_path']).read_text())
    if not (len(src)==383 and ends[va]==va+383 and ends[child]==child+534):
        raise AssertionError()
    if not (l.sha(src)==rec['source_body_sha256'] and l.sha(body)==rec['target_body_sha256']):
        raise AssertionError()
    mask={j for r in rec['relocations'] for j in range(r['offset'],r['offset']+4)}
    if not (len(mask)==72 and all(x==y or j in mask for j,(x,y) in enumerate(zip(body,src)))):
        raise AssertionError()
    if not (body[48]==0xe8 and l.dest(body,va,49)==child):
        raise AssertionError()
    return dict(start=va,child=child,target_sha256=l.sha(body),source_sha256=l.sha(src),fixed=311)


def check(img,ends,frame,a,entry,ctrl,writer):
    name,pc,slot,text,wrapper,child=ROWS[a]
    if not (0x2af77f0<=pc and pc+6<=ends[0x2af77f0]):
        raise AssertionError()
    call=l.read(img,pc,6)
    if not (call[:2]==b'\xff\x15' and l.dest(call,pc,2)==slot and img.relative[slot]==a):
        raise AssertionError()
    lit=('consensus replay '+name).encode()
    if not (l.read(img,text,len(lit))==lit):
        raise AssertionError()
    elf,sec=entry
    syms=elf.get_section_by_name('.symtab')
    src=sec.data()
    if not (ends[a]==a+len(src) and ctrl.data_size==len(src)+1):
        raise AssertionError()
    tgt=l.read(img,a,len(src))
    expected=[('literal',text),('encode_'+name,wrapper),('6Writer5bytes',0x64e0fa8),l.FREE]
    if a==INPUT:
        expected=[('table',0x923e80),('table',0x923ea4)]+expected
    else:
        expected.extend([l.FILE,l.FLUSH,l.ERROR])
    expected.extend([l.FREE,l.RESUME])
    mask,rels,bindings=set(),[],[]
    for r,(role,addr) in zip(elf.get_section_by_name('.rela'+sec.name).iter_relocations(),
                              expected,strict=True):
        o,k,add=r['r_offset'],r['r_info_type'],r['r_addend']
        sym=syms.get_symbol(r['r_info_sym'])
        label=sym.name or elf.get_section(sym['st_shndx']).name.removeprefix('.text.')
        if not (src[o:o+4]==bytes(4) and add==(32 if addr==0x923ea4 else -4)):
            raise AssertionError()
        if role=='table':
            if not (k==2 and label=='.rodata.'+sec.name[6:] and src[o-3:o]==b'\x48\x8d\x35'):
                raise AssertionError()
        elif role=='literal':
            if not (k==2 and elf.get_section(sym['st_shndx']).data()==lit):
                raise AssertionError()
            if not (src[o-3:o]==b'\x48\x8d\x0d'):
                raise AssertionError()
            label='literal'
        else:
            if not (role in label):
                raise AssertionError()
            if addr in (0x64e0fa8,0x64df4a0):
                if not (k==9 and src[o-2:o]==b'\xff\x15'):
                    raise AssertionError()
                if not (img.relative[addr]==(l.ROT if addr==0x64e0fa8 else 0x635de30)):
                    raise AssertionError()
                if addr==0x64e0fa8:
                    if not (label==writer):
                        raise AssertionError()
            else:
                if not (k==4 and src[o-1]==0xe8 and (addr in ends or addr==l.RESUME[1])):
                    raise AssertionError()
                if addr==wrapper:
                    if not (ctrl.data()[o-1:o+1]==b'\xff\x15'):
                        raise AssertionError()
                    if not (elf.get_section(sym['st_shndx']).data_size==149):
                        raise AssertionError()
        mask.update(range(o,o+4))
        rels.append(dict(offset=o,type=k,size=4,addend=add))
        bindings.append([o,re.sub(r'\.llvm\.\d+$','',label),addr,img.relative.get(addr)])
    if not (len(mask)==4*len(expected)):
        raise AssertionError()

    def accepts(buf):
        return (len(buf)==len(src) and all(j in mask or buf[j]==x for j,x in enumerate(src))
                and all(l.dest(buf,a,o)==addr for o,_,addr,_ in bindings))

    if not (accepts(tgt) and not accepts(tgt[:-1]) and not accepts(tgt+b'\0')):
        raise AssertionError()
    for j in range(len(tgt)):
        bad=bytearray(tgt)
        bad[j]^=1
        if not (not accepts(bad)):
            raise AssertionError()
    return dict(start=a,end=ends[a],symbol=sec.name[6:],caller=[0x2af77f0,pc,slot,call.hex()],
                source_body_sha256=l.sha(src),target_body_sha256=l.sha(tgt),target_hex=tgt.hex(),
                control_hex=ctrl.data().hex(),literal=lit.decode(),bindings=bindings,relocations=rels,
                raw_equal=sum(x==y for x,y in zip(src,tgt)),fixed=len(src)-len(mask),
                frame=l.unwind(img,elf,sec,frame),encoder=encoder(img,ends,wrapper,child),
                table=tables(img,elf,sec) if a==INPUT else [])


def run(root):
    global l
    spec=importlib.util.spec_from_file_location('liner_inputs',LINER/'census.py')
    l=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(l)
    img=l.Image(l.TARGET.read_bytes())
    if not (l.sha(img.data)==l.SHA):
        raise AssertionError()
    ends=dict(l.load_fdes(img.data))
    frames={r['start']:r for r in l.eh_frame_records(img.data)[1] if r['start'] in set(ROWS)|set(l.KEYS)}
    paths=list((root/'body').glob('*.o'))
    objs=l.objects(paths)
    linked=l.compare(img,ends,frames,objs,l.ROT)
    prior=json.loads((LINER/'census.json').read_bytes())['records'][1]
    if not (all(prior[k]==v for k,v in linked.items())):
        raise AssertionError()
    functions=find(paths)
    ctrl=find((root/'target/release/deps').glob('hl-*.base-*.o'))
    records=[]
    blob=b''
    for a in ROWS:
        rec=check(img,ends,frames[a],a,functions[a],ctrl[a][1],objs[l.ROT][2])
        rec['source_offset']=len(blob)
        records.append(rec)
        blob+=functions[a][1].data()
    return blob,dict(sha256=l.SHA,records=records,writer=linked['source_body_sha256'])


def main():
    if not (__debug__):
        raise AssertionError()
    with tempfile.TemporaryDirectory(dir='work') as d:
        subprocess.run(['bash',HERE/'build.sh',d],check=True)
        blob,doc=run(Path(d))
    print('node 115',l.SHA)
    for r in doc['records']:
        f=r['frame']
        print(hex(r['start']),r['end']-r['start'],'raw',r['raw_equal'],'fixed',r['fixed'],
              'fields',len(r['bindings']),'fixed CFI',f['same_fixed'],'LSDA',len(f['lsda_hex'])//2,
              'table entries',len(r['table']),'control',len(r['control_hex'])//2)
    print('Reproduced 0x1546380 in same build. Rejected each byte flip, both length changes and 13 table mutations.')
    for p,data in [('bodies.bin',blob),('census.json',(json.dumps(doc,indent=2)+'\n').encode())]:
        if sys.argv[1:]==['--write']:
            (HERE/p).write_bytes(data)
        else:
            if not ((HERE/p).read_bytes()==data):
                raise AssertionError()


if __name__=='__main__':
    main()

"""Two inputs to the shared #115 line sink. MIT. Static only."""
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

WINDOW_PREFIX = 'node115-liner-input-'
OWN, ROT, LINE = 0x14c38a0, 0x1546380, 0x14c37f0
DROP = 0x154f2a0
KEYS = {DROP:'drop_in_place$LT$base..records..Liner$GT$', OWN:'5Liner5owned17h', ROT:'6Writer5bytes17h', LINE:'5Liner4line17h'}
SLOTS = {0x64df4c0:0x1680cab, 0x64df4a0:0x635de30, 0x64e0f80:0x1546570, 0x64e0020:0x14c3b30,
         0x64e0f88:0x64ffe50, 0x64e0008:0x154ce40, 0x64e0010:0x1533d60}
FREE = ('_rjem_sdallocx', 0x64df4a0)
RESUME = ('_Unwind_Resume', 0x63f0a50)
APPEND = ('5Liner4line', LINE)
FILE = ('5Liner4file', 0x14c3950)
FLUSH = ('9flush_buf', 0x1533e80)
ERROR = ('io..error..Error$GT$', 0x14c4d00)
BUFFER = ('drop_in_place$LT$core..option..Option$LT$std..io..buffered..bufwriter..BufWriter',0x154ea30)
EXPECTED = {
    DROP:[FILE,FLUSH,ERROR,BUFFER,FREE,BUFFER,FREE,RESUME,('panic_in_cleanup',0x64df4c0)],
    OWN:[APPEND, FREE, ('21do_reserve_and_handle',0x14cac50), FREE, RESUME],
    ROT:[('6Writer6rolled',0x64e0f80), FREE, ('5Liner3new',0x64e0020),
         ('drop_in_place$LT$base..records..Liner',0x154f2a0), APPEND,
         ('7metrics5FLUSH',0x64e0f88), FILE, FLUSH, ERROR, RESUME],
    LINE:[FILE, ('memcpy',0x64df508), ('4Gate3due',0x64e0008), FILE, FLUSH,
          ERROR, ('14write_all_cold',0x64e0010), ERROR],
}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read(image, a, n):
    pos = image.offset(a)
    return image.data[pos:pos+n]


def dest(data, va, offset):
    return va+offset+4+struct.unpack_from('<i',data,offset)[0]


def callers(image, ends):
    cache = Path('work/eight-refs.jsonl')
    if not (sha(cache.read_bytes()) == '90f6ab9ce04dfd9361fbd1aa3316416f9b48bbbc47bf4f7ddabb6233c29de40e'):
        raise AssertionError()
    rows = {OWN:[], ROT:[], LINE:[]}
    with cache.open() as f:
        if not (json.loads(next(f))[0] == SHA):
            raise AssertionError()
        for a,b,_,refs in map(json.loads,f):
            if not (ends[a] == b):
                raise AssertionError()
            for off,kind,d in refs:
                via = kind == 'branch_slot'
                target = image.relative.get(d) if via else d
                if target not in rows or kind not in ('call','jump','branch_slot'):
                    continue
                pc = a+off
                buf = read(image,pc,6 if via else 5)
                if not (pc+len(buf) <= b and buf[:-4] == (b'\xff\x15' if via else b'\xe8')):
                    raise AssertionError()
                if not (dest(buf,pc,len(buf)-4) == d):
                    raise AssertionError()
                rows[target].append([a,b,pc,d,buf.hex()])
    if not ([r[2] for r in rows[OWN]] == [0x25ed5c4,0x25eef17,0x50e22ac,0x50e44e8,0x50e884d]):
        raise AssertionError()
    if not ([r[2] for r in rows[ROT]] == [0x542842e,0x542862b]):
        raise AssertionError()
    if not (len(rows[LINE]) == 96 and {OWN,ROT} <= {r[0] for r in rows[LINE]}):
        raise AssertionError()
    return rows


def objects(paths):
    results = {}
    for p in sorted(paths):
        elf = ELFFile(io.BytesIO(p.read_bytes()))
        syms = elf.get_section_by_name('.symtab')
        for sym in syms.iter_symbols():
            if sym['st_info']['type'] != 'STT_FUNC' or not sym['st_size']:
                continue
            for a,key in KEYS.items():
                if key not in sym.name:
                    continue
                sec = elf.get_section(sym['st_shndx'])
                if not (a not in results and sym['st_value']==0 and sym['st_size']==sec.data_size):
                    raise AssertionError()
                results[a]=(elf,sec,sym.name)
    if not (results.keys()==KEYS.keys()):
        raise AssertionError()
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
    if not (dest(tgt,va,8)-4 == row['start']):
        raise AssertionError()
    if not (struct.unpack_from('<I',src,12)[0]==sec.data_size):
        raise AssertionError()
    if not (src[12:17]==tgt[12:17]):
        raise AssertionError()
    lsda = b''
    skip = 17
    if row['lsda'] is not None:
        skip = 21
        if not (dest(tgt,va,17)-4==row['lsda']):
            raise AssertionError()
        tab = elf.get_section(links[off+17])
        if not (tab.name == '.gcc_except_table.'+sec.name[6:]):
            raise AssertionError()
        lsda = tab.data()
        if not (lsda==read(img,row['lsda'],len(lsda))):
            raise AssertionError()
    if not (src[skip:].rstrip(b'\0') == tgt[skip:].rstrip(b'\0')):
        raise AssertionError()
    return dict(row,source_hex=src.hex(),target_hex=tgt.hex(),lsda_hex=lsda.hex(),
                same_fixed=src[:4]==tgt[:4] and src[skip:]==tgt[skip:])


def compare(img, ends, rows, objs, a):
    elf,sec,name=objs[a]
    raw=sec.data()
    if not (ends[a]==a+len(raw)):
        raise AssertionError()
    target=read(img,a,len(raw))
    mask,bindings,relocations=set(),[],[]
    syms=elf.get_section_by_name('.symtab')
    for rel,(token,addr) in zip(elf.get_section_by_name('.rela'+sec.name).iter_relocations(),
                                EXPECTED[a],strict=True):
        sym=syms.get_symbol(rel['r_info_sym'])
        label=sym.name or elf.get_section(sym['st_shndx']).name.removeprefix('.text.')
        if not (token in label and rel['r_addend']==-4):
            raise AssertionError()
        if addr==DROP:
            if not (label==objs[DROP][2] and elf is objs[DROP][0]):
                raise AssertionError()
        if addr==LINE:
            if not (label==objs[LINE][2] and elf is objs[LINE][0]):
                raise AssertionError()
        o,t=rel['r_offset'],rel['r_info_type']
        if not (raw[o:o+4]==bytes(4)):
            raise AssertionError()
        if addr in SLOTS or addr==0x64df508:
            if not (t==9):
                raise AssertionError()
            op=b'\xff\x25' if (a,o) in [(OWN,81),(ROT,113),(DROP,69)] else b'\xff\x15'
            if addr==0x64e0f88:
                op=b'\x48\x8b\x05'
            if not (raw[o-len(op):o]==op):
                raise AssertionError()
        else:
            if not (t==4 and raw[o-1]==0xe8 and (addr in ends or addr==RESUME[1])):
                raise AssertionError()
        bindings.append(dict(offset=o,symbol=re.sub(r'\.llvm\.\d+$','',label),
                             destination=addr,relative=SLOTS.get(addr)))
        relocations.append(dict(offset=o,type=t,size=4,addend=-4))
        mask.update(range(o,o+4))
    if not (len(mask)==4*len(bindings)):
        raise AssertionError()

    def valid(body):
        return (len(body)==len(raw) and all(i in mask or body[i]==x for i,x in enumerate(raw))
                and all(dest(body,a,r['offset'])==r['destination'] for r in bindings))

    if not (valid(target) and not valid(target[:-1]) and not valid(target+b'\0')):
        raise AssertionError()
    for j in range(len(target)):
        bad=bytearray(target)
        bad[j]^=1
        if not (not valid(bad)):
            raise AssertionError()
    return dict(start=a,end=ends[a],symbol=re.sub(r'\.llvm\.\d+$','',name),
                source_body_sha256=sha(raw),target_body_sha256=sha(target),target_hex=target.hex(),
                relocations=relocations,bindings=bindings,frame=unwind(img,elf,sec,rows[a]),
                raw_equal=sum(x==y for x,y in zip(raw,target)),fixed=len(raw)-len(mask))


def build_delta(records,bodies_sha,census_sha):
    src,ev=[str(ITEMS/HERE.name/p) for p in ('bodies.bin','census.json')]
    windows=[]
    for j,(a,r,title) in enumerate(zip((OWN,ROT),records,('owned text with LF','rotating byte slice'),strict=True)):
        if not (a==r['start'] and r['end']-a==(167,486)[j]):
            raise AssertionError()
        windows.append(dict(id=WINDOW_PREFIX+f'{a:x}',component='foundation',target='node115',
            label=f'Liner {title} ({a:#x})',start=a,end=r['end'],target_body_sha256=r['target_body_sha256'],
            source_kind='first-party clean-room rebuild',evidence=ev,
            boundary_basis='Complete #115 FDE, incoming GOT calls, rustc 1.95.0 ThinLTO symbol and LSDA',
            source=dict(path=src,encoding='binary',offset=r['source_offset'],length=r['end']-a,
                        body_sha256=r['source_body_sha256']),
            relocations=dict(path=ev,pointer=['records',j,'relocations'])))
    return dict(windows=windows,evidence_sha256={src:bodies_sha,ev:census_sha})


def run(root):
    img=Image(TARGET.read_bytes())
    if not (sha(img.data)==SHA):
        raise AssertionError()
    if not (sha((ITEMS/'RE-012-node115-json-line-writer/MANIFEST.sha256').read_bytes())=='619d0048ba46273c8c878c020f4435945310087374f4d823d26cfb972f48185b'):
        raise AssertionError()
    ends=dict(load_fdes(img.data))
    rows={r['start']:r for r in eh_frame_records(img.data)[1] if r['start'] in KEYS}
    if not (all(img.relative[k]==v for k,v in SLOTS.items())):
        raise AssertionError()
    if not (img.within(0x64ffe50,'.bss')):
        raise AssertionError()
    elf=ELFFile(io.BytesIO(img.data))
    rel,=[r for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset']==0x64df508]
    if not (rel['r_info_type']==6 and elf.get_section_by_name('.dynsym').get_symbol(rel['r_info_sym']).name=='memcpy'):
        raise AssertionError()
    incoming=callers(img,ends)
    objs=objects((root/'body').glob('*.o'))
    ctrl=objects((root/'target/release/deps').glob('hl-*.base-*.o'))[ROT][1].data()
    raw=objs[ROT][1].data()
    changes=[j for j,(x,y) in enumerate(zip(raw,ctrl,strict=True)) if x!=y]
    if not (changes==[142,151,160,258,270,282,405,410]):
        raise AssertionError()
    blob=b''
    recs=[]
    for a in (OWN,ROT,LINE,DROP):
        rec=compare(img,ends,rows,objs,a)
        if a!=DROP:
            rec['callers']=incoming[a]
        else:
            elf=objs[DROP][0]
            name=rec['bindings'][3]['symbol']
            if not (name==rec['bindings'][5]['symbol']):
                raise AssertionError()
            buf,=[s for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name==name]
            if not (buf['st_size']==125 and ends[0x154ea30]-0x154ea30==133):
                raise AssertionError()
            rec['buffer_drop_control']=elf.get_section(buf['st_shndx']).data().hex()
        rec['source_offset']=len(blob)
        blob+=objs[a][1].data()
        recs.append(rec)
    return blob,dict(sha256=SHA,records=recs[:2],append=recs[2],drop=recs[3],long_lifetime_hex=ctrl.hex(),changes=changes)


def main():
    if not (__debug__):
        raise AssertionError()
    with tempfile.TemporaryDirectory(dir='work') as d:
        subprocess.run(['bash',HERE/'build.sh',d],check=True)
        blob,doc=run(Path(d))
    print('node 115',SHA)
    for rec in [*doc['records'],doc['append'],doc['drop']]:
        f=rec['frame']
        print(hex(rec['start']),rec['end']-rec['start'],'raw',rec['raw_equal'],'fixed',rec['fixed'],
              'fields',len(rec['bindings']),'callers',len(rec['callers']) if 'callers' in rec else 'from rotating writer','fixed CFI',f['same_fixed'],
              'LSDA',len(f['lsda_hex'])//2)
    print('Rejected truncation, extension and one mutation per byte. Lifetime control differs at',doc['changes'])
    for p,data in [('bodies.bin',blob),('census.json',(json.dumps(doc,indent=2)+'\n').encode())]:
        if sys.argv[1:]==['--write']:
            (HERE/p).write_bytes(data)
        else:
            if not ((HERE/p).read_bytes()==data):
                raise AssertionError()


if __name__=='__main__':
    main()

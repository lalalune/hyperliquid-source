"""RE-001 #3929. Map behind consensus server +0x108. Static only. MIT."""
from collections import Counter
import csv
import io
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path('research/work-items')
sys.path.insert(0,str(ROOT/'RE-001-node115-consensus-task-drop'))
from compare_server import (Image, SHA, TARGET, sha, ELFFile, read, fields, ref_name,
                            dest, load_fdes, eh_frame_records, unwind, inv, CACHE_SHA,
                            RESUME, raw, POLL, TASK, LOCAL)
PATH = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs"
ARC,STEP,FREE,FAIL = 0x5a8df90,0x51dcbd0,0x64df4a0,0x64df830
SLOTS = {FREE:0x635de30,FAIL:0x1680c10,LOCAL:ARC}
LOC = {0x64a36e8:(600,48),0x64a37a8:(198,39)}
LINKS = {ARC:[FREE,STEP,FREE,FREE,RESUME],STEP:[FREE]*4+[0x64a36e8,FAIL,0x64a37a8,FAIL]}


def objects(folder):
    result = {}
    for p in folder.glob('map.map.*.rcgu.o'):
        obj = ELFFile(io.BytesIO(p.read_bytes()))
        for sym in obj.get_section_by_name('.symtab').iter_symbols():
            if sym['st_info']['type']!='STT_FUNC':
                continue
            if '9drop_slow' in sym.name and '5L1Map' not in sym.name:
                a = ARC
            elif '10dying_next' in sym.name:
                a = STEP
            else:
                continue
            sec = obj.get_section(sym['st_shndx'])
            if not (sec.name=='.text.'+sym.name and not sym['st_value'] and sym['st_size']==sec.data_size):
                raise AssertionError()
            if not (a not in result):
                raise AssertionError()
            result[a] = obj,sec
    if not (raw(*result[ARC])['fields'][1][3]==result[STEP][1].name[6:]):
        raise AssertionError()
    return result


def compare(root,img,ends):
    probes = {n:objects(root/str(n)) for n in (3,4)}
    frames = {r['start']:dict(r,end=ends[r['start']]) for r in eh_frame_records(img.data)[1]
              if r['start'] in LINKS}
    rows = {}
    if not ('5LocalE9drop_slow' in probes[4][ARC][1].name):
        raise AssertionError()
    if not ('IntoIterAhj14_yE10dying_next' in probes[4][STEP][1].name):
        raise AssertionError()
    for a,links in LINKS.items():
        n = 4 if a==ARC else 3
        obj,sec = probes[n][a]
        row = raw(obj,sec)
        b = sec.data()
        t = read(img,a,ends[a]-a)
        if not (len(b)==len(t)):
            raise AssertionError()
        mask = set()
        for (off,k,ad,q),d in zip(fields(obj,sec),links,strict=True):
            name = ref_name(obj,q)
            if not (ad==-4 and b[off:off+4]==bytes(4)):
                raise AssertionError()
            if d in LOC:
                if not (k==2 and b[off-3:off]==bytes.fromhex('488d3d')):
                    raise AssertionError()
                loc = obj.get_section_by_name(name)
                (o,kind,addend,sym), = fields(obj,loc)
                if not ((o,kind,addend)==(0,1,0)):
                    raise AssertionError()
                pos = sym['st_value']
                if not (obj.get_section(sym['st_shndx']).data()[pos:pos+len(PATH)]==PATH):
                    raise AssertionError()
                data = struct.pack('<QII',len(PATH),*LOC[d])
                if not (loc.data()==bytes(8)+data and read(img,d+8,16)==data):
                    raise AssertionError()
                if not (img.relative[d]==0x43a956 and read(img,0x43a956,len(PATH))==PATH):
                    raise AssertionError()
            elif d in SLOTS:
                if not (k==9):
                    raise AssertionError()
                if a==STEP and off in (229,499):
                    if not (b[off-3:off]==bytes.fromhex('488b1d')):
                        raise AssertionError()
                else:
                    if not (b[off-2:off] in (b'\xff\x15',b'\xff\x25')):
                        raise AssertionError()
                if not ({FREE:'_rjem_sdallocx',FAIL:'unwrap_failed'}[d] in name):
                    raise AssertionError()
            else:
                if not (k==4 and b[off-1]==232):
                    raise AssertionError()
                if not ('10dying_next' in name if d==STEP else name=='_Unwind_Resume'):
                    raise AssertionError()
            mask.update(range(off,off+4))
        if not (len(mask)==4*len(links)):
            raise AssertionError()

        def fixed(x):
            return len(x)==len(t) and all(i in mask or v==x[i] for i,v in enumerate(b))

        def vector(x,p):
            return [dest(x,p,o) for o,*_ in row['fields']]

        def good(x):
            return fixed(x) and vector(x,a)==links

        same = [p for p,e in ends.items() if e-p==len(t)]
        hits = [[p,*vector(x,p)] for p in same if fixed(x:=read(img,p,len(t)))]
        full = [p for p,*ds in hits if ds==links]
        if not (a in full and good(t) and not good(t[:-1]) and not good(t+b'\0')):
            raise AssertionError()
        for i,v in enumerate(t):
            if not (not good(t[:i]+bytes([v^1])+t[i+1:])):
                raise AssertionError()
        off = row['fields'][1 if a==ARC else 4][0]
        alt = 0x5a8ddb0 if a==ARC else 0x64a37a8
        swap = t[:off]+struct.pack('<i',alt-a-off-4)+t[off+4:]
        if not (fixed(swap) and not good(swap)):
            raise AssertionError()
        u = unwind(img,obj,sec,frames[a])
        if not (u['same_fixed']==(a==ARC)):
            raise AssertionError()
        if a==STEP:
            s,y = [bytes.fromhex(u[key]) for key in ('source_hex','target_hex')]
            if not (s[12:17]==y[12:17] and s[21:]==y[21:]+bytes(4)):
                raise AssertionError()
        bad = raw(*probes[7-n][a])
        x = bytes.fromhex(bad['source'])
        if not (len(x)==len(t)):
            raise AssertionError()
        other = {i for o,*_ in bad['fields'] for i in range(o,o+4)}
        diff = [i for i,v in enumerate(t) if v!=x[i] and i not in other]
        if not (diff==[10,11,14] if a==ARC else len(diff)==769):
            raise AssertionError()
        row.update(start=a,end=ends[a],target=t.hex(),links=links,same_size=len(same),
                   fixed_hits=hits,full=full,unwind=u,swap=[off,alt],raw=sum(v==w for v,w in zip(b,t)),
                   fixed=len(t)-len(mask),units=n,other=bad,other_fixed_differences=len(diff))
        rows[hex(a)] = row
        print(hex(a),len(t),'units',n,'raw',row['raw'],'fixed',row['fixed'],'same size',len(same),
              'fixed hits',len(hits),'bound',len(full),'LSDA',len(u['lsda_hex'])//2,
              'FDE fixed',u['same_fixed'],'other fixed differences',len(diff))
    return rows


def graph(img,ends,previous):
    if not (sha(previous.read_bytes())=='2c37727631804539f7647aef4d0527d853c537b30570694dbbaf702b71e1dfde'):
        raise AssertionError()
    with previous.open() as fp:
        review = {int(r['start'],16):r for r in csv.DictReader(fp,delimiter='\t')}
    if not (len(review)==10075 and ARC not in review and STEP not in review):
        raise AssertionError()
    for slot,d in SLOTS.items():
        if not (img.relative[slot]==d and d in ends):
            raise AssertionError()
    if not ([k for k,d in img.relative.items() if d==ARC]==[LOCAL]):
        raise AssertionError()
    if not (sha(inv.CACHE.read_bytes())==CACHE_SHA):
        raise AssertionError()
    callers = {TASK:2,POLL:1,0x29f7280:2,0x29f7780:2,0x2aa96b0:4,0x2aac510:4,0x2af8be0:3,0x2af9c10:3}
    if not (all(review[a]['component']=='consensus' for a in callers)):
        raise AssertionError()
    edges = []
    direct = []
    with inv.CACHE.open() as fp:
        if not (json.loads(next(fp))==[SHA,'5.0.7']):
            raise AssertionError()
        for line,(a,e) in zip(fp,ends.items(),strict=True):
            p,q,_,refs = json.loads(line)
            if not ((p,q)==(a,e)):
                raise AssertionError()
            for off,kind,d in refs:
                pc = p+off
                if d==LOCAL:
                    ins = read(img,pc,6)
                    if not (kind=='branch_slot' and ins[:2] in (b'\xff\x15',b'\xff\x25')):
                        raise AssertionError()
                    if not (dest(ins,pc,2)==LOCAL and pc+6<=q):
                        raise AssertionError()
                    edges.append([p,q,pc,ins.hex(),review[p]['review_status']])
                if d==STEP and kind in ('call','jump'):
                    ins = read(img,pc,5)
                    if not (ins[0] in (232,233) and dest(ins,pc,1)==STEP):
                        raise AssertionError()
                    direct.append([p,pc])
    if not (Counter(r[0] for r in edges)==Counter(callers)):
        raise AssertionError()
    if not ([ARC,ARC+150] in direct):
        raise AssertionError()
    spans = {hex(p):read(img,p,q-p).hex() for p,q in (
        (0x2afa1a0,0x2afa206),(0x2afa305,0x2afa323),(0x2afa4ac,0x2afa4b7))}
    if not (read(img,0x2afa1c0,5)==bytes.fromhex('bf38000000')):
        raise AssertionError()
    if not (read(img,0x2afa1ff,7)==bytes.fromhex('48898308010000')):
        raise AssertionError()
    if not (read(img,0x2afa316,7)==bytes.fromhex('488dbb08010000')):
        raise AssertionError()
    if not (read(img,0x2afa4ac,11)==bytes.fromhex('4c8bb308010000f049ff06')):
        raise AssertionError()
    stub = read(img,RESUME,6)
    elf = ELFFile(io.BytesIO(img.data))
    plt = elf.get_section_by_name('.rela.plt')
    rel, = [r for r in plt.iter_relocations() if r['r_offset']==dest(stub,RESUME,2)]
    if not (stub[:2]==b'\xff\x25' and rel['r_info_type']==7):
        raise AssertionError()
    if not (elf.get_section(plt['sh_link']).get_symbol(rel['r_info_sym']).name=='_Unwind_Resume'):
        raise AssertionError()
    print('slot',hex(LOCAL),'edges',len(edges),'callers',len(callers),'direct iterator edges',len(direct))
    return dict(slots=SLOTS,edges=edges,spans=spans,iterator_edges=direct,path=PATH.decode(),locations=LOC)


if __name__=='__main__':
    if not (__debug__):
        raise AssertionError()
    img = Image(TARGET.read_bytes())
    if not (sha(img.data)==SHA):
        raise AssertionError()
    print('node 115',SHA)
    ends = dict(load_fdes(img.data))
    windows = compare(Path(sys.argv[1]),img,ends)
    if not (all(r['full']==[r['start']] for r in windows.values())):
        raise AssertionError()
    routes = graph(img,ends,Path(sys.argv[2]))
    data = json.dumps(dict(target=SHA,windows=windows,routes=routes),indent=2,sort_keys=True)+'\n'
    path = HERE/'records.json'
    if sys.argv[3:]==['--write']:
        path.write_text(data)
    else:
        if not (data==path.read_text()):
            raise AssertionError()

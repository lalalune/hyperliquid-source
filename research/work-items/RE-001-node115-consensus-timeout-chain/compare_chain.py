"""RE-001 #3929, consensus task layout and cancellation. MIT. Static only."""
from collections import Counter
from pathlib import Path
import csv
import io
import json
import struct
import sys

from flow import (decode,walk,OBJECT,WORK,FREE,HEAD,BODY,WRITE,ROWS,OPT,STREAM,
                  LINKS,WRITER,LEFT,RIGHT,PEER,CLEAN,RESUME)

HERE = Path(__file__).resolve().parent
ROOT = Path('research/work-items')
sys.path.insert(0,str(ROOT/'RE-001-node115-consensus-task-drop'))
from compare_server import (Image,SHA,TARGET,sha,ELFFile,read,fields,ref_name,dest,
    load_fdes,eh_frame_records,unwind,inv,CACHE_SHA,raw)

TASK,LIMIT,REPORT,OUTER = 0x5a5b750,0x5a44740,0x5a44a60,0x5a41a80
SLEEP,TIMER,HANDLE,PAIR,SINGLE = 0x5a423a0,0x5a52490,0x5a4f0e0,0x5a51a80,0x5a51560
A,B,ENTRY,ADD,SEM,LOCK = 0x64dfdc8,0x64dfdb8,0x64dfe40,0x5ce5310,0x64e21f8,0x64e01f8
SLOTS = {A:0x5ce8da0,B:0x5ce86d0,ENTRY:0x5ceafd0,SEM:0x5ce88c0,LOCK:0x5bb59d0,
         WRITER:0x5a8c110,LEFT:0x5a8e800,RIGHT:0x5a8e320,PEER:0x5a8ddb0,
         CLEAN:0x1680cab,FREE:0x635de30}
PARENT,BUFS,LOADED = 0x5b1fc50,0x5b231b0,0x5b16900
SLOW = SLOTS[PEER]
EDGES = {
    SLOW:[FREE,FREE],
    OPT:[ROWS,FREE,FREE,RESUME],
    ROWS:[FREE,PARENT,BUFS,BUFS,CLEAN,LOADED,RESUME,CLEAN],
    TASK:[WORK,WRITER,WORK,WRITER,PAIR,OUTER,WRITER,PAIR,PAIR,WRITER,PAIR,RESUME,CLEAN],
    LIMIT:[WORK,WORK,OUTER,RESUME],REPORT:[OUTER,WORK,RESUME],
    OUTER:[WORK,A,B,TIMER,TIMER,CLEAN,SLEEP,RESUME,CLEAN],
    SLEEP:[A,B,TIMER,TIMER,RESUME,CLEAN],TIMER:[ENTRY,A,B,HANDLE,RESUME,CLEAN],
    HANDLE:[A,B],LINKS:[LEFT,RIGHT,RIGHT,RESUME,CLEAN],
    PAIR:[ADD,SEM,ADD,SEM,LOCK,LOCK,SEM,CLEAN,SEM,SINGLE,RESUME,CLEAN,CLEAN],
    SINGLE:[ADD,SEM,LOCK,SEM,RESUME,CLEAN],
}
KEY = {OPT:'core..option..Option$LT$alloc..vec..Vec$LT$messages..Loaded',
       ROWS:'alloc..vec..Vec$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop',
       SLOW:'9drop_slow',TASK:'tasks..connect..',LIMIT:'tasks..limit',REPORT:'tasks..report',
       WORK:'tasks..work..',OUTER:'tokio..time..timeout..Timeout',SLEEP:'tokio..time..sleep..Sleep',
       TIMER:'core..option..Option$LT$tokio..runtime..Timer',HANDLE:'tokio..runtime..scheduler..Handle',
       PAIR:'tasks..Pair',SINGLE:'tokio..sync..semaphore..OwnedSemaphorePermit',LINKS:'tasks..Links'}
EXTERNAL = {d:'9drop_slow' for d in SLOTS}
EXTERNAL.update({PARENT:'messages..Parent',BUFS:'Vec$LT$alloc..sync..Arc$LT$alloc..vec..Vec',
                 LOADED:'messages..Loaded',ENTRY:'TimerEntry',ADD:'18add_permits_locked',LOCK:'9lock_slow',CLEAN:'panic_in_cleanup',
    RESUME:'_Unwind_Resume',PEER:'release_peer',FREE:'_rjem_sdallocx',STREAM:'tasks..Stream',
    ROWS:'tasks..Rows$u20$as',OPT:'Option$LT$tasks..Rows',HEAD:'5tasks4stop',
    BODY:'5tasks4stop',WRITE:'5tasks4stop'})


def load(path):
    return ELFFile(io.BytesIO(path.read_bytes()))


def section(obj,a):
    if a==ROWS:
        first, *_ = fields(obj,section(obj,OPT))
        name = ref_name(obj,first[3])
        if not (KEY[a] in name):
            raise AssertionError()
        sec = obj.get_section_by_name('.text.'+name)
        sym, = obj.get_section_by_name('.symtab').get_symbol_by_name(name)
        if not (sym['st_info']['type']=='STT_FUNC' and sym['st_value']==0):
            raise AssertionError()
        if not (sym['st_size']==sec.data_size and obj.get_section(sym['st_shndx']).name==sec.name):
            raise AssertionError()
        return sec
    key = KEY[a] if a in (SLOW,ROWS) else 'drop_in_place$LT$'+KEY[a]
    q, = [q for q in obj.get_section_by_name('.symtab').iter_symbols()
          if q['st_info']['type']=='STT_FUNC' and key in q.name]
    s = obj.get_section(q['st_shndx'])
    if not (q['st_value']==0 and s.name=='.text.'+q.name and s.data_size==q['st_size']):
        raise AssertionError()
    return s


def check_fields(img,ends,obj,sec,links,names):
    mask = set()
    b = sec.data()
    for (o,k,add,q),d in zip(fields(obj,sec),links,strict=True):
        n = ref_name(obj,q)
        if not (names.setdefault(d,n)==n and add==-4 and b[o:o+4]==bytes(4)):
            raise AssertionError()
        if d in KEY and not (links is OBJECT and d in (OPT,ROWS)):
            if not (n==section(obj,d).name[6:]):
                raise AssertionError()
        else:
            if not (EXTERNAL[d] in n):
                raise AssertionError()
        if d in SLOTS:
            if not (k==9):
                raise AssertionError()
            if sec.name=='.text.'+names.get(ROWS,'') and d==FREE:
                if not (o==26 and b[o-3:o]==bytes.fromhex('4c8b25')):
                    raise AssertionError()
            else:
                if not (b[o-2:o] in (b'\xff\x15',b'\xff\x25')):
                    raise AssertionError()
            if not (img.relative[d]==SLOTS[d] and SLOTS[d] in ends):
                raise AssertionError()
        else:
            if not (k==4 and b[o-1] in (232,233)):
                raise AssertionError()
            if d==RESUME:
                if not (img.within(d,'.plt')):
                    raise AssertionError()
            else:
                if not (d in ends):
                    raise AssertionError()
                if d not in (ADD,PARENT,BUFS,LOADED):
                    if not (obj.get_section(q['st_shndx']).name=='.text.'+n):
                        raise AssertionError()
        mask.update(range(o,o+4))
    if not (len(mask)==4*len(links)):
        raise AssertionError()
    return mask


def complete(img,ends,frames,obj,a,names):
    sec = section(obj,a)
    row = raw(obj,sec)
    links = EDGES[a]
    if not (names.setdefault(a,row['symbol'])==row['symbol']):
        raise AssertionError()
    mask = check_fields(img,ends,obj,sec,links,names)
    b,t = sec.data(),read(img,a,ends[a]-a)
    if not (len(b)==len(t)):
        raise AssertionError()

    def fixed(x):
        return len(x)==len(b) and all(v==x[i] or i in mask for i,v in enumerate(b))

    def vector(x,p):
        return [dest(x,p,o) for o,*_ in row['fields']]

    def good(x):
        return fixed(x) and vector(x,a)==links

    if not (good(t) and not good(t[:-1]) and not good(t+b'\0')):
        raise AssertionError()
    for i,v in enumerate(t):
        if not (not good(t[:i]+bytes([v^1])+t[i+1:])):
            raise AssertionError()
    same = [p for p,e in ends.items() if e-p==len(b)]
    hits = [[p,*vector(x,p)] for p in same if fixed(x:=read(img,p,len(t)))]
    full = [p for p,*ds in hits if ds==links]
    if not (a in full):
        raise AssertionError()
    u = unwind(img,obj,sec,frames[a])
    if not (u['same_fixed']):
        raise AssertionError()
    row.update(start=a,end=ends[a],target=t.hex(),raw=sum(v==w for v,w in zip(b,t)),
               fixed=len(t)-len(mask),same_size=len(same),fixed_hits=hits,full=full,unwind=u,links=links)
    print(hex(a),len(t),'raw',row['raw'],'fixed',row['fixed'],'fields',len(links),
          'fixed hits',len(hits),'bound',len(full),'LSDA',len(u['lsda_hex'])//2)
    return row


def partial(img,ends,frames,obj,root,names):
    sec = section(obj,WORK)
    row = raw(obj,sec)
    if not (names[WORK]==row['symbol']):
        raise AssertionError()
    check_fields(img,ends,obj,sec,OBJECT,names)
    refs = dict(zip([o for o,*_ in row['fields']],OBJECT,strict=True))
    tab = obj.get_section_by_name('.gcc_except_table.'+row['symbol']).data()
    t = read(img,WORK,ends[WORK]-WORK)
    lsda = frames[WORK]['lsda']
    other = read(img,lsda,frames[TASK]['lsda']-lsda)
    if not (len(t)==918 and sec.data_size==915 and len(tab)==len(other)==116 and tab!=other):
        raise AssertionError()
    left,_,sites = decode(sec.data(),tab,refs)
    right,targets,landings = decode(t,other)
    pairs = walk(left,right)
    if not ((len(left),len(right),len(pairs))==(201,200,187)):
        raise AssertionError()
    if not (len(set(names.values()))==len(names)):
        raise AssertionError()
    print('work',hex(WORK),sec.data_size,'vs',len(t),'instructions',len(left),len(right),
          'pairs',len(pairs),'fields',len(refs),len(targets),'LSDA sites',len(sites),len(landings))

    def reject(x,y):
        try:
            walk(x,y)
        except AssertionError:
            return
        raise AssertionError('unexpected flow match')

    # Keep the text unchanged but redirect one exceptional edge.
    pads = [a for a,(x,xs) in right.items() if x[0]=='external' and len(xs)==2]
    pc = pads[0]
    x,xs = right[pc]
    wrong = right[pads[1]][1][1]
    if not (wrong!=xs[1]):
        raise AssertionError()
    reject(left,{**right,pc:(x,[xs[0],wrong])})
    for at in (0x64,0x14c):
        if not (t[at:at+4] in (bytes.fromhex('41010000'),bytes.fromhex('c1010000'))):
            raise AssertionError()
        reject(left,decode(t[:at]+bytes([t[at]^1])+t[at+1:],other)[0])
    for o,d in targets.items():
        p = t[:o]+struct.pack('<i',d+1-WORK-o-4)+t[o+4:]
        try:
            alt_graph = decode(p,other)[0]
        except AssertionError:
            if not (d in (CLEAN,RESUME)):
                raise AssertionError()
            continue
        reject(left,alt_graph)
    controls = {}
    for mode in ('wrong','short','may_unwind'):
        alt = load(root/(mode+'.o'))
        s = section(alt,WORK)
        rec = raw(alt,s)
        eh = alt.get_section_by_name('.gcc_except_table.'+rec['symbol']).data()
        rec['lsda'] = eh.hex()
        if mode=='may_unwind':
            if not (s.data_size==980):
                raise AssertionError()
            extra = OBJECT[:27]+[PEER]+OBJECT[27:32]+[PEER]+OBJECT[32:]
            ds = dict(zip([o for o,*_ in rec['fields']],extra,strict=True))
            if not (all('drop_slow' in f[3] for f,d in zip(rec['fields'],extra) if d==PEER)):
                raise AssertionError()
        else:
            ds = refs
            if not ([f[:3] for f in rec['fields']]==[f[:3] for f in row['fields']]):
                raise AssertionError()
        alt_graph = decode(s.data(),eh,ds)[0]
        reject(alt_graph,right)
        if mode=='short':
            rec['wrappers'] = {}
            for a in (TASK,LIMIT,REPORT):
                shorter = section(alt,a)
                if not (shorter.data()!=section(obj,a).data()):
                    raise AssertionError()
                rec['wrappers'][hex(a)] = raw(alt,shorter)
        controls[mode] = rec
        print(mode,s.data_size,'flow rejected')
    return dict(row,start=WORK,end=ends[WORK],target=t.hex(),target_fields=targets,
                object_links=OBJECT,lsda=tab.hex(),target_lsda=other.hex(),frame=frames[WORK],
                pairs=pairs,controls=controls)
def measure(root):
    img = Image(TARGET.read_bytes())
    if not (sha(img.data)==SHA):
        raise AssertionError()
    print('node 115',SHA)
    ends = dict(load_fdes(img.data))
    frames = {r['start']:dict(r,end=ends[r['start']]) for r in eh_frame_records(img.data)[1]
              if r['start'] in KEY}
    obj = load(root/'normal.o')
    thin, = [load(p) for p in (root/'thin').glob('tasks.tasks.*-cgu.0.rcgu.o')]
    names = {}
    named, = [load(p) for p in (root/'thin').glob('tasks.named.*.rcgu.o')]
    sources = {SLOW:named,PAIR:thin,SINGLE:thin}
    windows = {hex(a):complete(img,ends,frames,sources.get(a,obj),a,names)
               for a in EDGES if a not in (OPT,ROWS)}
    gap = partial(img,ends,frames,obj,root,names)
    # Match both items to the two calls in the Loaded alternative. The
    # object text is identical to the stand-in work, including both sites.
    loaded, = [load(p) for p in (root/'loaded').glob('tasks.tasks.*-cgu.1.rcgu.o')]
    typed = raw(loaded,section(loaded,WORK))
    if not (typed['source']==gap['source']):
        raise AssertionError()
    bindings = {}
    for a in (OPT,ROWS):
        windows[hex(a)] = complete(img,ends,frames,loaded,a,bindings)
    for d,x,y in zip(OBJECT,gap['fields'],typed['fields'],strict=True):
        if not (x[:3]==y[:3]):
            raise AssertionError()
        if d in (OPT,ROWS):
            if not (y[3]==bindings[d]):
                raise AssertionError()
        elif d==LINKS:
            if not (y[3]==section(loaded,LINKS).name[6:]):
                raise AssertionError()
            if not (y[3].split('.llvm.')[0]==x[3]):
                raise AssertionError()
            if not (section(loaded,LINKS).data()==section(obj,LINKS).data()):
                raise AssertionError()
        else:
            if not (x==y):
                raise AssertionError()
    gap['loaded_fields'] = typed['fields']
    # Only the typed alternate build calls the real Arc slow path.
    slow = windows[hex(SLOW)]
    alt = gap['controls']['may_unwind']
    thin_work = section(thin,WORK)
    if not (alt==dict(raw(thin,thin_work),lsda=thin.get_section_by_name(
        '.gcc_except_table.'+thin_work.name[6:]).data().hex())):
        raise AssertionError()
    if not ([f[3] for f in alt['fields']].count(slow['symbol'])==4):
        raise AssertionError()
    if not (slow['unwind']['lsda'] is None):
        raise AssertionError()
    return img,ends,windows,gap,obj,thin


def graph(img,ends):
    poll = 0x5a77350
    if not (sha(inv.CACHE.read_bytes())==CACHE_SHA):
        raise AssertionError()
    incoming,shared,locations = [],[],[]
    paths = img.locations()
    expected = {HEAD:1,BODY:1,WRITE:3,ROWS:2,OPT:1,LINKS:2,OUTER:2,PAIR:2}
    with inv.CACHE.open() as fp:
        if not (json.loads(next(fp))==[SHA,'5.0.7']):
            raise AssertionError()
        for line,(a,e) in zip(fp,ends.items(),strict=True):
            p,q,_,refs = json.loads(line)
            if not ((p,q)==(a,e)):
                raise AssertionError()
            for o,k,d in refs:
                pc = a+o
                if a==poll and d in paths and paths[d].startswith(('node/','net_utils/')):
                    b = read(img,pc,7)
                    if not (dest(b,pc,3)==d):
                        raise AssertionError()
                    locations.append([pc,b.hex(),d,paths[d],*struct.unpack('<II',read(img,d+16,8))])
                if d==WORK or (a==poll and d in expected):
                    b = read(img,pc,5)
                    if not (b[0]=={'call':232,'jump':233}[k] and dest(b,pc,1)==d):
                        raise AssertionError()
                    (incoming if d==WORK else shared).append([a,e,pc,b.hex(),d])
    if not (Counter(x[-1] for x in shared)==Counter(expected)):
        raise AssertionError()
    if not (Counter(x[0] for x in incoming)==Counter({TASK:2,OUTER:1,LIMIT:2,REPORT:1,poll:2})):
        raise AssertionError()
    if not (WORK not in img.relative.values()):
        raise AssertionError()
    if not (Counter(tuple(r[-3:]) for r in locations)==Counter({
        ('node/src/consensus/server.rs',653,26):2,('node/src/consensus/server.rs',690,18):2,
        ('net_utils/src/tcp/read.rs',19,110):2,('net_utils/src/tcp/write.rs',11,17):2})):
        raise AssertionError()
    # The previous envelope model agrees on all three wrappers. Determine
    # width independently from the copy lengths and disjoint live fields.
    probes = {
        0x5a77399:'488d7348',0x5a773ba:'48c7833005000014000000',
        0x5a773c5:'488dbb38050000',0x5a773d7:'48b80000000000001440',
        0x5a773e1:'488983180a0000',0x5a7745f:'488db338050000',
        0x5a77466:'4c8da3200a0000',0x5a77472:'4c89e7',
        0x5a776a8:'488dbb200f0000',0x5a7771f:'0fb683d0100000',
        0x5a779a8:'0fb68368140000',0x5a78f18:'c683d010000002'}
    for pc in (0x5a773cc,0x5a7746d,0x5a774c1,0x5a77539,0x5a77615):
        probes[pc] = 'bae0040000'
    for pc in (0x5a7769d,0x5a776af):
        probes[pc] = 'ba50050000'
    for pc in (0x5a773d1,0x5a77475,0x5a774ce,0x5a7753e):
        b = read(img,pc,6)
        if not (b[:2]==b'\xff\x15' and dest(b,pc,2)==0x64df508):
            raise AssertionError()
        probes[pc] = b.hex()
    if not (read(img,OUTER+7,4)==bytes.fromhex('4883c770')):
        raise AssertionError()
    base = 0xf20+0x70
    args = {0x5a77a2a:(HEAD,0x1c8),0x5a77aae:(BODY,0x200),0x5a78478:(WRITE,0x1d8),
            0x5a78da1:(WRITE,0x1d8),0x5a78e65:(OPT,0x170),0x5a78d84:(LINKS,0xc0),
            0x5a78ef9:(LINKS,0xc0),0x5a78f26:(OUTER,-0x70)}
    for pc,(d,offset) in args.items():
        if not ((pc,d) in {(r[2],r[4]) for r in shared}):
            raise AssertionError()
        probes[pc-7] = '488dbb'+struct.pack('<i',base+offset).hex()
    for pc,b in probes.items():
        if not (poll<=pc<ends[poll] and read(img,pc,len(b)//2).hex()==b):
            raise AssertionError(hex(pc))
    print('incoming',len(incoming),'poll',hex(poll),'helper edges',len(shared),'locations',len(locations))
    return dict(incoming=incoming,shared=shared,locations=locations,slots=SLOTS,
                base=base,arguments=args,probes=probes)


def review(root,previous,ends):
    digest = sha(previous.read_bytes())
    if not (digest=='5aba64576998da04ded2f1d7e75a11c5f936101d3d3c3e5a9f7fcca274d27d63'):
        raise AssertionError()
    with previous.open() as fp:
        src = csv.DictReader(fp,delimiter='\t')
        columns = src.fieldnames
        rows = list(src)
    if not (len(rows)==10075):
        raise AssertionError()
    stream = io.StringIO()
    writer = csv.DictWriter(stream,fieldnames=columns,delimiter='\t',lineterminator='\n')
    writer.writeheader()
    counts = Counter()
    last = n = 0
    selected = {}
    for row in rows:
        a = int(row['start'],16)
        if not (a>=last and int(row['end'],16)==ends[a]):
            raise AssertionError()
        last = ends[a]
        if a==WORK:
            if not ((row['basis'],row['component'],row['review_status'])==('work drop','consensus','open')):
                raise AssertionError()
            row.update(review_status='extent',window_or_packet='RE-001-node115-consensus-timeout-chain/records.json')
        if a in KEY:
            selected[a] = row['review_status']
        writer.writerow(row)
        if row['component']=='consensus':
            counts[row['review_status']]+=1
            n+=ends[a]-a
    if not (selected=={OPT:'reloc',WORK:'extent',TASK:'reloc',OUTER:'reloc',LIMIT:'reloc',REPORT:'reloc'}):
        raise AssertionError()
    if not (counts==Counter(raw=170,reloc=498,extent=2,open=37) and n==480136):
        raise AssertionError()
    data = stream.getvalue().encode()
    (root/'members.tsv').write_bytes(data)
    print('review',len(rows),'consensus',sum(counts.values()),n,sorted(counts.items()),sha(data))
    return dict(previous=digest,tsv_sha256=sha(data),intervals=len(rows),consensus=counts,bytes=n)


if __name__=='__main__':
    if not (__debug__):
        raise AssertionError()
    root = Path(sys.argv[1])
    img,ends,windows,gap,obj,thin = measure(root)
    # These are two distinct compilations. Check the common envelope and
    # retain both mismatched helper bodies, without splicing either build.
    misses = {}
    cross = {}
    for a in (TASK,LIMIT,REPORT,OUTER,SLEEP,LINKS,HANDLE):
        normal,typed = raw(obj,section(obj,a)),raw(thin,section(thin,a))
        if not (normal['source']==typed['source']):
            raise AssertionError()
        for d,x,y in zip(EDGES[a],normal['fields'],typed['fields'],strict=True):
            if not (x[:3]==y[:3]):
                raise AssertionError()
            if d in (WORK,OUTER):
                if not (y[3]==section(thin,d).name[6:]):
                    raise AssertionError()
            else:
                if not (x==y):
                    raise AssertionError()
        cross[hex(a)] = dict(symbol=typed['symbol'],fields=typed['fields'])
    for a,elf,n in [(TIMER,thin,210),(PAIR,obj,164),(SINGLE,obj,81)]:
        s = section(elf,a)
        if not (s.data_size==n and n!=ends[a]-a):
            raise AssertionError()
        misses[hex(a)] = raw(elf,s)
    routes = graph(img,ends)
    inventory = review(root,Path(sys.argv[2]),ends)
    data = json.dumps(dict(target=SHA,windows=windows,unequal=gap,alternate=misses,
                           typed_bindings=cross,routes=routes,review=inventory),indent=2,sort_keys=True)+'\n'
    path = HERE/'records.json'
    if sys.argv[3:]==['--write']:
        path.write_text(data)
    else:
        if not (data==path.read_text()):
            raise AssertionError()

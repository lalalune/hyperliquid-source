"""RE-001 #3929. Consensus listener task. Static replay, MIT."""
from collections import Counter, defaultdict
import csv
import io
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path('research/work-items')
sys.path.insert(0,str(ROOT/'RE-001-node115-counter-owners'))
from compare_counter import (Image,SHA,TARGET,sha,ELFFile,read,fields,ref_name,
                             dest,load_fdes,eh_frame_records,unwind,inv,CACHE_SHA,
                             CLEAN,RESUME,raw)

BASE = '4afce5e6d65973271b125d233b1ac78f8bb36293'
TASK,POLL,TABLE = 0x2a998b0,0x2afa140,0x6447210
LEFT,RIGHT,BOX = 0x2af0660,0x2cbbbe0,0x2a90fe0
LISTEN,PAIR,LIMIT,HANDLES = 0x2abac90,0x2ab5540,0x2ab9110,0x2ac1fb0
ACCEPT,INNER,SEND,WORK = 0x2a93410,0x2a97cd0,0x2ac03f0,0x2ac1ea0
DEREG,CLOSE,REG = 0x26eace0,0x64dfe78,0x2abbe70
SEM,LOCAL,PEER,LINK = 0x64e21f8,0x64e6f38,0x64e6f40,0x64e6f20
A,B,WRITER,U,V = 0x64e7258,0x64e7260,0x64e7208,0x64e6f08,0x64e6f10
SLOTS = {SEM:0x5ce88c0, LOCAL:0x5a8df90, PEER:0x5a8ddb0, LINK:0x5a8ca60,
         A:0x5a8e800, B:0x5a8e320, WRITER:0x5a8c110, U:0x5a8e150, V:0x5a8e8a0,
         CLEAN:0x1680cab}
SOCKET = [DEREG,CLOSE,REG]
CHANNELS = [PEER,HANDLES,SEND,LINK,WORK]
NORMAL = SOCKET*3+CHANNELS+[A,B]
FAIL = [CLOSE,REG,CLEAN]*2+[CLOSE,REG,LISTEN,LISTEN]+CHANNELS+[PAIR,WRITER]
LINKS = {
    TASK:[ACCEPT]*3+[SEM,INNER,LOCAL]+NORMAL*2+[WRITER,B,CLEAN,B,CLEAN,INNER,CLEAN]
         +FAIL+[CLEAN]+FAIL+[RESUME,CLEAN,ACCEPT,ACCEPT,LIMIT,LOCAL]+[LISTEN]*3
         +CHANNELS+[PAIR,WRITER,CLEAN,CLEAN],
    PAIR:[A,B,B,RESUME,CLEAN],
    LIMIT:[SEM,INNER,INNER,RESUME,CLEAN],
    HANDLES:[U,V,V,V,V,RESUME,CLEAN],
    LISTEN:SOCKET+[CLOSE,REG,RESUME,CLEAN],
}
KEYS = {TASK:'entry',PAIR:'Pair',LIMIT:'Limit',HANDLES:'Handles',LISTEN:'socket..TcpListener'}
NAMES = {d:'9drop_slow' for d in SLOTS}
NAMES.update({CLEAN:'panic_in_cleanup',RESUME:'_Unwind_Resume',DEREG:'6socket10deregister',
              REG:'socket..Registration',CLOSE:'close',ACCEPT:'Value$LT$54_usize',
              INNER:'Value$LT$97_usize',SEND:'Value$LT$3_usize$GT$',WORK:'Value$LT$3_usize$C$1_'})


def collect(root,mode):
    obj = ELFFile(io.BytesIO((root/(mode+'.o')).read_bytes()))
    bodies = {}
    for a,key in KEYS.items():
        sym, = [q for q in obj.get_section_by_name('.symtab').iter_symbols()
                if q['st_info']['type']=='STT_FUNC' and 'drop_in_place$LT$server..'+key in q.name]
        sec = bodies[a] = obj.get_section(sym['st_shndx'])
        if not (sym['st_value']==0 and sym['st_size']==sec.data_size and sec.name=='.text.'+sym.name):
            raise AssertionError()
    return obj,bodies


def compare(root,img,ends):
    obj,secs = collect(root,'normal')
    frames = {r['start']:dict(r,end=ends[r['start']]) for r in eh_frame_records(img.data)[1]
              if r['start'] in LINKS}
    elf = ELFFile(io.BytesIO(img.data))
    dyn = elf.get_section_by_name('.rela.dyn')
    close, = [r for r in dyn.iter_relocations() if r['r_offset']==CLOSE]
    if not (close['r_info_type']==6 and close['r_addend']==0):
        raise AssertionError()
    if not (elf.get_section(dyn['sh_link']).get_symbol(close['r_info_sym']).name=='close'):
        raise AssertionError()
    names,rows = {},{}
    for a,sec in secs.items():
        row = raw(obj,sec)
        t = read(img,a,ends[a]-a)
        b = sec.data()
        if not (len(b)==len(t)):
            raise AssertionError()
        mask = set()
        for (o,k,ad,q),d in zip(fields(obj,sec),LINKS[a],strict=True):
            n = ref_name(obj,q)
            if not (ad==-4 and b[o:o+4]==bytes(4)):
                raise AssertionError()
            if not (names.setdefault(d,n)==n):
                raise AssertionError()
            if d in secs:
                if not (secs[d].name=='.text.'+n==obj.get_section(q['st_shndx']).name):
                    raise AssertionError()
            else:
                if not (NAMES[d] in n):
                    raise AssertionError()
            if d in SLOTS or d==CLOSE:
                if not (k==9 and b[o-2:o] in (b'\xff\x15',b'\xff\x25')):
                    raise AssertionError()
                if d!=CLOSE:
                    if not (img.relative[d]==SLOTS[d] and SLOTS[d] in ends):
                        raise AssertionError()
            else:
                if not (k==4 and b[o-1] in (232,233)):
                    raise AssertionError()
                if not (d in ends or (d==RESUME and img.within(d,'.plt'))):
                    raise AssertionError()
            mask.update(range(o,o+4))
        if not (len(mask)==4*len(LINKS[a])):
            raise AssertionError()

        def fixed(x):
            return len(x)==len(t) and all(i in mask or v==x[i] for i,v in enumerate(b))

        def vector(x,p):
            return [dest(x,p,o) for o,*_ in row['fields']]

        def good(x):
            return fixed(x) and vector(x,a)==LINKS[a]

        if not (good(t) and not good(t[:-1]) and not good(t+b'\0')):
            raise AssertionError()
        for i,v in enumerate(t):
            if not (not good(t[:i]+bytes([v^1])+t[i+1:])):
                raise AssertionError()
        swaps = []
        for (o,*_),d in zip(row['fields'],LINKS[a],strict=True):
            alt = {A:B,B:A,WORK:SEND,SEND:WORK,U:V,V:U,SEM:LOCAL,ACCEPT:0x5a3a360}.get(d)
            if alt:
                x = t[:o]+struct.pack('<i',alt-a-o-4)+t[o+4:]
                if not (fixed(x) and not good(x)):
                    raise AssertionError()
                swaps.append([o,d,alt])
        same = [p for p,e in ends.items() if e-p==len(b)]
        hits = [[p,*vector(x,p)] for p in same if fixed(x:=read(img,p,len(t)))]
        full = [p for p,*ds in hits if ds==LINKS[a]]
        if not (a in full):
            raise AssertionError()
        if a==TASK:
            if not (full==[TASK]):
                raise AssertionError()
        u = unwind(img,obj,sec,frames[a])
        row.update(start=a,end=ends[a],target=t.hex(),links=LINKS[a],same_size=len(same),
                   fixed_hits=hits,full=full,unwind=u,swaps=swaps,raw=sum(v==w for v,w in zip(b,t)),
                   fixed=len(t)-len(mask))
        rows[hex(a)] = row
        print(hex(a),len(t),'raw',row['raw'],'fixed',row['fixed'],'fields',len(LINKS[a]),
              'same size',len(same),'fixed hits',len(hits),'bound',len(full),'swaps',len(swaps),
              'LSDA',len(u['lsda_hex'])//2,'FDE fixed',u['same_fixed'])
    if not (len(names)==len(set(names.values()))):
        raise AssertionError()
    # The gossip limit and listener have the same compiled shapes.
    # Use their complete resolved vectors as negative controls.
    prior = (ROOT/'RE-001-node115-accept-cancellation/records.json').read_bytes()
    if not (sha(prior)=='31ff08e0cc3472417513c9c3f2413646e0d5635b0bf42a6385e2a919f51a6daf'):
        raise AssertionError()
    siblings = json.loads(prior)['windows']
    if not (siblings['0x5a50010']['fields'][0][3]==names[SEM]):
        raise AssertionError()
    if not (bytes.fromhex(siblings['0x2a93410']['target'])==read(img,ACCEPT,ends[ACCEPT]-ACCEPT)):
        raise AssertionError()
    for a,other in [(LIMIT,0x5a50010),(LISTEN,0x5a51090)]:
        ours = rows[hex(a)]
        theirs = siblings[hex(other)]
        if not (ours['source']==theirs['source']):
            raise AssertionError()
        if not ([other,*[f[4] for f in theirs['fields']]] in ours['fixed_hits']):
            raise AssertionError()
        if not (other not in ours['full']):
            raise AssertionError()
        print('reject sibling',hex(a),hex(other))
    controls = {}
    baseline = rows[hex(TASK)]
    for mode in ('hidden','short','reverse'):
        other,neg = collect(root,mode)
        record = raw(other,neg[TASK])
        b = secs[TASK].data()
        bad = neg[TASK].data()
        if not (len(b)==len(bad)):
            raise AssertionError()
        changes = [i for i,v in enumerate(b) if bad[i]!=v]
        if not (len(changes)=={'hidden':51,'short':1,'reverse':0}[mode]):
            raise AssertionError()
        normal_names = [f[3] for f in baseline['fields']]
        different = [o for n,(o,k,ad,m) in zip(normal_names,record['fields'],strict=True) if n!=m]
        if mode=='short':
            if not (changes==[11] and not different):
                raise AssertionError()
        if mode=='reverse':
            if not (len(different)==6):
                raise AssertionError()
            alt = {A:B,B:A}
            if not (all(f[3]==names[alt.get(d,d)] for f,d in zip(record['fields'],LINKS[TASK],strict=True))):
                raise AssertionError()
            if not (secs[PAIR].data()==neg[PAIR].data()):
                raise AssertionError()
            record['pair'] = raw(other,neg[PAIR])
            if not (all(f[3]==names[alt.get(d,d)] for f,d in zip(record['pair']['fields'],LINKS[PAIR],strict=True))):
                raise AssertionError()
        record.update(changes=changes,different_names=different)
        controls[mode] = record
        print(mode,len(bad),'byte differences',len(changes),'symbol changes',len(different))
    return rows,controls


def graph(img,ends,reg):
    if not (sha(inv.CACHE.read_bytes())==CACHE_SHA):
        raise AssertionError()
    if not (read(img,TABLE+8,16)==struct.pack('<QQ',0x9a0,8)):
        raise AssertionError()
    if not (TABLE+8 not in img.relative and TABLE+16 not in img.relative):
        raise AssertionError()
    for d,p in [(TASK,TABLE),(POLL,TABLE+24)]:
        if not ([slot for slot,target in img.relative.items() if target==d]==[p]):
            raise AssertionError()
    incoming = {TASK:{LEFT:1,BOX:1},TABLE:{LEFT:2,BOX:2},BOX:{RIGHT:1},
                LIMIT:{TASK:1,POLL:1},ACCEPT:{TASK:5,POLL:5,0x2aacdb0:5}}
    edges,paths = defaultdict(list),defaultdict(list)
    locations = img.locations()
    with inv.CACHE.open() as fp:
        if not (json.loads(next(fp))==[SHA,'5.0.7']):
            raise AssertionError()
        for line,(a,e) in zip(fp,ends.items(),strict=True):
            start,end,_,refs = json.loads(line)
            if not ((a,e)==(start,end)):
                raise AssertionError()
            for offset,kind,d in refs:
                pc = a+offset
                if d in incoming:
                    length = 7 if d==TABLE else 5
                    b = read(img,pc,length)
                    if not (dest(b,pc,length-4)==d):
                        raise AssertionError()
                    if d==TABLE:
                        if not (kind=='lea' and b[1]==0x8d):
                            raise AssertionError()
                    else:
                        if not (b[0]=={'call':232,'jump':233}[kind]):
                            raise AssertionError()
                    edges[d].append([a,pc,b.hex()])
                if a in (LEFT,RIGHT,BOX,POLL) and d in locations and not locations[d].startswith('/'):
                    paths[a].append([pc,d,locations[d],*struct.unpack('<II',read(img,d+16,8))])
    for d,expected in incoming.items():
        if not (Counter(x[0] for x in edges[d])==Counter(expected)):
            raise AssertionError()
    if not ({x[2] for x in paths[POLL]}=={'node/src/consensus/server.rs'}):
        raise AssertionError()
    if not ({x[2] for x in paths[BOX]}=={'base/src/lu.rs'}):
        raise AssertionError()

    def span(p,e):
        return [p,read(img,p,e-p).hex()]

    def branch(pc,d,op=b'\xe8'):
        b = read(img,pc,len(op)+4)
        if not (b.startswith(op) and dest(b,pc,len(op))==d):
            raise AssertionError()

    def word(pc,op,n):
        code = bytes.fromhex(op)+struct.pack('<I',n)
        if not (read(img,pc,len(code))==code):
            raise AssertionError()
    for init,base in [(0x2af264a,0x5f0),(0x2cbdd22,0x6a0)]:
        word(init,'c68424',base+0x998)
        if not (read(img,init+7,1)==b'\0'):
            raise AssertionError()
    word(0x2af2669,'488db424',0x5f0)
    word(0x2cbdd2a,'488d9424',0x6a0)
    branch(0x2cbdd32,BOX)
    for alloc,copy,spawn in [(0x2af2652,0x2af2671,0x2af26a2),(0x2a90ff4,0x2a91007,0x2a91037)]:
        word(alloc,'bf',0x9a0)
        branch(alloc+5,0x64df480,b'\xff\x15')
        word(copy,'ba',0x9a0)
        branch(copy+(8 if spawn==0x2af26a2 else 11),0x64df508,b'\xff\x15')
        branch(spawn,0x15d6730)
    for load in (0x2afa157,0x2a998b8):
        word(load,'0fb687',0x998)
    for pc,value in [(0x2afa2ee,2),(0x2afabf5,3)]:
        word(pc,'c683',0x998)
        if not (read(img,pc+6,1)==bytes([value])):
            raise AssertionError()
    word(0x2afa1ff,'488983',0x108)
    word(0x2afa206,'488dbb',0x110)
    branch(0x2afa20d,0x60613a,b'\x48\x8d\x0d')
    if not (read(img,0x60613a,13)==b'consensus_rpc'):
        raise AssertionError()
    word(0x2afa21e,'41b8',13)
    branch(0x2afa224,0x64e7520,b'\xff\x15')
    if not (img.relative[0x64e7520]==0x47710e0):
        raise AssertionError()
    word(0x2afae01,'488dbb',0x110)
    branch(0x2afae08,LIMIT)
    for i in range(3):
        for first in (0x2a998d7,0x2afa39d):
            pc = first+12*i
            word(pc-7,'488dbb',0x430+i*448)
            branch(pc,ACCEPT)
    # Distinguish both 40-byte sender fields with the actual secondary calls.
    nested = {}
    for a,helper,slot,slow in [(SEND,0x2cd01d0,0x64e6ef8,0x5a8d2f0),
                               (WORK,0x2cd0010,0x64e6f00,0x5a8d900)]:
        if not (ends[a]-a==270):
            raise AssertionError()
        branch(a+41,helper)
        for off in (157,221):
            branch(a+off,slot,b'\xff\x15')
        if not (img.relative[slot]==slow):
            raise AssertionError()
        if not (read(img,a+142,3)==b'\xff\x50\x08'):
            raise AssertionError()
        nested[hex(a)] = dict(helper=helper,slot=slot,target=slow,
                              evidence=[span(a+41,a+46),span(a+142,a+163),span(a+221,a+227)])
    targets = set(KEYS)|set(SLOTS.values())|{LEFT,RIGHT,POLL,BOX,0x47710e0,0x15d6730,0x2aacdb0}
    targets.update(d for d in NAMES if d in ends)
    targets.update(d[k] for d in nested.values() for k in ('helper','target'))
    members = {}
    for a in sorted(targets):
        w = reg.get(a,{})
        members[hex(a)] = [a,ends[a],w.get('id'),w.get('dependency') or w.get('component'),inv.status(w)]
    print('incoming',{hex(a):len(edges[a]) for a in incoming},'table',hex(TABLE),'size',0x9a0)
    return dict(members=members,edges=edges,locations=paths,nested=nested,slots=SLOTS,
                table=[TABLE,TASK,0x9a0,8,POLL],spans=[span(a,e) for a,e in [
                    (0x2af264a,0x2af26a7),(0x2cbdd22,0x2cbdd37),(BOX,0x2a9103c),
                    (0x2afa157,0x2afa15e),(0x2afa1ff,0x2afa22a),(0x2afa2ee,0x2afa2f5),
                    (0x2afa396,0x2afa3ba),(0x2afabf5,0x2afabfc),(0x2afae01,0x2afae0d)]])


def review(root,previous,ends,reg):
    digest = sha(previous.read_bytes())
    if not (digest=='6ee6ba2594a930ec255a3263d7d37aa6b5ef9f3bbde0c58d3a7c6d6972886458'):
        raise AssertionError()
    with previous.open() as fp:
        src = csv.DictReader(fp,delimiter='\t')
        columns = src.fieldnames
        members = {int(r['start'],16):r for r in src}
    if not (len(members)==10074 and not members.keys() & KEYS.keys()):
        raise AssertionError()
    if not (TASK not in reg and all(reg[a]['dependency']=='rust-core' for a in KEYS if a!=TASK)):
        raise AssertionError()
    for a in (ACCEPT,POLL,SEND,WORK):
        if not (members[a]['component']=='consensus'):
            raise AssertionError()
    if not (members[BOX]['component']=='foundation'):
        raise AssertionError()
    members[TASK] = dict(zip(columns,[hex(TASK),hex(ends[TASK]),'consensus',
        'server task table 0x6447210','reloc','RE-001-node115-consensus-task-drop/records.json',
        '-','-','open'],strict=True))
    stream = io.StringIO()
    writer = csv.DictWriter(stream,fieldnames=columns,delimiter='\t',lineterminator='\n')
    writer.writeheader()
    last = 0
    counts = Counter()
    n = 0
    for a,row in sorted(members.items()):
        if not (a>=last and int(row['end'],16)==ends[a]):
            raise AssertionError()
        last = ends[a]
        writer.writerow(row)
        if row['component']=='consensus':
            counts[row['review_status']]+=1
            n+=ends[a]-a
    if not (counts==Counter(raw=170,reloc=495,extent=1,open=41)):
        raise AssertionError()
    print('review',len(members),'consensus',sum(counts.values()),n,sorted(counts.items()))
    data = stream.getvalue().encode()
    (root/'members.tsv').write_bytes(data)
    return dict(previous=digest,tsv_sha256=sha(data),intervals=len(members),consensus=counts,bytes=n)


def run(root,previous):
    img = Image(TARGET.read_bytes())
    if not (sha(img.data)==SHA):
        raise AssertionError()
    print('node 115',SHA,'registry',BASE)
    ends = dict(load_fdes(img.data))
    windows,controls = compare(root,img,ends)
    if not (all(r['unwind']['same_fixed'] for r in windows.values())):
        raise AssertionError()
    inv.BASE = BASE
    reg,_ = inv.registry(img,ends)
    routes = graph(img,ends,reg)
    inventory = review(root,previous,ends,reg)
    return json.dumps(dict(target=SHA,snapshot=BASE,windows=windows,controls=controls,
                           routes=routes,review=inventory),indent=2,sort_keys=True)+'\n'


if __name__=='__main__':
    if not (__debug__):
        raise AssertionError()
    data = run(Path(sys.argv[1]),Path(sys.argv[2]))
    path = HERE/'records.json'
    if sys.argv[3:]==['--write']:
        path.write_text(data)
    else:
        if not (data==path.read_text()):
            raise AssertionError()

"""RE-001 #3929. Node 115 counter cleanup. Static only. MIT."""
from collections import Counter, defaultdict
import csv
import io
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

HERE = Path(__file__).resolve().parent
ROOT = Path('research/work-items')
sys.path.insert(0, str(ROOT / 'RE-001-node115-connection-captures'))
from check_captures import (Image, SHA, TARGET, sha, ELFFile, read, fields, ref_name,
                            dest, load_fdes, eh_frame_records, unwind, inv, CACHE_SHA,
                            CLEAN, RESUME)

BASE = 'feaa4e91e0a175ffaf5d32c4d01ab98973ff1d7d'
STATE, ARC, WRITER = 0x5a59fb0, 0x5a8e750, 0x5a4d200
C, B, FREE = 0x4ecfb10, 0x4ecfb50, 0x64df4a0
LINKS = {STATE:[FREE]*5+[WRITER,FREE,C,WRITER,CLEAN,B,RESUME],
         ARC:[STATE,FREE,FREE,RESUME], C:[FREE], B:[FREE]}
SLOTS = {FREE:0x635de30, CLEAN:0x1680cab}
NAMES = {FREE:'_rjem_sdallocx', RESUME:'_Unwind_Resume', CLEAN:'panic_in_cleanup',
         WRITER:'5state6WriterE', STATE:'5state5StateE', ARC:'5state6SharedE9drop_slow',
         C:'8RawTableTAhj10_hE', B:'8RawTableTyAyj3_E'}


def objects(path):
    result = defaultdict(list)
    for p in sorted(path.glob('state.state.*.rcgu.o')):
        obj = ELFFile(io.BytesIO(p.read_bytes()))
        for sym in obj.get_section_by_name('.symtab').iter_symbols():
            if sym['st_info']['type'] != 'STT_FUNC':
                continue
            sec = obj.get_section(sym['st_shndx'])
            if not (sec.name == '.text.'+sym.name and sym['st_value']==0 and sym['st_size']==sec.data_size):
                raise AssertionError()
            for a in LINKS:
                if NAMES[a] in sym.name and (a!=STATE or '13drop_in_placeNt' in sym.name):
                    result[a].append((obj,sec))
            if '5state5StateE9drop_slow' in sym.name:
                result['bare'].append((obj,sec))
    if not ({a:len(x) for a,x in result.items()} == {STATE:2, ARC:1, C:1, B:1, 'bare':1}):
        raise AssertionError()
    # Resolve the local section within Arc's own object. Rust uses the same
    # mangled name for another private instantiation in a different CGU.
    owner = result[ARC][0][0]
    result[STATE].sort(key=lambda row:row[0] is not owner)
    if not (result[STATE][0][0] is owner):
        raise AssertionError()
    return {a:x[0] for a,x in result.items()},result[STATE][1]


def raw(obj,sec):
    return dict(symbol=sec.name[6:],source=sec.data().hex(),
                fields=[[o,k,ad,ref_name(obj,q)] for o,k,ad,q in fields(obj,sec)])


def compare(root,img,ends):
    good,twin = objects(root/'normal')
    bad,_ = objects(root/'swapped')
    frames = {r['start']:dict(r,end=ends[r['start']]) for r in eh_frame_records(img.data)[1]
              if r['start'] in LINKS}
    rows,controls = {},{}
    for a,links in LINKS.items():
        obj,sec = good[a]
        b,t = sec.data(),read(img,a,ends[a]-a)
        if not (len(b)==len(t)):
            raise AssertionError()
        row = raw(obj,sec)
        mask = set()
        for (o,k,ad,q),d in zip(fields(obj,sec),links,strict=True):
            name = ref_name(obj,q)
            if not (NAMES[d] in name and ad==-4 and b[o:o+4]==bytes(4)):
                raise AssertionError()
            if d in SLOTS:
                if not (k==9 and b[o-2:o] in (b'\xff\x15',b'\xff\x25')):
                    raise AssertionError()
                if not (img.relative[d]==SLOTS[d] and SLOTS[d] in ends):
                    raise AssertionError()
            else:
                if not (k==4 and b[o-1]==232):
                    raise AssertionError()
                if not (d in ends or (d==RESUME and img.within(d,'.plt'))):
                    raise AssertionError()
                if d in LINKS:
                    if not (good[d][1].name=='.text.'+name):
                        raise AssertionError()
                if d==STATE:
                    if not (obj.get_section(q['st_shndx']).name==good[d][1].name):
                        raise AssertionError()
            mask.update(range(o,o+4))
        if not (len(mask)==4*len(links)):
            raise AssertionError()

        def fixed(x):
            return len(x)==len(b) and all(i in mask or x[i]==v for i,v in enumerate(b))

        def vector(x,va):
            return [dest(x,va,o) for o,*_ in row['fields']]

        def accepts(x):
            return fixed(x) and vector(x,a)==links

        if not (accepts(t) and not accepts(t[:-1]) and not accepts(t+b'\0')):
            raise AssertionError()
        for i,v in enumerate(t):
            if not (not accepts(t[:i]+bytes([v^1])+t[i+1:])):
                raise AssertionError()
        if a==STATE:
            if not (raw(*twin)==row):
                raise AssertionError()
            o = row['fields'][7][0]
            other = t[:o]+struct.pack('<i',B-a-o-4)+t[o+4:]
            if not (fixed(other) and not accepts(other)):
                raise AssertionError()
        if a in (STATE,ARC):
            key = 'swapped' if a==STATE else 'bare'
            control = controls[key] = raw(*(bad[STATE] if a==STATE else good['bare']))
            x = bytes.fromhex(control['source'])
            if not (len(b)==len(x) and not fixed(x)):
                raise AssertionError()
            diff = [i for i,v in enumerate(b) if i not in mask and x[i]!=v]
            if a==ARC:
                if not (diff==[10,30,77]):
                    raise AssertionError()
            control['changed_outside_positive_fields']=diff
            print(key,len(x),'changed outside positive fields',len(diff))
        same = [p for p,e in ends.items() if e-p==len(t)]
        hits = [[p,*vector(x,p)] for p in same if fixed(x:=read(img,p,len(t)))]
        full = [p for p,*ds in hits if ds==links]
        if not (a in full):
            raise AssertionError()
        if a in (STATE,ARC):
            if not (full==[a]):
                raise AssertionError()
        u = unwind(img,obj,sec,frames[a])
        row.update(start=a,end=ends[a],target=t.hex(),links=links,same_size=len(same),
                   fixed_hits=hits,full=full,unwind=u,raw=sum(v==w for v,w in zip(b,t)),
                   fixed=len(t)-len(mask))
        rows[hex(a)] = row
        print(hex(a),len(t),'raw',row['raw'],'fixed',row['fixed'],'fields',len(links),
              'same size',len(same),'fixed hits',len(hits),'bound',len(full),
              'LSDA',len(u['lsda_hex'])//2,'FDE fixed',u['same_fixed'])
    return rows,controls


CTOR, INIT, GOSSIP, ABCI = 0x4784130,0x4783530,0x5a39840,0x2a92c20
POLL, START, DROP, CLIENT = 0x5a5e290,0x5a62220,0x5a5c3f0,0x5a4c110
LEFT, RIGHT, POLICY = 0x2ad5980,0x2ad6560,0x2ac0710
NEW, SLOW, SPAWN, COPY = 0x64e7360,0x64e72d8,0x64e7430,0x64df508


def initial(root,img,ends):
    def load(mode):
        obj = ELFFile(io.BytesIO((root/(mode+'.o')).read_bytes()))
        sym, = obj.get_section_by_name('.symtab').get_symbol_by_name('exempt')
        sec = obj.get_section(sym['st_shndx'])
        if not (sec.name=='.text.exempt' and sym['st_size']==sec.data_size and not list(fields(obj,sec))):
            raise AssertionError()
        return obj,sec
    obj,sec = load('initial')
    row = raw(obj,sec)
    b = sec.data()
    if not (read(img,INIT,ends[INIT]-INIT)==b==bytes.fromhex('31c0c3')):
        raise AssertionError()
    control = raw(*load('opposite'))
    if not (control['source']!=row['source']):
        raise AssertionError()
    if not (all(b[:i]+bytes([v^1])+b[i+1:]!=read(img,INIT,3) for i,v in enumerate(b))):
        raise AssertionError()
    hits = [p for p,e in ends.items() if e-p==3 and read(img,p,3)==b]
    if not (INIT in hits and len(hits)==189):
        raise AssertionError()
    frame, = [r for r in eh_frame_records(img.data)[1] if r['start']==INIT]
    u = unwind(img,obj,sec,dict(frame,end=ends[INIT]))
    row.update(start=INIT,end=ends[INIT],target=b.hex(),raw=3,fixed=3,unwind=u,full=hits)
    print(hex(INIT),'raw 3, raw hits',len(hits),'FDE fixed',u['same_fixed'])
    simple = obj.get_section_by_name('.text.private_v4')
    if not (simple.data_size==54 and ends[GOSSIP]-GOSSIP==ends[ABCI]-ABCI==52):
        raise AssertionError()
    print('simple private_v4',simple.data_size,'versus 52 in both replacement callbacks')
    return row,dict(opposite=control,simple=raw(obj,simple))


TRACK, CHARGE, RESET, BUCKET, REFRESH = 0x477dea0,0x59db3a0,0x59db990,0x5617370,0x57d32a0


def graph(img,ends,reg):
    bindings = {CTOR:NEW,ARC:SLOW,START:SPAWN,POLL:0x64b8518,DROP:0x64b8500}
    incoming = {TRACK:{CTOR:1}, CHARGE:{POLL:1,0x5a5dbc0:1,0x5a628d0:1},
                STATE:{DROP:2,POLL:1,START:1,ARC:1}, SLOW:{CLIENT:2,POLICY:2,START:2},
                NEW:{LEFT:1,RIGHT:1,START:1,POLL:1}, INIT:{CTOR:1},
                ABCI:{LEFT:1,RIGHT:1}, GOSSIP:{START:1,POLL:1},
                SPAWN:{0x2aeaef0:1,0x2cb6500:1}}
    for d in set(bindings)|{STATE,INIT,ABCI,GOSSIP}:
        if not ([p for p,t in img.relative.items() if t==d]==([bindings[d]] if d in bindings else [])):
            raise AssertionError()
    if not (read(img,0x64b8508,16)==struct.pack('<QQ',0xa50,8)):
        raise AssertionError()
    elf = ELFFile(io.BytesIO(img.data))
    dyn = elf.get_section_by_name('.rela.dyn')
    r, = [r for r in dyn.iter_relocations() if r['r_offset']==COPY]
    if not (r['r_info_type']==6 and elf.get_section(dyn['sh_link']).get_symbol(r['r_info_sym']).name=='memcpy'):
        raise AssertionError()
    edges,locations = defaultdict(list),defaultdict(list)
    loc = img.locations()
    wanted = {RESET,BUCKET,REFRESH}|set(bindings)|set(incoming)|set().union(*incoming.values())|{CLIENT,POLICY}
    if not (sha(inv.CACHE.read_bytes())==CACHE_SHA):
        raise AssertionError()
    with inv.CACHE.open() as fp:
        if not (json.loads(next(fp))==[SHA,'5.0.7']):
            raise AssertionError()
        for line,(a,e) in zip(fp,ends.items(),strict=True):
            p,q,_,refs = json.loads(line)
            if not ((p,q)==(a,e)):
                raise AssertionError()
            for o,k,t in refs:
                pc = a+o
                if t in incoming:
                    n = {'call':5,'lea':7,'branch_slot':6}[k]
                    b = read(img,pc,n)
                    if not (dest(b,pc,n-4)==t):
                        raise AssertionError()
                    if not (b[:n-4] in (b'\xe8',b'\x48\x8d\x05',b'\xff\x15',b'\xff\x25')):
                        raise AssertionError()
                    edges[t].append([a,pc,k,b.hex()])
                if a in wanted and t in loc and not loc[t].startswith('/'):
                    locations[a].append([pc,t,loc[t],*struct.unpack('<II',read(img,t+16,8))])
    for d,callers in incoming.items():
        if not (Counter(r[0] for r in edges[d])==Counter(callers)):
            raise AssertionError()
    if not ({x[2] for x in locations[START]}=={'base/src/lu.rs'}):
        raise AssertionError()
    if not ('node/src/gossip_rpc.rs' in {x[2] for x in locations[POLL]}):
        raise AssertionError()
    if not (read(img,ABCI,ends[ABCI]-ABCI)==read(img,GOSSIP,ends[GOSSIP]-GOSSIP)):
        raise AssertionError()
    decoder = Cs(CS_ARCH_X86,CS_MODE_64)
    ops = {}
    for a in (LEFT,RIGHT,START,POLL,CTOR,TRACK,CHARGE,RESET,BUCKET):
        ops.update({i.address:i for i in decoder.disasm(read(img,a,ends[a]-a),a)})
    def expect(pc,mn,args):
        i = ops[pc]
        if not ((i.mnemonic,i.op_str)==(mn,args)):
            raise AssertionError((hex(pc),i.mnemonic,i.op_str,args))
    def mem(reg,off):
        return f'[{reg} + {off:#x}]'
    def rel(pc,n,t):
        if not (dest(ops[pc].bytes,pc,n-4)==t and ops[pc].size==n):
            raise AssertionError()
    def span(a,b):
        return [a,read(img,a,b-a).hex()]
    def tied(code,pc,want):
        return code[:3]==b'\x48\x8d\x05' and len(code)==7 and dest(code,pc,3)==want
    for d,alt in [(INIT,GOSSIP),(GOSSIP,ABCI),(ABCI,GOSSIP)]:
        for _,pc,kind,_ in edges[d]:
            code = read(img,pc,7)
            if not (kind=='lea' and tied(code,pc,d)):
                raise AssertionError()
            if not (not tied(code[:3]+struct.pack('<i',alt-pc-7),pc,d)):
                raise AssertionError()
    expect(0x4784147,'mov','r14, rdi')
    expect(0x4784482,'mov','qword ptr [r14 + 0x168], rax')
    expect(0x4784548,'mov','edx, 0xb0')
    rel(0x478454d,6,COPY)
    if not (all(any(mem('r14',x) in i.op_str for i in ops.values() if CTOR<=i.address<ends[CTOR])
               for x in (0x10,0x28,0x78,0x128,0x158,0x160,0x170,0x1a0,0x1d0,0x1f8))):
        raise AssertionError()
    # Producer, consumer and reset agree on the embedded tracker.
    if not (img.relative[0x6497658]==0x7e1c6a):
        raise AssertionError()
    if not (read(img,0x7e1c6a,28)==b'ip_rate_limiter_alert_config'):
        raise AssertionError()
    rel(0x47842ea,7,0x6497658)
    rel(0x4784354,5,TRACK)
    for pc,mn,args in [
        (0x4784344,'lea','rdi, [rsp + 0xc0]'),
        (0x477e0f1,'mov','qword ptr [rbx + 0x38], rax'),
        (0x477dfa9,'mov','qword ptr [rbx + 0x38], 0'),
        (0x4784371,'movups','xmm3, xmmword ptr [rsp + 0xf0]'),
        (0x4784391,'movaps','xmmword ptr [rsp + 0x1a0], xmm3'),
        (0x47844f9,'movaps','xmm3, xmmword ptr [rsp + 0x1a0]'),
        (0x4784501,'movups','xmmword ptr [r14 + 0x58], xmm3'),
        (0x5a5fed5,'lea','r12, [rbx + 0x20]'),
        (0x5a5fffb,'mov','rsi, r12'),
        (0x5a60015,'mov','rdi, r12'),
        (0x59db3ba,'mov','rax, qword ptr [rdi + 0x168]'),
        (0x59db3d5,'call','rax'),
        (0x59db3df,'lea','rsi, [r14 + 0x128]'),
        (0x59db606,'lea','rdi, [r14 + 0x170]'),
        (0x5617390,'mov','r15, rsi'),
        (0x56173a5,'mov','rdi, r15'),
        (0x59dbba9,'lea','rdi, [rbx + 0x28]')]:
        expect(pc,mn,args)
    rel(0x5a5fffe,5,BUCKET)
    rel(0x5a60018,5,CHARGE)
    rel(0x56173a8,5,RESET)
    rel(0x59dbbad,7,0x64b6f68)
    rel(0x59dbbb4,5,REFRESH)
    if not ([0x59dbbad,0x64b6f68,'net_utils/src/rate_limiter.rs',131,20] in locations[RESET]):
        raise AssertionError()
    if not ([0x477e09e,0x6496e78,'base/src/file_mod_time_tracker.rs',119,17] in locations[TRACK]):
        raise AssertionError()
    if not (loc[0x64b0c18]=='base/src/file_mod_time_tracker.rs'):
        raise AssertionError()
    joins = [span(a,b) for a,b in [(0x47842ea,0x47843a9),(0x477df7d,0x477dfb1),
              (0x477e0d5,0x477e0f5),(0x5a5fed5,0x5a5fed9),(0x5a5fff3,0x5a6001d),
              (0x5617381,0x56173ad),(0x59dbba9,0x59dbbb9),(0x59db3b7,0x59db3e6)]]
    rows = []
    for a,pc,base,seconds,cb,label in [
            (START,0x5a62480,0xd28,60,GOSSIP,'gossip_rpc_blocks'),
            (POLL,0x5a5e358,0x1490,60,GOSSIP,'gossip_rpc_requests'),
            (LEFT,0x2ad5ad2,0x3380,600,ABCI,'abci_stream'),
            (RIGHT,0x2ad66b2,0x3380,600,ABCI,'abci_stream')]:
        expect(pc-21,'lea','rdi, '+mem('rsp',base))
        expect(pc-5,'mov',f'esi, {seconds:#x}')
        rel(pc,6,NEW)
        lea = pc+(10 if a==POLL else 6)
        rel(lea,7,cb)
        if not ([a,lea,'lea',ops[lea].bytes.hex()] in edges[cb]):
            raise AssertionError()
        expect(lea+7,'mov','qword ptr '+mem('rsp',base+0x168)+', rax')
        if a in (LEFT,RIGHT):
            start = pc-73
            if not (ops[start].mnemonic=='movabs'):
                raise AssertionError()
            value = ops[start].bytes[2:9]+ops[start+13].bytes[-4:]
            expect(start+10,'mov','qword ptr [rax], rcx')
            expect(start+13,'mov','dword ptr [rax + 7], 0x6d616572')
        else:
            start = 0x5a6243d if a==START else 0x5a5e310
            addr = 0x93ab94 if a==START else 0x93ab1f
            rel(start,ops[start].size,addr)
            value = read(img,addr,16 if a==START else 15)+ops[start+(10 if a==START else 12)].bytes[-(1 if a==START else 4):]
        if not (value==label.encode()):
            raise AssertionError()
        if a==POLL:
            expect(pc+6,'lea','rdi, [rbx + 0x20]')
            expect(lea+15,'lea','rsi, '+mem('rsp',base))
            expect(0x5a5e379,'mov','edx, 0x200')
            rel(0x5a5e37e,6,COPY)
            end = 0x5a5e384
        else:
            abci = a!=START
            tmp,src,block = (0x638f,0x6388,0x370) if abci else (0x27,0x20,0x228)
            cursor = lea+15
            expect(cursor,'lea','rdi, '+mem('rsp',tmp))
            cursor += ops[cursor].size
            expect(cursor,'lea','rsi, '+mem('rsp',base))
            cursor += ops[cursor].size
            rel(cursor if abci else 0x5a623b3,7,COPY)
            cursor += 7 if abci else 0
            expect(cursor,'mov','edx, 0x200')
            expect(cursor+5,'call','r14' if abci else 'r12')
            cursor += 8
            for delta in (0,8,16):
                typ = 'byte' if delta==16 else 'qword'
                expect(cursor,'mov',typ+' ptr '+mem('rsp',block+delta)+', '+str(int(delta!=16)))
                cursor += ops[cursor].size
            expect(cursor,'lea','rdi, '+mem('rsp',block+17))
            cursor += ops[cursor].size
            expect(cursor,'lea','rsi, '+mem('rsp',src))
            cursor += ops[cursor].size
            expect(cursor,'mov','edx, 0x207')
            expect(cursor+5,'call','r14' if abci else 'r12')
            if not (17+tmp-src==24 and 17+0x207==0x218):
                raise AssertionError()
            cursor += 8
            expect(cursor,'mov','edi, 0x218')
            rel(cursor+5,6,0x64df480)
            copy = pc+0x93 if abci else 0x5a62506
            expect(copy-16,'lea','rsi, '+mem('rsp',block))
            expect(copy-8,'mov','edx, 0x218')
            rel(copy,6,COPY)
            end = copy+6
        rows.append([a,pc,label,seconds,cb,base,span(start,end)])
    expect(0x5a6251b,'mov','qword ptr [rsp + 0x38], r13')
    expect(0x5a625e8,'mov','qword ptr [rsp + 0x240], r13')
    expect(0x5a6282c,'lea','rdi, [rsp + 0x240]')
    rel(0x5a6263a,7,0x64b8500)
    if not (read(img,0x93ab05,26)==b'gossip rpc request handler'):
        raise AssertionError()
    rel(0x5a62633,7,0x93ab05)
    if not (read(img,0x5a5a07e,2)==b'\xff\x10'):
        raise AssertionError()
    print('four constructor uses',[(r[2],r[3],hex(r[4])) for r in rows])
    print('incoming',{hex(d):len(edges[d]) for d in incoming})
    members = {}
    for a in sorted((wanted-set(bindings.values()))|set(SLOTS.values())|{WRITER,B,C}):
        w = reg.get(a,{})
        members[hex(a)] = [a,ends[a],w.get('id'),w.get('dependency') or w.get('component'),inv.status(w)]
    return dict(members=members,joins=joins,edges=edges,locations=locations,bindings=bindings,uses=rows,
                slots=SLOTS,constructor=span(0x4784455,0x4784586),capture=span(0x5a6250c,0x5a62679),
                unwind_drop=span(0x5a6282c,0x5a62839),dynamic=span(0x5a5a072,0x5a5a080))


def review(root,previous,ends,reg):
    digest = sha(previous.read_bytes())
    if not (digest=='b64fa1bf6a03c8b9511a6d7d0be26c2b9246c41e008aecc7ddf513b8d17c4b57'):
        raise AssertionError()
    with previous.open() as fp:
        src = csv.DictReader(fp,delimiter='\t')
        columns = src.fieldnames
        members = {int(r['start'],16):r for r in src}
    if not (len(members)==10070):
        raise AssertionError()
    if not (members[START]['component']=='foundation' and members[START]['review_status']=='open'):
        raise AssertionError()
    if not (members[WRITER]['component']=='foundation'):
        raise AssertionError()
    if not (all(members[a]['component']=='node-runtime' for a in (DROP,CLIENT,ABCI,GOSSIP,LEFT,RIGHT,POLICY))):
        raise AssertionError()
    if not (not members.keys() & {STATE,ARC,CTOR,INIT,POLL,C,B}):
        raise AssertionError()
    if not (not reg.keys() & {STATE,ARC,CTOR,INIT,POLL,START}):
        raise AssertionError()
    if not (all(reg[a]['dependency']=='vendored-crates' for a in (C,B))):
        raise AssertionError()
    # Carry forward the earlier review (including all previous snapshot
    # fields). Only change the consumer allocation of the startup task.
    members[START].update(component='node-runtime',basis='gossip task pair and counter allocation')
    if not (members[CHARGE]['component']=='foundation' and members[CHARGE]['review_status']=='open'):
        raise AssertionError()
    if not (members[TRACK]['component']=='foundation'):
        raise AssertionError()
    if not (all(members[x]['component']=='transport' for x in (RESET,REFRESH))):
        raise AssertionError()
    members[CHARGE].update(component='transport',basis='rate limiter callback and usage maps')
    for a,status,basis in [(STATE,'reloc','counter drop in four direct callers'),
                           (CTOR,'open','counter constructor in four callers'),
                           (INIT,'raw','initial counter callback at +0x168'),
                           (POLL,'open','gossip RPC request worker poll')]:
        path = 'RE-001-node115-counter-owners/records.json' if status!='open' else '-'
        members[a] = dict(zip(columns,[hex(a),hex(ends[a]),
                                       'node-runtime' if a==POLL else 'transport',basis,status,path,
                                       '-','-','open'],strict=True))
    stream = io.StringIO()
    writer = csv.DictWriter(stream,fieldnames=columns,delimiter='\t',lineterminator='\n')
    writer.writeheader()
    last = 0
    totals = {}
    for a,row in sorted(members.items()):
        if not (a>=last and int(row['end'],16)==ends[a]):
            raise AssertionError()
        last = ends[a]
        writer.writerow(row)
        rec = totals.setdefault(row['component'],dict(intervals=0,bytes=0,comparisons=Counter()))
        rec['intervals']+=1
        rec['bytes']+=ends[a]-a
        rec['comparisons'][row['review_status']]+=1
    if not (len(members)==10074 and len(totals)==8):
        raise AssertionError()
    for name,r in sorted(totals.items()):
        print(name,r['intervals'],r['bytes'],sorted(r['comparisons'].items()))
    data = stream.getvalue().encode()
    (root/'members.tsv').write_bytes(data)
    return dict(previous=digest,tsv_sha256=sha(data),components=totals)


def run(root,previous):
    img = Image(TARGET.read_bytes())
    if not (sha(img.data)==SHA):
        raise AssertionError()
    print('node 115',SHA,'registry',BASE)
    ends = dict(load_fdes(img.data))
    windows,controls = compare(root,img,ends)
    windows[hex(INIT)],controls['initial'] = initial(root,img,ends)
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

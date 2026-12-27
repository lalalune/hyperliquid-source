"""RE-001. Node #115 supervised Tokio workers, scheduling counters and wake paths."""
import argparse
from copy import copy
import hashlib
import json
import re
from pathlib import Path
import runpy
import struct

def check_manifest():
    """Every file the manifest names must exist with its exact committed digest, and every
    packet evidence file must be named by the manifest, so tampering or truncating evidence fails."""
    manifest_path = Path(__file__).resolve().parent / 'MANIFEST.sha256'
    here = manifest_path.parent
    manifest = {}
    for line in manifest_path.read_text().splitlines():
        if not line.strip():
            continue
        digest, name = line.split(None, 1)
        name = name.lstrip('*').strip()
        if name in manifest:
            raise SystemExit('manifest lists %s twice' % name)
        if len(digest) != 64 or not re.fullmatch(r'[0-9a-f]{64}', digest):
            raise SystemExit('malformed manifest digest for %s' % name)
        path = here / name
        if not path.is_file():
            raise SystemExit('manifest names a missing file: %s' % name)
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise SystemExit('manifest digest mismatch for %s' % name)
        manifest[name] = digest
    for entry in sorted(here.iterdir()):
        if entry.is_file() and entry.name != 'MANIFEST.sha256' and entry.name not in manifest:
            raise SystemExit('packet file not named by MANIFEST.sha256: %s' % entry.name)
    return manifest


check_manifest()

HERE = Path(__file__).resolve().parent
sup = runpy.run_path(str(HERE.parent / 'RE-001-node115-foundation-supervision/verify.py'))
from bole_rate115 import SHA256, load_image
from byte_progress import require, summarize

cal, read, symbol, functions = (sup[k] for k in ('cal', 'read', 'symbol', 'functions'))
PLAIN, TRACE = 0x15ec6e0, 0x15eccb0
NEW, NEW_TRACE = 0x14e5ac0, 0x14e5bf0
METRICS, STATE = 0x15c33a0, 0x15c33c0
CLONE, CONSUME, WAKE, DROP = 0x14e5aa0, 0x15e94e0, 0x15e94f0, 0x15e94c0
VENDOR, CORE, ALLOC = 'vendored-crates', 'rust-core', 'rust-alloc'
METHODS = {
    PLAIN: ('worker5outer28', 'poll plain worker monitor', None),
    TRACE: ('worker5outer28', 'poll traced worker monitor', None),
    NEW: ('Measured$LT$T$GT$3new', 'instrument plain worker', VENDOR),
    NEW_TRACE: ('Measured$LT$T$GT$3new', 'instrument traced worker', VENDOR),
    CLONE: ('13clone_arc_raw', 'clone wake state', VENDOR),
    CONSUME: ('12wake_arc_raw', 'consume worker waker', VENDOR),
    WAKE: ('19wake_by_ref_arc_raw', 'timestamp and forward wake', VENDOR),
    DROP: ('12drop_arc_raw', 'release worker waker', VENDOR),
    METRICS: ('9drop_slow', 'release task metrics', ALLOC),
    STATE: ('9drop_slow', 'release wake state', ALLOC),
    0x14efdc0: ('ArcInner$LT$sched..worker..WakeState', 'release unshared wake state', CORE),
    0x14fb5f0: ('tracing10instrument', 'drop traced future within span', VENDOR),
    0x15c0bc0: ('tracing_core..field..Value', 'record borrowed discriminant', VENDOR),
    0x15d8730: ('FnOnce9call_once', 'initialize scheduling observer map', CORE),
    0x15ea240: ('Once15call_once_force28', 'observer map initialization', 'rust-std'),
    0x15edbf0: ('vtable.shim', 'observer map initialization shim', CORE),
    0x15f1010: ('192drop_in_place$LT$sched..worker..Measured', 'release measured worker', CORE),
    0x15f1bf0: ('280drop_in_place$LT$sched..worker..outer', 'release plain monitor', CORE),
    0x15f2450: ('309drop_in_place$LT$sched..worker..outer', 'release detached sampler', CORE),
    0x15f2650: ('321drop_in_place$LT$sched..worker..outer', 'release traced monitor', CORE),
    0x15f29c0: ('274drop_in_place$LT$tokio..runtime..task..core..Stage', 'release measured traced stage', CORE),
    0x15e9480: (sup['METHODS'][sup['DISPLAY']][0], 'sampler String display', ALLOC),
    0x14f0070: ('161drop_in_place', 'release constructor input', CORE),
    0x15ef480: ('161drop_in_place', 'release plain task', CORE),
    0x15f4b30: ('59drop_in_place$LT$tokio..runtime..task..error..JoinError', 'release join error', CORE),
}
GROUPS = {
    NEW: [NEW_TRACE,0x14efdc0,0x14f0070,0x14f0160,0x14f0200,0x14f0990,0x15ea240,0x15edbf0],
    PLAIN: [TRACE,0x15f1010,0x15f10f0,0x15f1bf0,0x15f2450,0x15f2650,0x15f29c0,0x15f3b40,
            0x15f5ac0,0x15e9480,0x15ef480,0x15f4b30],
}
for group, title in [(NEW,'constructor'),(PLAIN,'monitor')]:
    a,b,c = (0x14f0160,0x14f0200,0x14f0990) if group==NEW else (0x15f10f0,0x15f3b40,0x15f5ac0)
    METHODS[a] = ('202drop_in_place$LT$tracing..instrument', 'release '+title+' traced task', CORE)
    METHODS[b] = ('40drop_in_place$LT$tracing..span..Span', 'release '+title+' span', CORE)
    METHODS[c] = ('69drop_in_place$LT$core..option..Option$LT$tracing..span', 'release '+title+' span inner', CORE)
RECHECK = {0x15e9480,0x14f0070,0x15ef480,0x15f4b30}
GOT = {
    **sup['launch']['GOT'],
    0x64df720: (0x167fa70,'Formatter3pad'),
    0x64df498: (0x141e264,'handle_error'), 0x64df850: (0x5cffff0,'9drop_slow'),
    0x64dffd0: (0x5c9d1a0,'panic_poisoned'), 0x64e1368: (0x1681e60,'panic_const_async_fn_resumed'),
    0x64dfe18: (METRICS,'9drop_slow'), 0x64dfe10: (STATE,'9drop_slow'),
    0x64e1880: (0x5ce1860,'JoinError$u20$as$u20$core..fmt..Display'),
}
EXTERNAL = {
    0x5c842e0: '8Timespec3now', 0x5c84210: '8Timespec12sub_timespec',
    0x15f5af0: '70drop_in_place$LT$core..option..Option$LT$tokio',
    0x14fbc70: 'ArcWake4wake', 0x16074f0: 'join..JoinHandle',
    **{a:'tokio4task5spawn5spawn' for a in [0x15ca0b0,0x15caed0,0x15c8d30,0x15c9d40]},
}
LITERALS = {
    0x44594e: b'\x09Sampler: \xc0\0', 0x43786d: b'\x1atokio_spawn_forever error \xc0\0',
    0x46a39f: b'tokio_spawn_forever ended in an Ok variant',
}
LOCATIONS = {
    0x64012a0: ('base/src/lu.rs',368,9), 0x6401de0: ('base/src/lu.rs',280,64),
    0x63fe278: ('library/std/src/sync/once.rs',219,20),
    0x6401d20: ('library/std/src/sync/once.rs',219,49),
}


def select(im,index):
    roots,builds = {},{}
    for a,(marker,_,_) in METHODS.items():
        parent = next((p for p,items in GROUPS.items() if a in items),None)
        matches = [(n,b,s) for n,items in index.items() if marker in n for b,s in items
                   if len(b.data[s])==im.exact_fde(a)[1]-a and (parent is None or b is builds[parent][0])]
        require(len(matches)==1, f'body selection {a:#x} got {len(matches)}')
        n,b,s = matches[0]
        roots[a],builds[a] = n,(b,s)
    # LLVM folds the two local boxed trait-object drops in this codegen unit.
    roots[0x15efd20] = roots[0x15ef480]
    require(read(im,0x15efd20,130)!=read(im,0x15ef480,130) and
            im.exact_fde(0x15efd20)[1]==0x15efd20+130,'separate target cleanup')
    alias = cal['body_record'](im,0x15efd20,roots[0x15efd20],{roots[0x15efd20]:builds[0x15ef480]})[0]
    require(alias['comparison']['relocation_qualified'],'folded cleanup')
    return roots,builds


def pointers(im,b,s,dest,words,targets,roots):
    data = struct.pack('<'+'Q'*len(words),*words)
    require(b.data[s]==read(im,dest,len(data))==data,'table shape')
    links = []
    for off,k,d,(n,sc,v) in b.operands(s):
        addr,part = targets[off]
        label = n.removeprefix('.text.')
        require((k,d,v)==(1,0,0) and im.relative()[dest+off]==addr and part in label,'table slot')
        require(roots.setdefault(addr,label)==label,'table symbol')
        links.append([off,addr,label.split('.llvm.')[0]])
    require(len(links)==len(targets),'table extent')
    return links


def bind(im,a,b,op,roots,exports):
    p,k,d,(n,s,v) = op
    dest = cal['disp'](im,a+p)
    label = n.removeprefix('.text.') if n==s and s.startswith('.text.') else symbol(b,n,s)
    item = dict(offset=p,destination=dest,symbol=label.split('.llvm.')[0])
    if k!=2:
        require(d==-4,'relative operand')
    if k==9 and dest==0x64df508:
        require(label==cal['imported_data_symbol'](im,dest)=='memcpy','memcpy')
    elif k==9:
        addr,marker = GOT[dest]
        require(im.relative()[dest]==addr and marker in label,'indirection')
        require(roots.setdefault(addr,label)==label,'GOT symbol')
        item['resolved'] = addr
    elif k==4 and dest==0x63f0a50:
        require(sup['reg']['bucket']['plt_import'](im,dest)==label=='_Unwind_Resume','unwind')
    elif k==4 and dest in EXTERNAL:
        require(EXTERNAL[dest] in label and roots.setdefault(dest,label)==label,'external helper')
    elif dest in METHODS or dest==0x15efd20:
        require(k==(2 if dest==0x15e9480 else 4) and d==-4 and label==roots[dest],
                f'local call {a:#x}+{p} -> {dest:#x}')
    else:
        require(k==2,'data relocation')
        if not s:
            b,s,v = exports[n]
        base = dest-d-4
        if base in LITERALS:
            lit = LITERALS[base]
            require(b.data[s][v:v+len(lit)]==read(im,base,len(lit))==lit,'template')
            require(0<=d+4<len(lit),'literal addend')
            item['literal'] = lit.hex()
        elif base in LOCATIONS:
            loc = cal['location'](im,base,b,s,v,exports)
            require(d==-4 and im.location(base,im.relative())==LOCATIONS[base],'Location')
            if base in (0x63fe278,0x6401d20):
                require(loc['source']==loc['target'],'std Location')
            else:
                require(loc['source'][0]=='src/worker.rs','worker Location')
            item['location'] = loc
        elif dest in (0x46a044,0x46a054):
            require(d==-4 and v==0 and b.data[s]==bytes(16) and
                    dest=={PLAIN:0x46a044,TRACE:0x46a054}[a],'dispatch')
            item['jump_table'] = cal['jump_table'](im,dest,b,s,a,roots[a])
        elif base==0x64f01c0:
            require(v==0 and d in (-4,20) and '9ARGUMENTS' in n,'argument cache')
            item['slots'] = pointers(im,b,s,base,[0,0,0,3],{0:(0x1568de0,'FnOnce')},roots)
        elif base==0x63fe250:
            require(d==-4 and not v,'cache Once')
            item['slots'] = pointers(im,b,s,base,[0,8,8,0,0],
                                     {24:(0x1568980,'vtable.shim'),32:(0x155fd80,'call_once_force')},roots)
        elif base==0x63fb018:
            require(d==-4 and not v and a==CLONE,'RawWaker')
            item['slots'] = pointers(im,b,s,base,[0]*4,
                                     {8*i:(addr,'futures_task') for i,addr in enumerate((CLONE,CONSUME,WAKE,DROP))},roots)
        elif base==0x6401460:
            require(a==0x15d8730 and d in (-4,12) and v==0 and
                    b.data[s]==read(im,base,32)==bytes(32),'empty map')
            (off,kind,add,(_,sc,val)), = b.operands(s)
            require((off,kind)==(0,1) and im.relative()[base]==0x450150 and
                    b.data[sc][val+add:val+add+16]==read(im,0x450150,16)==b'\xff'*16,'empty controls')
        else:
            raise ValueError(f'unbound {a:#x}+{p} -> {dest:#x}')
    return item


# spawn, allocation helper, Tokio task vtable, poll thunk, harness, core poll, future
CHAINS = [
    (0x15c94a0,0x16023f0,0x6402410,0x15e34c0,0x147a650,0x15feaa0,PLAIN),
    (0x15ca2d0,0x16020e0,0x6402820,0x15e3470,0x147db20,0x15fdaf0,TRACE),
    (0x15ca0b0,0x1601e80,0x6402460,0x15e3330,0x147c6b0,0x15fe340,0x15ed290),
    (0x15caed0,0x16011d0,0x6402b90,0x15e3530,0x147cae0,0x15fe340,0x15ed290),
    (0x15c8d30,0x1600ce0,0x6402c80,0x15e33e0,0x147e350,0x15fe100,0x14fc520),
    (0x15c9d40,0x1601430,0x6402d20,0x15e3540,0x147cf10,0x15fe660,0x14fc040),
]
PATHS = [
    (0x15c9614,0x1602481,0x147a708,0x15feb33),
    (0x15ca4d0,0x16021a4,0x147dbd8,0x15fdb87),
    (0x15ca22d,0x1601efd,0x147c768,0x15fe3d7),
    (0x15cb04d,0x160124d,0x147cb98,0x15fe3d7),
    (0x15c8e66,0x1600d5f,0x147e3ff,0x15fe194),
    (0x15c9fa1,0x16014c1,0x147cfc8,0x15fe6f4),
]
CALLS = {
    0x15d6730: [(0x15d6a34,0x15c94a0),(0x15d6bd5,0x15ca2d0),(0x15d6c21,0x15d60b0)],
    0x15feaa0: [(0x15feb5b,0x15ff230)], 0x15ff230:[(0x15ff2ad,0x15f1bf0)],
    0x15fdaf0: [(0x15fdbb2,0x15ff590)], 0x15ff590:[(0x15ff60d,0x15f2650)],
    0x15fe340: [(0x15fe402,0x15ff780)], 0x15ff780:[(0x15ff7fd,0x15f2450)],
    0x15fe100: [(0x15fe1bf,0x15febb0)], 0x15febb0:[(0x15fec2d,0x15f1010)],
    0x15fe660: [(0x15fe762,0x15f29c0)],
    0x15ed290: [(0x15ed30a,0x14e5330),(0x15ed481,0x15543f0),(0x15ed675,0x15ebbe0)],
}
DATA = {
    0x459508:struct.pack('<d',1e-9), 0x4593e0:struct.pack('<d',0.1),
    0x455fe0:b'tokio_scheduled_', 0x451560:b'observer'+bytes(8),
    0x469bb4:b'tokio_spawn_forever_scheduled',0x469bfb:b'tokio_spawn_foreverdiscriminantbase/src/lu.rs',
    0x458e20:b'base::lu',0x43464e:b'\x1btokio_spawn_forever_outer: \xc0\0',
    0x15ed650:b'\x48\xb8'+struct.pack('<d',60.0), 0x15d86ed:b'\x48\xb8'+struct.pack('<d',3.0),
    0x15ed4d9:b'\x48\xb8'+struct.pack('<d',1.0),
    0x15ed33a:bytes.fromhex('4c8bbb28010000'), 0x15ed34d:bytes.fromhex('48698b8801000000ca9a3b'),
    0x14fc642:bytes.fromhex('f049ff4528'),0x14fc73a:bytes.fromhex('f049014d78'),
    0x14fc162:bytes.fromhex('f049ff4528'),0x14fc25c:bytes.fromhex('f049014d78'),
    0x15d6870:bytes.fromhex('84db'),0x15d6882:bytes.fromhex('4883f803'),
    0x6401378:struct.pack('<QII',2,1,247),0x64013a0:struct.pack('<Q',8),
    0x6401340:struct.pack('<Q',12), 0x64013b0:struct.pack('<Q',1),
    0x6401390:struct.pack('<Q',19), 0x6401428:struct.pack('<QQQQ',0,16,8,0),
}
SLOTS = {
    0x64f03e0:0x6401378,0x6401388:0x469bfb,0x6401398:0x458e20,0x64013a8:0x6401338,
    0x64013b8:0x64f03e0,0x6401338:0x469c0e,0x64013d8:0x469c1a,0x6401440:0x15c0bc0,
    0x64e1848:0x64f03f8,0x64f03f8:0x15d8730,0x64e1850:0x64f0428,0x64f0428:0x15d86b0,
    0x6401cd0:0x15edbf0,0x6401cd8:0x15ea240,0x64e1010:0x1547530,0x64e1020:0x1548bb0,
    0x64e0610:0x5cfebc0,0x6401408:0x15d8530,
}
EXTRA_LOCATIONS = {0x6401df8:(310,62),0x6401e10:(328,38),0x6401e28:(336,34),0x6401410:(247,13)}


def context(im,index,roots):
    sites = {}
    def edge(parent,site,dest,opcode='e8'):
        op = bytes.fromhex(opcode)
        size = len(op)+4
        require(parent<=site<=im.exact_fde(parent)[1]-size and read(im,site,len(op))==op and
                cal['disp'](im,site+len(op))==dest,f'edge {site:#x}')
        sites[site] = dict(parent=parent,address=site,destination=dest,code=read(im,site,size).hex())

    for (spawn,alloc,table,thunk,harness,core,poll),(s1,s2,s3,s4) in zip(CHAINS,PATHS,strict=True):
        edge(spawn,s1,alloc)
        edge(alloc,s2,table,'488d05')
        require(im.relative()[table]==thunk,'Tokio poll thunk')
        edge(thunk,thunk,harness,'e9')
        edge(harness,s3,core)
        edge(core,s4,poll)
    for parent,pairs in CALLS.items():
        for site,dest in pairs:
            edge(parent,site,dest)
    for parent,site,dest,op in [
        (0x14fc520,0x14fc7f0,0x63fb018,'488d05'),(0x14fc040,0x14fc312,0x63fb018,'488d05'),
        (0x15d6730,0x15d6909,0x6401428,'488d0d'),(0x15d6730,0x15d6bb2,0x64013f0,'488d05'),
        (0x15d6730,0x15d6b35,0x43464e,'488d35'),(0x15d6730,0x15d68ba,0x64f03e0,'488b05'),
        (0x15ed290,0x15ed3b0,0x459508,'f20f5905'),(0x15ed290,0x15ed3d6,0x451560,'660f740d'),
        (0x15ed290,0x15ed3de,0x455fe0,'660f7405'),(0x15ed290,0x15ed3f9,0x64e1848,'488b2d'),
        (0x15ed290,0x15ed5fe,0x64e1850,'4c8b25'),(0x15ed290,0x15ed4bd,0x4593e0,'f30f7e05'),
        (0x15ed290,0x15ed4ca,0x64e1020,'ff15'),(0x15ed290,0x15ed5e9,0x64e1010,'ff15'),
        (0x15ed290,0x15ed63a,0x64e1010,'ff15'),(0x15ed290,0x15ed5d6,0x6401e10,'488d15'),
        (0x15ed290,0x15ed62a,0x6401e28,'488d15'),(0x15ed290,0x15ed759,0x6401cf8,'488d0d'),
        (0x15ed290,0x15ed7c0,0x6401cb8,'488d0d'),(0x14e5330,0x14e5353,0x64e0610,'ff15'),
        (0x15d86b0,0x15d86bd,0x469bb4,'488d15'),(0x15d86b0,0x15d86c9,0x4593e0,'f20f1005'),
        (0x15d86b0,0x15d86de,0x64e1020,'ff15'),
    ]:
        edge(parent,site,dest,op)
    for addr,expected in DATA.items():
        require(read(im,addr,len(expected))==expected,f'data {addr:#x}')
    for addr,expected in SLOTS.items():
        require(im.relative()[addr]==expected,f'slot {addr:#x}')
    for addr,(line,col) in EXTRA_LOCATIONS.items():
        require(im.location(addr,im.relative())==('base/src/lu.rs',line,col),'caller')
    (obj,s), = index[roots[0x15d6730]]
    table, = [sc for _,k,_,(_,sc,_) in obj.operands(s) if k==2 and len(obj.data.get(sc,b''))==32
              and any('Value' in nm for _,_,_,(nm,_,_) in obj.operands(sc))]
    value = pointers(im,obj,table,0x6401428,[0,16,8,0],{24:(0x15c0bc0,'Value')},roots)
    return dict(sites=list(sites.values()),chains=CHAINS,field=value,
                data={hex(k):v.hex() for k,v in DATA.items()},slots={hex(k):v for k,v in SLOTS.items()})


def verify(im,index,exports):
    roots,builds = select(im,index)
    records,repeated,raw = [],[],bytearray()
    for a,(_,method,dep) in METHODS.items():
        obj,s = builds[a]
        n = roots[a]
        row,body = cal['body_record'](im,a,n,{n:(obj,s)})
        require(row['comparison']['relocation_qualified'],f'body {a:#x}')
        links = [bind(im,a,obj,op,roots,exports) for op in obj.operands(s)]
        require(len(links)==len(row['relocations']),'binding count')
        (repeated if a in RECHECK else records).append(dict(**row,source_offset=len(raw),
                                                           method=method,dependency=dep,bindings=links))
        raw.extend(body)
    require(len({roots[a] for a in (0x15ca0b0,0x15caed0,0x15c8d30,0x15c9d40)})==4,'inner spawns')
    gaps = []
    for a,part,size in [
        (0x15d6730,'worker7handoff17h',1743), (0x14fc520,'worker..Measured',1112),
        (0x14fc040,'worker..Measured',1264), (0x5cfebc0,'Metrics8snapshot',734),
        (0x14fbc70,'ArcWake4wake',239), (0x15ed290,'worker5outer28',821),
    ]:
        matches = [(n,b,s) for n,items in index.items() if part in n for b,s in items if len(b.data[s])==size]
        require(len(matches)==(2 if a==0x15ed290 else 1),'gap candidates')
        n,b,s = matches[0]
        require(all(bb.data[ss]==b.data[s] for _,bb,ss in matches),'sampler aliases')
        require(roots.setdefault(a,n)==n,'gap symbol')
        target = read(im,a,im.exact_fde(a)[1]-a)
        require(len(target)!=size or not cal['body_record'](im,a,n,{n:(b,s)})[0]['comparison']['relocation_qualified'],
                'recheck gap')
        gaps.append(dict(start=a,target_hex=target.hex(),source_hex=b.data[s].hex(),
                         operands=[[p,k,d] for p,k,d,_ in b.operands(s)]))
    return dict(target_sha256=SHA256,records=records,rechecked=repeated,
                context=context(im,index,roots),unmatched=gaps),raw


def controls(im,index,exports,data):
    changed = copy(im)
    changed.blob = bytearray(im.blob)
    changed.relative_map = im.relative().copy()
    def reject(addr,indirect=False):
        buf,i = (changed.relative_map,addr) if indirect else (changed.blob,im.offset(addr))
        buf[i] ^= 1
        try:
            candidate,_ = verify(changed,index,exports)
            require(candidate==data,'changed evidence')
        except (ValueError,KeyError):
            pass
        else:
            raise ValueError(f'accepted {addr:#x}')
        finally:
            buf[i] ^= 1

    rows = data['records']+data['rechecked']
    offsets = [r['start']+b['offset'] for r in rows for b in r['bindings']]
    for row in rows:
        reject(row['start'])
    for addr in offsets:
        reject(addr)
    slots = [*GOT,*SLOTS,*(c[2] for c in CHAINS),0x63fe268,0x63fe270,0x64f01c0,
             0x63fb018,0x63fb020,0x63fb028,0x63fb030,0x6401460]
    for addr in slots:
        reject(addr,True)
    for site in data['context']['sites']:
        reject(site['address']+len(bytes.fromhex(site['code']))-4)
    constants = [*DATA,*LITERALS,*(a+16 for a in (*LOCATIONS,*EXTRA_LOCATIONS)),
                 *range(0x46a044,0x46a064,4),0x450150,0x6401470,0x64f01d8,0x63fe258]
    for addr in constants:
        reject(addr)
    print(f"Rejected {len(rows)} body mutations, {len(offsets)} redirected fields, {len(slots)} slot changes, "
          f"{len(data['context']['sites'])} site changes and {len(constants)} data changes.")


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('out',type=Path)
    parser.add_argument('--save',action='store_true')
    args = parser.parse_args()
    im = load_image()
    index,exports = functions(args.out)
    for b in {b for its in index.values() for b,s in its}:
        exports.update({n:(b,s,v) for n,s,v in b.symbols if n and s and not s.startswith('.text')})
    data,raw = verify(im,index,exports)
    controls(im,index,exports,data)
    for name,content in [('records.json',json.dumps(data,indent=2)+'\n'),('rebuilt.hex',raw.hex()+'\n')]:
        path = HERE/name
        if args.save:
            path.write_text(content)
        else:
            require(path.read_text()==content,f'changed {name}')
    for dep in (False,True):
        print('Dependencies' if dep else 'Foundation',summarize(
            [r['comparison'] for r in data['records'] if bool(r['dependency'])==dep]))
    print('Rechecked',len(data['rechecked']))
    for gap in data['unmatched']:
        print('Unmatched',hex(gap['start']),len(gap['source_hex'])//2,len(gap['target_hex'])//2)

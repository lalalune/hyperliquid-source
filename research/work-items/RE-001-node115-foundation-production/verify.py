"""RE-001. The production monitor and its two detached thread launches on node #115."""
import argparse
from copy import copy
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
sup = runpy.run_path(str(HERE.parent / 'RE-001-node115-foundation-supervision/verify.py'))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require, summarize

cal, read, symbol, functions = (sup[k] for k in ('cal','read','symbol','functions'))
START, NAMED, POLL, DROP, WAIT = 0x1534ed0,0x15d6230,0x15d5b00,0x15e04b0,0x15d5cb0
CLIENT, CHECK, FIRST, REPEAT = 0x15b6d10,0x15b7a80,0x15b8cd0,0x15b91d0
CORE = 'rust-core'
METHODS = {
    START: ('production5start17h','start client and production monitor',None),
    NAMED: ('production5named17h','submit production monitor',None),
    CLIENT: ('lifecycle15spawn_unchecked17h','spawn production client','rust-std'),
    CHECK: ('lifecycle15spawn_unchecked17h','spawn production check','rust-std'),
    FIRST: ('FnOnce40call_once','invoke client thread',CORE),
    REPEAT: ('FnOnce40call_once','invoke monitor thread',CORE),
    DROP: ('production..periodic','release production monitor',CORE),
    0x15df2a0: ('133drop_in_place$LT$sched..scheduled..wait','release production delay',CORE),
    0x15bb900: ('266drop_in_place$LT$std..thread..lifecycle','release client thread',CORE),
    0x15bc390: ('118drop_in_place$LT$std..thread..lifecycle','release check thread',CORE),
    0x1538380: ('42drop_in_place$LT$std..io..error','release client spawn error',CORE),
    **{a:sup['METHODS'][a] for a in (0x15bf200,0x15befa0,0x15bb960)},
}
RECHECK = set(METHODS)-{START,CLIENT,FIRST,REPEAT,DROP}
TABLES = {
    0x64004d0: ([0,48,8,0],{0:(0x15bb900,'spawn_unchecked'),24:(FIRST,'vtable.shim')}),
    0x6400510: ([0,40,8,0],{0:(0x15bc390,'spawn_unchecked'),24:(REPEAT,'vtable.shim')}),
    0x63fd838: ([0,8,8,0],{0:(0x1538380,'io..error'),24:(0x5ca5610,'Debug')}),
    0x64012e8: ([0,160,8,0],{0:(DROP,'production..periodic'),24:(POLL,'production8periodic')}),
    0x6401200: ([0,8,8,0,0],{24:(0x15d8690,'vtable.shim'),32:(0x15d2fb0,'call_once')}),
}
SPAWNS = {0x64e1310:0x155f9e0,0x64e1168:0x155f8d0,0x64e1180:0x155f9e0,0x64e11a0:0x155fae0}
LITERALS = {0x466a14:b'failed to spawn thread',0x466a2a:b'monitor disk and api_secrets'}
LOCATIONS = {0x63fd730:('library/std/src/thread/functions.rs',131,29),0x6401480:('base/src/lu.rs',215,36)}
EXTERNAL = {0x15d6730:'sched7handoff',0x15dacd0:'161drop_in_place',0x15df190:'70drop_in_place'}
TLS = {FIRST:324,REPEAT:316}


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


def select(im,index):
    roots,builds = {},{}
    for a,(part,_,_) in METHODS.items():
        size = im.exact_fde(a)[1]-a
        (n,b,s), = [(n,b,s) for n,it in index.items() if part in n for b,s in it
                    if len(b.data[s])==size and (a!=0x1538380 or b is builds[START][0])]
        roots[a],builds[a] = n,(b,s)
    return roots,builds


def bind(im,a,b,op,roots,exports):
    p,k,d,(n,s,v) = op
    label = n.removeprefix('.text.') if n==s and s.startswith('.text.') else symbol(b,n,s)
    if k==23:
        obj,sec,off = exports[label]
        require(a in TLS and p==TLS[a]+d and d in (0,8) and 'LOCAL_PANIC_COUNT' in label and
                not off and sec.startswith('.tbss.') and obj.bss[sec]==16,'TLS source')
        require(read(im,0x5c9f140,10)==bytes.fromhex('6448833c25a0fbffff00') and
                read(im,a+p,4)==struct.pack('<i',-0x460+d),'panic counter')
        return dict(offset=p,symbol=label,tls_displacement=-0x460+d)
    dest = cal['disp'](im,a+p)
    require(d==-4,'relative field')
    item = dict(offset=p,destination=dest,symbol=label.split('.llvm.')[0])
    if dest in METHODS:
        require(k==4 and label==roots[dest],'internal call')
    elif dest in EXTERNAL:
        require(k==4 and EXTERNAL[dest] in label and roots.setdefault(dest,label)==label,'external')
    elif dest in SPAWNS:
        require(k==9 and '__rust_begin_short_backtrace' in label and im.relative()[dest]==SPAWNS[dest],
                'thread backtrace adapter')
        item['resolved'] = SPAWNS[dest]
    elif k==9 and dest in (0x64dfdb8,0x64dfdc8,0x64df9f0):
        return sup['launch']['binding'](im,a,b,*op,roots)
    elif dest in TABLES or dest in LITERALS or dest in LOCATIONS or dest==0x64f03d8:
        require(k==2,'data')
        if not s:
            b,s,v = exports[n]
        if dest in TABLES:
            require(v==0,'table offset')
            item['slots'] = pointers(im,b,s,dest,*TABLES[dest],roots)
        elif dest in LITERALS:
            text = LITERALS[dest]
            require(b.data[s][v:v+len(text)]==read(im,dest,len(text))==text,'literal')
            item['text'] = text.decode()
        elif dest in LOCATIONS:
            loc = cal['location'](im,dest,b,s,v,exports)
            require(im.location(dest,im.relative())==LOCATIONS[dest] and
                    (loc['source']==loc['target'] if dest==0x63fd730 else loc['source'][0]=='src/scheduled.rs'),
                    'Location')
            item['location'] = loc
        else:
            require('4INIT' in n and not v and b.data[s]==read(im,dest,4)==struct.pack('<I',3),'Once')
    else:
        return sup['bind'](im,a,b,op,roots,exports)
    return item


# The poll is not credited. Keep the exact sites that connect it to the matched routines.
SITES = [
    (0x2aeaef0,0x2aeb311,'ff15',0x64e0eb8),(0x2cb6500,0x2cb6921,'ff15',0x64e0eb8),
    (POLL,0x15d5b25,'488d3d',0x6401270),(POLL,0x15d5b51,'e8',CHECK),
    (POLL,0x15d5b81,'ff15',0x64dfe50),(POLL,0x15d5bc7,'e8',WAIT),
    (POLL,0x15d5c18,'e8',0x15df190),(POLL,0x15d5c7c,'e8',0x15df2a0),
    (POLL,0x15d5c3b,'488d3d',0x46925d),(POLL,0x15d5c42,'488d0d',0x64005f0),
    (POLL,0x15d5c49,'4c8d05',0x64004b8),(POLL,0x15d5c58,'ff15',0x64df6a0),
]
DATA = {0x15d5bad:b'\x48\xb8'+struct.pack('<d',600),0x46925d:b'failed to spawn thread',
        0x64005f0:struct.pack('<4Q',0,8,8,0),0x15d5c22:bytes.fromhex('c6839800000003')}
SLOTS = {0x64e0eb8:START,0x64005f0:0x15be1a0,0x6400608:0x5ca5610}


def context(im):
    for parent,site,op,addr in SITES:
        opcode = bytes.fromhex(op)
        require(parent<=site<=im.exact_fde(parent)[1]-len(opcode)-4 and read(im,site,len(opcode))==opcode and
                cal['disp'](im,site+len(opcode))==addr,'poll or caller')
    for a,blob in DATA.items():
        require(read(im,a,len(blob))==blob,'poll data')
    for a,addr in SLOTS.items():
        require(im.relative()[a]==addr,'poll slot')
    require(im.location(0x6401270,im.relative())==('base/src/production.rs',125,61) and
            im.location(0x64004b8,im.relative())==LOCATIONS[0x63fd730],'poll locations')
    return dict(sites=SITES,data={hex(a):blob.hex() for a,blob in DATA.items()},slots=SLOTS)


EXPECTED_VALIDATION_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'build a', 'Rejected 14 body mutations, 181 redirected fields, 39 slot changes, 12 site changes and 18 data changes.', "Foundation {'bytes': 283, 'raw_equal_bytes': 227, 'relocation_bytes': 60, 'non_relocation_bytes': 223, 'equal_non_relocation_bytes': 223, 'windows': 1, 'raw_equal_windows': 0, 'relocation_qualified_windows': 1}", "Dependencies {'bytes': 2550, 'raw_equal_bytes': 2280, 'relocation_bytes': 280, 'non_relocation_bytes': 2270, 'equal_non_relocation_bytes': 2270, 'windows': 4, 'raw_equal_windows': 0, 'relocation_qualified_windows': 4}", 'Rechecked 9', 'Unmatched 0x15d5b00 469 430', 'Unmatched 0x15d5cb0 953 955', 'build b', 'Rejected 14 body mutations, 181 redirected fields, 39 slot changes, 12 site changes and 18 data changes.', "Foundation {'bytes': 283, 'raw_equal_bytes': 227, 'relocation_bytes': 60, 'non_relocation_bytes': 223, 'equal_non_relocation_bytes': 223, 'windows': 1, 'raw_equal_windows': 0, 'relocation_qualified_windows': 1}", "Dependencies {'bytes': 2550, 'raw_equal_bytes': 2280, 'relocation_bytes': 280, 'non_relocation_bytes': 2270, 'equal_non_relocation_bytes': 2270, 'windows': 4, 'raw_equal_windows': 0, 'relocation_qualified_windows': 4}", 'Rechecked 9', 'Unmatched 0x15d5b00 469 430', 'Unmatched 0x15d5cb0 953 955', 'test production::tests::client_runs_without_polling_and_checks_repeat_only_when_ready ... ok', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 56 filtered out; finished in 0.00s']

def validation_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_EXACT else 'validation.txt'

EXPECTED_DRIVER_EXACT = ['#![allow(dead_code)]', '#[path = "../../../src/node115-base/src/scheduled.rs"]', 'mod scheduled;', 'mod production {', '    include!(concat!(env!("PRODUCTION_DIR"), "/production.rs"));', '    pub fn cancel(task: crate::scheduled::Task, f: fn()) {', '        f();', '        drop(task)', '    }', '}', '#[inline(never)]', 'pub fn first(arg: u8) {', '    std::hint::black_box(arg);', '}', '#[inline(never)]', 'pub fn run() {', '    std::hint::black_box(());', '}', '#[inline(always)]', 'fn launch(name: &str, flag: bool, task: scheduled::Task) {', '    static INIT: std::sync::Once = std::sync::Once::new();', '    scheduled::launch(&INIT, name, flag, task, tokio::time::sleep, handoff)', '}', '#[inline(never)]', 'fn handoff(name: &str, trace: bool, task: scheduled::Task) {', '    drop(std::hint::black_box((name, trace, task)));', '}', 'pub fn start(arg: u8) {', '    production::start(arg, first, run, tokio::time::sleep, launch)', '}', 'pub fn more(name: &str) {', '    production::named(name, production::periodic(run, tokio::time::sleep), launch);', '}', 'pub fn roots() {', '    std::hint::black_box(production::cancel as *const ());', '    std::hint::black_box(more as *const ());', '    std::hint::black_box(start as *const ());', '}']

def driver_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_DRIVER_EXACT else 'driver.rs'


def verify(im,index,exports):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if validation_exact_mismatch(open(_exact_dir / 'validation.txt').read().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
    if driver_exact_mismatch(open(_exact_dir / 'driver.rs').read().splitlines()):
        raise AssertionError('driver.rs exact mismatch')
    roots,builds = select(im,index)
    records,rechecked,raw = [],[],bytearray()
    for a,(_,method,dep) in METHODS.items():
        b,s = builds[a]
        n = roots[a]
        if a in TLS:
            body,end = b.data[s],im.exact_fde(a)[1]
            target = read(im,a,end-a)
            rels = [dict(offset=p,width=4,kind=k,addend=d,**({'tls_offset':-0x460} if k==23 else {}))
                    for p,k,d,_ in b.operands(s)]
            row = dict(start=a,end=end,symbol=n,source_size=len(body),source_body_sha256=digest(body),
                       target_body_sha256=digest(target),target_hex=target.hex(),relocations=rels,
                       comparison=compare(body,target,rels))
        else:
            row,body = cal['body_record'](im,a,n,{n:(b,s)})
        require(row['comparison']['relocation_qualified'],f'body {a:#x}')
        edges = [bind(im,a,b,op,roots,exports) for op in b.operands(s)]
        require(len(edges)==len(row['relocations']),'field count')
        (rechecked if a in RECHECK else records).append(dict(**row,method=method,dependency=dep,
                                                           bindings=edges,source_offset=len(raw)))
        raw.extend(body)
    gaps = []
    for a,part in ((POLL,'production8periodic28'),(WAIT,'scheduled4wait28')):
        (n,b,s), = [(n,b,s) for n,items in index.items() if part in n for b,s in items]
        require(roots.setdefault(a,n)==n,'payload symbol')
        end = im.exact_fde(a)[1]
        require(end-a!=len(b.data[s]),'review gap')
        gaps.append(dict(start=a,end=end,symbol=n,source_size=len(b.data[s]),source_hex=b.data[s].hex(),
                         target_hex=read(im,a,end-a).hex(),operands=[[p,k,d] for p,k,d,_ in b.operands(s)]))
    return dict(target_sha256=SHA256,records=records,rechecked=rechecked,context=context(im),unmatched=gaps),raw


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
    slots = set(SLOTS)|{a+p for a,(_,links) in TABLES.items() for p in links}
    slots.update(b['destination'] for r in rows for b in r['bindings'] if 'resolved' in b)
    slots.add(0x64c2fb8)
    for a in sorted(slots):
        reject(a,True)
    for _,site,op,_ in SITES:
        reject(site+len(bytes.fromhex(op)))
    constants = [*LITERALS,*DATA,0x64f03d8,0x5c9f140,0x948f33,*(a+8 for a in TABLES),
                 *(a+16 for a in (*LOCATIONS,0x64004b8,0x6401270))]
    for addr in constants:
        reject(addr)
    print(f"Rejected {len(rows)} body mutations, {len(offsets)} redirected fields, {len(slots)} slot changes, "
          f"{len(SITES)} site changes and {len(constants)} data changes.")


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('out',type=Path)
    parser.add_argument('--save',action='store_true')
    args = parser.parse_args()
    im = load_image()
    index,exports = functions(args.out)
    for b in {b for it in index.values() for b,s in it}:
        exports.update({n:(b,s,v) for n,s,v in b.symbols if n and s and not s.startswith(".text")})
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
        print('Unmatched',hex(gap['start']),gap['source_size'],gap['end']-gap['start'])

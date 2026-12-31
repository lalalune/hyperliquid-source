"""RE-001. Node #115 supervised thread and Tokio launch paths."""
import argparse
from copy import copy
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
launch = runpy.run_path(str(HERE.parent / 'RE-001-node115-foundation-scheduled/verify.py'))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require, summarize

reg, cal, read, symbol = (launch[x] for x in ('reg', 'cal', 'read', 'symbol'))
WATCH, SHIM, RELEASE, SEND = 0x15d60b0, 0x15d8530, 0x15e0740, 0x15fbe20
THREAD, MONITOR, POLL, PANIC = 0x15d63c0, 0x15ec360, 0x15ebfa0, 0x1561f10
DROP_TX, DROP_RX, LOCAL_TX, ARC = 0x15dfc00, 0x15dff30, 0x15f6680, 0x15c2d00
DEBUG, STRING, DISPLAY = 0x15ced50, 0x15dc530, 0x15ced30
METHODS = {
    WATCH: ('7crasher17h', 'start exit watcher', None),
    SHIM: ('FnOnce40call_once', 'supervision report callback', 'rust-core'),
    RELEASE: ('supervision..reporter..', 'release reporting closure', 'rust-core'),
    SEND: ('oneshot15Sender$LT$T$GT$4send', 'send owned termination report', 'vendored-crates'),
    DROP_TX: ('oneshot..Sender', 'release reporting sender', 'rust-core'),
    LOCAL_TX: ('oneshot..Sender', 'release sender inside send', 'rust-core'),
    DROP_RX: ('oneshot..Receiver', 'release termination receiver', 'rust-core'),
    DEBUG: ('6StringNtNtCsgEmfK2I1SDS_4core3fmt5Debug', 'String Debug', 'rust-alloc'),
    STRING: ('42drop_in_place$LT$alloc..string..String', 'release String', 'rust-core'),
    DISPLAY: ('6StringNtNtCsgEmfK2I1SDS_4core3fmt7Display', 'String Display', 'rust-alloc'),
    0x15ebba0: ('$RF$T$u20$as$u20$core..fmt..Display', 'name Display', 'rust-core'),
    0x14cb200: ('boxed..Box$LT$T$C$A$GT$$u20$as$u20$core..fmt..Debug', 'opaque panic Debug', 'rust-alloc'),
    0x156ad40: ('supervision..panic_message..', 'release panic capture', 'rust-core'),
}
RESULT, RECV, UNIT, OK = 0x1603cb0, 0x15342a0, 0x15eb8a0, 0x1500860
THREAD_STRINGS = {0x15e9480:DISPLAY, 0x15e94a0:DEBUG, 0x15f3bc0:STRING}
METHODS.update({
    RESULT: ('70_$LT$core..result..Result', 'termination Result Debug', 'rust-core'),
    RECV: ('42_$LT$$RF$T$u20$as$u20$core..fmt..Debug', 'RecvError Debug', 'rust-core'),
    OK: ('42_$LT$$RF$T$u20$as$u20$core..fmt..Debug', 'received String Debug', 'rust-core'),
    UNIT: ('42_$LT$$RF$T$u20$as$u20$core..fmt..Debug', 'RecvError unit Debug', 'rust-core'),
    **{a:(METHODS[m][0], 'thread '+METHODS[m][1],METHODS[m][2]) for a,m in THREAD_STRINGS.items()},
})
RECHECK = {DROP_RX, SEND, RECV, 0x15ebba0, 0x156ad40}
GAPS = { MONITOR:'7monitor28', POLL:'7crasher28', PANIC:'13panic_message17h'}
GOT = {
    **{a: reg['GOT'][a] for a in (0x64df480,0x64df498,0x64df4a0,0x64df4c0,0x64df6e8)},
    0x64df720:(0x167fa70,'Formatter3pad'), 0x64df700:(0x1689750,'5Debug3fmt'),
    0x64df830:(0x1680c10,'option13unwrap_failed'), 0x64df6a0:(0x1680c30,'result13unwrap_failed'),
    0x64dfe48:(ARC,'9drop_slow'),
}
LITERALS = {
    0x46a63d:b'Ok', 0x46a63f:b'Err', 0x466b84:b'RecvError', 0x46a2ce:b'()',
    0x46e7c4:b'(', 0x46e7c5:b'(\n', 0x46e7c2:b',\n', 0x46e84d:b')',
    0x44f247: b'\x39crashing process because tokio_spawn_forever ended, name=\xc0\x05 err=\xc0\0',
    0x448cf7: b'\x09Crasher: \xc0\0', 0x469c97: b'called `Result::unwrap()` on an `Err` value',
    0x478ed5: b'Any', 0x46e83c: b' { .. }',
}
LOCATIONS = {0x64012a0:(368,9), 0x6401448:(242,12), 0x6402258:(623,39), 0x6402270:(644,50)}


SPAWN, ENTRY, DETACH = 0x15b73c0, 0x15b8e40, 0x15df8a0
METHODS.update({
    THREAD: ('12spawn_thread17h','launch supervised thread',None),
    SPAWN: ('15spawn_unchecked17h','spawn boxed thread','rust-std'),
    ENTRY: ('FnOnce40call_once','thread startup callback','rust-core'),
    DETACH: ('join_handle..JoinHandle','detach monitored worker','rust-core'),
    0x15bd430: ('241drop_in_place','release unstarted thread','rust-core'),
    0x15bf200: ('60drop_in_place$LT$std..thread..spawnhook','release child hooks','rust-core'),
    0x15bb960: ('177drop_in_place','release hook vector','rust-core'),
    0x15befa0: ('55drop_in_place$LT$std..thread..lifecycle','release thread initialization','rust-core'),
    0x15bac80: ('154drop_in_place$LT$alloc..boxed..Box','release boxed thread task','rust-core'),
    0x15eddf0: ('106drop_in_place$LT$alloc..sync..ArcInner','release unshared report channel','rust-core'),
})
RECHECK.update({0x15bac80,0x15befa0,0x15eddf0})
GOT.update({
    0x64df490:(0x141e251,'handle_alloc_error'), 0x64dfe58:(0x5c98b40,'thread5Inner'),
    0x64dfe60:(0x5bc2a80,'9drop_slow'), 0x64e1560:(0x64fffb0,'spawn_unchecked03MIN'),
    0x64e0a30:(0x167e030,'from_bytes_with_nul'), 0x64e1568:(0x5ca5760,'ThreadNameString'),
    0x64e1578:(0x5c9ee90,'run_spawn_hooks'), 0x64e1580:(0x5c87b50,'unixNtB5_6Thread3new'),
    0x64dfca8:(0x16815e0,'from_utf8'), 0x64e1588:(0x5bc24b0,'9drop_slow'),
    0x64e15a8:(0x5ca5650,'SpawnHooks'), 0x64e15b0:(0x5c98b90,'9drop_slow'),
    0x64e1308:(0x155f9e0,'__rust_begin_short_backtrace'),
    0x64e1198:(0x155fa60,'__rust_begin_short_backtrace'),
    0x64dfe88:(0x5bb19f0,'rust_panic_cleanup'), 0x64dfe90:(0x6500090,'GLOBAL_PANIC_COUNT'),
})
EXTERNAL = {
    0x5c9d1f0:'init_current', 0x15c98c0:'tokio4task5spawn5spawn17h',
    0x15dd590:'drop_in_place$LT$std..io..error..Error', 0x15dab80:'154drop_in_place',
    0x5c81950:'getenv', 0x5c74b90:'5error5Error', 0x5ca4480:'ThreadId3new9exhausted',
    0x5c82d40:'ScopeData8overflow', 0x15c0400:'ArcInner$LT$std..thread..lifecycle',
    0x153deb0:'alloc..vec..Vec',
}
LITERALS.update({0x434571:b'\xc0\x01:\xc0\0',0x45a010:b'main',0x469be7:b'thread_spawn_forever',
                 0x469bd1:b'failed to spawn thread'})
LOCATIONS.update({0x6401320:(162,5),0x6401308:(159,64)})


def tls(im,a,p,k,d,label):
    if a==THREAD:
        require((p,k,d)==(42,22,-4) and label.endswith('thread7current7CURRENT'),'CURRENT')
        require(read(im,0x5c9d206,15)==bytes.fromhex('49c7c6d8fbffff6449c70601000000'),
                'thread initializer')
        expected = -0x428
    else:
        require(a==ENTRY and (p,k,d) in ((349,23,0),(357,23,8))
                and 'LOCAL_PANIC_COUNT' in label,'panic counter')
        require(read(im,0x5c9f140,10)==bytes.fromhex('6448833c25a0fbffff00'),'counter check')
        expected = -0x460+d
    require(int.from_bytes(read(im,a+p,4),'little',signed=True)==expected,'TLS field')
    return dict(offset=p,symbol=label.split('.llvm.')[0],tls_displacement=expected)


def full_body(im,a,n,b,s):
    if a not in (THREAD,ENTRY):
        return cal['body_record'](im,a,n,{n:(b,s)})
    src = b.data[s]
    _,end = im.exact_fde(a)
    target = read(im,a,end-a)
    fields = []
    for p,k,d,_ in b.operands(s):
        r = dict(offset=p,width=4,kind=k,addend=d)
        if k==22:
            r['relaxation'] = 'gottpoff-ie-le'
        if k==23:
            r['tls_offset'] = -0x460
        fields.append(r)
    return dict(start=a,end=end,symbol=cal['symbol_label'](n),source_size=len(src),
                source_body_sha256=digest(src),target_body_sha256=digest(target),
                target_hex=target.hex(),relocations=fields,comparison=compare(src,target,fields)),src


def thread_data(im,b,s,dest,roots):
    if dest==0x64c2fb8:
        (p,k,d,(_,sc,v)), = b.operands(s)
        text = b'file name contained an unexpected NUL byte'
        require((p,k)==(0,1) and b.data[s]==read(im,dest,24)==struct.pack('<QQQ',0,len(text),20)
                and im.relative()[dest]==0x948f33
                and b.data[sc][v+d:v+d+len(text)]==read(im,0x948f33,len(text))==text,'NUL message')
        return dict(text=text.decode(),address=dest)
    size,release,method = (56,0x15bd430,ENTRY) if dest==0x64004f0 else (8,0x15dd590,0x5ca5610)
    require(b.data[s]==read(im,dest,32)==struct.pack('<4Q',0,size,8,0),'thread table')
    entries = {}
    for pos,k,d,(name,sc,v) in b.operands(s):
        addr = {0:release,24:method}[pos]
        label = name.removeprefix('.text.')
        require(k==1 and d+v==0 and im.relative()[dest+pos]==addr,'thread pointer')
        if addr==0x5ca5610:
            require('io5error' in label and 'Debug' in label,'io error Debug')
        require(roots.setdefault(addr,label)==label,'thread symbol')
        entries[pos] = addr
    require(len(entries)==2,'thread slots')
    return dict(address=dest,size=size,alignment=8,entries=entries)


def functions(directory):
    by_name = {}
    for path in sorted(directory.glob('watch.sched.*.rcgu.o')):
        obj = reg['Build'](path.read_bytes())
        for (n,s,v), (_,info,_,_,_,size) in zip(
                obj.symbols, struct.iter_unpack('<IBBHQQ',obj.data['.symtab']), strict=True):
            if n and not v and info & 15 == 2 and s.startswith('.text.') and size == len(obj.data[s]):
                by_name.setdefault(n, []).append((obj,s))
    core, = directory.glob('watch.core-*.rcgu.o')
    obj = reg['Build'](core.read_bytes())
    exports = {n:(obj,s,v) for n,s,v in obj.symbols if n and s}
    std, = directory.glob('watch.std-*.rcgu.o')
    data = std.read_bytes()
    obj = reg['Build'](data)
    obj.bss = {s['name']:s['size'] for s in reg['sections'](data) if s['type']==8}
    exports.update({n:(obj,s,v) for n,s,v in obj.symbols if n and s})
    return by_name,exports


def select(im, index):
    roots, builds = {}, {}
    for a,(part,_,_) in METHODS.items():
        size = im.exact_fde(a)[1]-a
        matches = [(n,b,s) for n,items in index.items() if part in n and ('.llvm.' not in n or a in (DROP_RX, DROP_TX, LOCAL_TX, STRING, 0x15eddf0))
                   for b,s in items if len(b.data[s]) == size]
        if a in (ENTRY,0x15bac80,0x15bd430,0x15befa0,0x15bf200,0x15bb960):
            matches = [(n,b,s) for n,b,s in matches if b is builds[SPAWN][0]]
        if a == DETACH:
            matches = [(n,b,s) for n,b,s in matches if b is builds[THREAD][0]]
        if a in THREAD_STRINGS:
            matches = [(n,b,s) for n,b,s in matches if b is not builds[SHIM][0]]
        if a in (DEBUG,STRING,DISPLAY):
            matches = [(n,b,s) for n,b,s in matches if b is builds[SHIM][0]]
        if a in (DROP_TX,LOCAL_TX,DROP_RX):
            parent = SEND if a == LOCAL_TX else WATCH
            matches = [(n,b,s) for n,b,s in matches if b is builds[parent][0]]
        require(len(matches)==1, f'selection {a:#x} {len(matches)}')
        n,b,s = matches[0]
        roots[a], builds[a] = n,(b,s)
    return roots, builds


def table(im, b, s, dest, roots):
    size, dtor, method = (24,STRING,DEBUG) if dest == 0x6401630 else (32,RELEASE,SHIM)
    require(b.data[s] == read(im,dest,32) == struct.pack('<QQQQ',0,size,8,0), 'table shape')
    entries = {}
    for pos,k,d,(n,sec,v) in b.operands(s):
        address = {0:dtor,24:method}[pos]
        require(k==1 and v+d==0 and symbol(b,n,sec)==roots[address], 'table source')
        require(im.relative()[dest+pos] == address, 'table target')
        entries[pos] = address
    require(len(entries)==2, 'missing slot')
    return dict(address=dest,size=size,alignment=8,entries=entries)


def pad_table(im,b,s,dest):
    require(b.data[s] == read(im,dest,48) == struct.pack('<6Q',0,24,8,0,0,0),'adapter shape')
    methods = {24:(0x1686bd0,'write_str'),32:(0x1686b70,'write_char'),40:(0x168aa10,'write_fmt')}
    result = {}
    for pos,kind,d,(name,sec,v) in b.operands(s):
        addr,marker = methods[pos]
        require(kind==1 and d+v==0 and 'PadAdapter' in name and marker in name,'adapter source')
        require(im.relative()[dest+pos]==addr,'adapter slot')
        result[pos] = addr
    require(result.keys()==methods.keys(),'adapter methods')
    return dict(address=dest,size=24,alignment=8,entries=result)


def bind(im,a,b,op,roots,exports):
    p,k,d,(n,s,v) = op
    dest = cal['disp'](im,a+p)
    label = n.removeprefix('.text.') if n==s and s.startswith('.text.') else symbol(b,n,s)
    if k in (22,23):
        defining,section,off = exports[label]
        require(not off and section.startswith('.tbss.') and
                defining.bss.get(section)==(8 if k==22 else 16),'TLS storage')
        return tls(im,a,p,k,d,label)
    require(d == -4, 'addend')
    item = dict(offset=p,destination=dest,symbol=label.split('.llvm.')[0])
    if k==2 and not s and dest not in METHODS:
        b,s,v = exports[n]
    if dest in (0x64fffe8,0x6500050):
        marker = 'main_thread4MAIN' if dest==0x64fffe8 else 'ThreadId3new7COUNTER'
        bss = im.named['.bss']
        require(k==2 and marker in label and b.bss.get(s)==8 and not v and bss['type']==8
                and bss['address']<=dest<=bss['address']+bss['size']-8 and dest not in im.relative(),'storage')
    elif dest in (0x64dfe50,0x64e1570):
        require(k==9 and label==cal['imported_data_symbol'](im,dest)==
                {0x64dfe50:'pthread_detach',0x64e1570:'malloc'}[dest],'import')
    elif dest in EXTERNAL:
        require(k==4 and EXTERNAL[dest] in label and roots.setdefault(dest,label)==label,'external')
    elif dest in (0x64c2fb8,0x64004f0,0x64015d0):
        require(k==2 and v==0,'thread data')
        item['data'] = thread_data(im,b,s,dest,roots)
    elif dest == 0x64df508:
        require(k==9 and label==cal['imported_data_symbol'](im,dest)=='memcpy','copy')
    elif dest == 0x63f0a50:
        require(k==4 and reg['bucket']['plt_import'](im,dest)==label=='_Unwind_Resume','resume')
    elif k == 9:
        address,marker = GOT[dest]
        require(marker in label and im.relative()[dest]==address,'GOT')
        require(roots.setdefault(address,label)==label,'GOT consistency')
        item['resolved'] = address
    elif dest == 0x15ca570:
        require(k==4 and 'tokio4task5spawn5spawn17h' in label, 'spawn')
        roots[dest] = label
    elif dest in METHODS:
        require(k==(2 if dest in (DISPLAY,0x15ebba0,0x14cb200) else 4)
                and label==roots[dest], 'code link')
    elif dest == 0x64078f8:
        require(k==2 and not v,'adapter operand')
        item['table'] = pad_table(im,b,s,dest)
    elif dest in LITERALS:
        lit = LITERALS[dest]
        require(k==2 and b.data[s][v:v+len(lit)]==read(im,dest,len(lit))==lit,'literal')
        item['literal'] = lit.hex()
    elif dest == 0x6401630:
        require(k==2 and v==0,'unwrap table')
        item['table'] = table(im,b,s,dest,roots)
    else:
        require(k==2 and dest in LOCATIONS,'location operand')
        line,col = LOCATIONS[dest]
        tokio = dest >= 0x6402258
        path = '/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/src/sync/oneshot.rs' if tokio else 'base/src/lu.rs'
        loc = cal['location'](im,dest,b,s,v,{})
        require(im.location(dest,im.relative())==(path,line,col),'location')
        require(loc['source'][0].endswith('sync/oneshot.rs' if tokio else 'src/supervision.rs'),'file')
        if tokio:
            require(loc['source'][1:]==[line,col],'Tokio line')
        item['location'] = loc
    return item


# Displacements from the two launchers, the two tasks and the exit helper.
SITES = {
    0x15d6730: {
        0x15d6a11:0x64013f0, 0x15d6bb2:0x64013f0, 0x15d6c12:0x469bfb,
        0x15d6c21:WATCH, 0x15d6d5e:RELEASE, 0x15d6dbf:DROP_RX,
    },
    THREAD: {0x15d6452:0x434571,0x15d6587:0x15c98c0,0x15d65a7:0x469be7,
             0x15d65bc:WATCH,0x15d66d7:DROP_RX},
    POLL: {0x15ebfe2:0x1607270,0x15ec143:0x15ebba0,0x15ec154:0x15e9480,
           0x15ec165:RESULT,0x15ec171:0x440f9b,0x15ec218:0x15ebbe0,0x15ec296:0x64e0b30},
    PANIC: {0x1561f36:0x4503e0,0x1561f74:0x454c30,0x1561fd7:0x14cb200,
            0x15620f5:0x156ad40,0x156210d:0x156ad40},
    MONITOR: {0x15ec3e0:0x15ebbe0,0x15ec467:0x15b8810,0x15ec480:PANIC,0x15ec499:0x15e9480,
              0x15ec4a5:0x43782e,0x15ec4da:SEND,0x15ec548:0x46a374,0x15ec573:SEND,
              0x15ec5b2:0x6401e60,0x15ec5ea:0x6401e60,0x15ec6c0:LOCAL_TX},
    0x15d6070: {0x15d6074:0x64e0b20,0x15d6097:STRING,0x15d60a1:0x64e1740},
}
CONSTANTS = {
    0x469be7:b'thread_spawn_forever', 0x469bfb:b'tokio_spawn_forever',
    0x434571:b'\xc0\x01:\xc0\0', 0x440f9b:b'\xc0\x17 crashing process name=\xc0\x02:\n\xc0\0',
    0x43782e:b'\x3ccrashing because thread_spawn_forever ended with error, err=\xc0\0',
    0x46a374:b'crashing because thread_spawn_forever ended',
    0x15ec3c1:b'\x48\xb8'+struct.pack('<d',1.0),
    0x15ec1f9:b'\x48\xb8'+struct.pack('<d',20.0), 0x15d609c:b'\xbf\1\0\0\0',
}


def context(im, index, roots):
    sites = []
    for parent, calls in SITES.items():
        start,end = im.exact_fde(parent)
        for site,dest in calls.items():
            size = 5 if read(im,site,1)==b'\xe8' else 7
            if site in (0x15d6074,0x15d60a1,0x15ec296):
                size = 6
            if site in (0x1561f36,0x1561f74,0x15ec548):
                size = 8 if parent==PANIC else 7
            require(start<=site<=end-size and cal['disp'](im,site+size-4)==dest,f'site {site:#x}')
            sites.append(dict(parent=parent,address=site,destination=dest,code=read(im,site,size).hex()))
    for slot,addr in [(0x64e0b30,0x15d6070),(0x64e0b20,0x1560a40),(0x64e1740,0x5c9b030),
                      (0x6401e60,0x15f3bc0),(0x6401e78,0x15e94a0)]:
        require(im.relative()[slot]==addr,'indirect path')
    for addr,data in CONSTANTS.items():
        require(read(im,addr,len(data))==data,f'context data {addr:#x}')
    (b,s), = [item for name,items in index.items() if '8reporter17h' in name for item in items]
    sec, = [sc for _,k,_,(_,sc,_) in b.operands(s) if k==2 and len(b.data.get(sc,b''))==32]
    reporter = table(im,b,sec,0x64013f0,roots)
    (obj,body), = [item for name,items in index.items() if '13panic_message17h' in name for item in items]
    ids = []
    for p,addr in [(42,0x4503e0),(104,0x454c30)]:
        (_,k,d,(_,sc,v)), = [o for o in obj.operands(body) if o[0]==p]
        value = obj.data[sc][v:v+16]
        require((k,d)==(2,-4) and read(im,addr,16)==value,'TypeId')
        ids.append(value.hex())
    return dict(sites=sites,reporter=reporter,type_ids=ids)


EXPECTED_PRIOR_THREAD_JSON_EXACT = {'start': 22897600, 'target_hex': '554157415641554154534881ec080100004989cc4989d74889f34989fe48897c2438488974244048c7c0d8fbffff644c8b284983fd020f86d7010000f049ff45f00f8ea40200004983c5f04c892c24498b45184885c00f84d3010000498b4d2048ffc9488944240848894c2410488d4424084889442448488d05625701004889442450488d4c243848894c24584889442460488d3518e1e5fe488d7c2420488d542448ff157f92f004f049ff4d0075094889e7ff15df99f0040f10442420488b4424300f114424084889442418488d7c2448488d74240831d24531c04531c941544157e8180ffeff4883c410488b4c2448488b4424504885c90f84c2010000488b54245848894c24084889442410488954241848c74424480100000048c74424500100000048c74424780000000048b800000000000000804889842480000000bf50000000ff15758ff0044885c00f845b0100004989c70f108424880000000f1140400f104424480f104c24580f105424680f105c24780f1158300f1150200f1148100f1100f048ff000f8e5b0100004c893c24488b44241848898424f80000000f104424080f118424e80000004c897c2448c684240201000000488d359eade204488d7c2448e83433ffff4889c7b984000000b8cc000000f0480fb10f7407488b4710ff5020488d3d3936e9febe140000004c89f24889d94d89f8e8effaffff4881c4080100005b415c415d415e415f5dc34c89efe8156c6c044989c54c892c24498b45184885c00f852dfeffff488b05f299f2044885c07417493b45107511488d05083ae8feb904000000e911feffff4885db791031ff4889deff15768ef004e98400000074224889dfff154e8ef0044885c074764889c54889c74c89f64889daff15bf8ef004eb05bd0100000048895c242048896c242848895c2430f049ff4d000f8406feffffe90afeffffbf08000000be50000000ff15118ef004eb2a4889442448488d3d4435e9fe488d0d3cafe2044c8d056dace204488d542448be16000000ff15f58ff0040f0bbf01000000e962ffffff4889c3eb544889c3488d7c2448e8c76e0000eb50ff15ef8df0044889c34889e7e854980000eb3d4889c3488d7c2448e805770100488d7c2408e8ab910000eb24ff15c38df0044889c3f049ff4d0075094889e7ff154897f0044c89ff4c89e6e8654400004889dfe82da3e104ff15978df004', 'source_hex': '4157415641554154534881ec100100004989ce4889d348897c24284889742430488b0500000000644c8b384983ff020f86ec010000f049ff47f00f8ece0200004983c7f04c897c2408498b47184885c00f84e8010000498b4f2048ffc9488944241048894c2418488d4424104889442450488d05000000004889442458488d4c242848894c24604889442468488d3500000000488d7c2438488d542450ff1500000000f049ff0f750b488d7c2408ff1500000000488b4424384c8b6424404c8b7c244848894424104c896424184c897c2420488d7c2450488d74241031d24531c04531c9415653e8000000004883c410488b4c2450488b4424584885c90f84e1010000488b54246048894c24104889442418488954242048c74424500100000048c74424580100000048c78424800000000000000048b800000000000000804889842488000000bf50000000ff15000000004885c00f84770100004889c30f108424900000000f1140400f104424500f104c24600f105424700f109c24800000000f1158300f1150200f1148100f1100f048ff000f8e7401000048895c2408488b44242048898424000100000f104424100f118424f000000048895c2450c684240a01000000488d3500000000488d7c2450e8000000004889c7b984000000b8cc000000f0480fb10f7407488b4710ff5020488b542428488b4c2430488d3d00000000be140000004989d8e8000000004881c4100100005b415c415d415e415fc34c89ffe8000000004989c74c897c2408498b47184885c00f8518feffff488b05000000004885c07417493b47107511488d0500000000b904000000e9fcfdfffff049ff0f750b488d7c2408ff15000000004c8b7c24304d85ff791031ff4c89feff1500000000e98200000074274c8b6c24284c89ffff15000000004885c0746f4989c44889c74c89ee4c89faff1500000000eb0641bc010000004c897c24384c896424404c897c24484c89f8e9f1fdffffbf08000000be50000000ff1500000000eb2a4889442450488d3d00000000488d0d000000004c8d0500000000488d542450be16000000ff15000000000f0bbf01000000e964ffffff4989c4f049ff0f7553488d7c2408ff1500000000eb464989c4488d7c2450e800000000eb42ff15000000004989c4488d7c2408e800000000eb2d4989c4488d7c2450e800000000488d7c2410e800000000eb14ff15000000004989c44889df4c89f6e8000000004c89e7e800000000ff1500000000', 'operands': [[35, 22, -4], [116, 2, -4], [143, 2, -4], [159, 9, -4], [176, 9, -4], [232, 4, -4], [334, 9, -4], [457, 2, -4], [467, 4, -4], [511, 2, -4], [524, 4, -4], [549, 4, -4], [577, 2, -4], [595, 2, -4], [622, 9, -4], [643, 9, -4], [664, 9, -4], [687, 9, -4], [734, 9, -4], [748, 2, -4], [755, 2, -4], [762, 2, -4], [778, 9, -4], [810, 9, -4], [825, 4, -4], [833, 9, -4], [846, 4, -4], [861, 4, -4], [871, 4, -4], [879, 9, -4], [893, 4, -4], [901, 4, -4], [907, 9, -4]]}

def prior_thread_json_exact_mismatch(value):
    return None if value == EXPECTED_PRIOR_THREAD_JSON_EXACT else 'prior-thread.json'


def verify(im, index, exports):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if prior_thread_json_exact_mismatch(_exact_json.load(open(_exact_dir / 'prior-thread.json'))):
        raise AssertionError('prior-thread.json exact mismatch')
    roots, builds = select(im,index)
    records, repeated, raw = [],[],bytearray()
    for a,(_,method,dep) in METHODS.items():
        obj,s = builds[a]
        name = roots[a]
        row,body = full_body(im,a,name,obj,s)
        require(row['comparison']['relocation_qualified'],f'body {a:#x}')
        links = [bind(im,a,obj,op,roots,exports) for op in obj.operands(s)]
        require(len(links)==len(row['relocations']),'binding count')
        (repeated if a in RECHECK else records).append(
            dict(**row,source_offset=len(raw),method=method,dependency=dep,bindings=links))
        raw.extend(body)
    gaps = []
    for a,part in {**GAPS,ARC:roots[ARC],0x15ca570:roots[0x15ca570]}.items():
        (obj,s), = [item for n,items in index.items() if part in n for item in items]
        target = read(im,a,im.exact_fde(a)[1]-a)
        require(target!=obj.data[s],'recheck prior gap')
        gaps.append(dict(start=a,target_hex=target.hex(),source_hex=obj.data[s].hex(),
                         operands=[[p,k,d] for p,k,d,_ in obj.operands(s)]))
    return dict(target_sha256=SHA256,records=records,rechecked=repeated,
                context=context(im,index,roots),unmatched=gaps),raw


def controls(im,index,exports,data):
    changed = copy(im)
    changed.blob = bytearray(im.blob)
    changed.relative_map = im.relative().copy()
    def reject(address,indirect=False):
        buf,i = (changed.relative_map,address) if indirect else (changed.blob,im.offset(address))
        buf[i] ^= 1
        try:
            result,_ = verify(changed,index,exports)
            require(result==data,"changed record")
        except (ValueError,KeyError):
            pass
        else:
            raise ValueError(f'accepted {address:#x}')
        finally:
            buf[i] ^= 1

    rows = data['records']+data['rechecked']
    offsets = [r['start']+b['offset'] for r in rows for b in r['bindings']]
    for row in rows:
        reject(row['start'])
    for addr in offsets:
        reject(addr)
    for addr in (*LITERALS,*CONSTANTS,0x4503e0,0x454c30,0x64013f8,0x6401638,0x6407900):
        reject(addr)
    for addr in LOCATIONS:
        reject(addr+16)
    for site in data['context']['sites']:
        reject(site['address']+len(bytes.fromhex(site['code']))-4)
    slots = [*GOT,0x64004f0,0x6400508,0x64015d0,0x64015e8,0x64c2fb8,0x64013f0,0x6401408,0x6401630,0x6401648,0x6407910,0x6407918,0x6407920,
             0x6401e60,0x6401e78,0x64e0b30,0x64e0b20,0x64e1740]
    for addr in slots:
        reject(addr,True)
    print(f"Rejected {len(rows)} body changes, {len(offsets)} redirects, {len(slots)} slot changes, "
          f"{len(data['context']['sites'])} site changes and {len(LITERALS)+len(CONSTANTS)+5+len(LOCATIONS)} data changes.")


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('out',type=Path)
    parser.add_argument('--save',action='store_true')
    args = parser.parse_args()
    im = load_image()
    index,exports = functions(args.out)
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

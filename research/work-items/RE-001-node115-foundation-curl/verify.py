"""RE-001 node #115. Offline curl preparation, drop guards and format errors."""
import argparse
import json
from pathlib import Path
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent
owned = runpy.run_path(str(HERE.parent/'RE-001-node115-foundation-lock-owned/verify.py'))
from abci_greeting_115 import eh_frame_records, parse_lsda, sections
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require, summarize

read, fields, destination = (owned[k] for k in ('read', 'fields', 'destination'))
# Source token and target relative-slot value, common to the four instantiations.
GOT = {
    0x64df480: ('_rjem_malloc', 0x6355830),
    0x64df4a0: ('_rjem_sdallocx', 0x635de30),
    0x64df490: ('handle_alloc_error', 0x141e251),
    0x64df498: ('handle_error', 0x141e264),
    0x64df4c0: ('panic_in_cleanup', 0x1680cab),
    0x64e0a98: ('impyNtB9_7Display', 0x1689420),
    0x64df6f0: ('fmt5write', 0x1680500),
    0x64df6e8: ('format_inner', 0x141e3a0),
    0x64df720: ('Formatter3pad', 0x167fa70),
    0x64e0978: ('backend6suffix', 0x1501360),
    0x64e0a28: ('backend6remove', 0x1502b80),
    0x64e00b8: ('Backtrace7capture', 0x5c8afb0),
}
LITERALS = {
    0x43fecd: b'\x13 --connect-timeout \xc0\x00',
    0x43aafa: b'\x0a/tmp/curl.\xc0\x00',
    0x440ecb: b'\x04 -o \xc0\x00',
    0x44a8f8: b"\x34 --header 'Content-Type: application/json' --data '@\xc0\x01'\x00",
    0x4345ba: b'\x09curl -fsS\xc0\x01 \xc0\x00',
}
VTABLE = {
    0x63fd760: [0x1538360, 0x1531aa0, 0x1531990, 0x150bab0],
    0x649daa0: [0x4e509a0, 0x4e185f0, 0x4e184e0, 0x4f2cdb0],
    0x63fc0b0: [0x150c570, 0x14fca90, 0x14fc980, 0x150bab0],
    0x649f870: [0x4f32a80, 0x4eff4e0, 0x4eff3d0, 0x4f2cdb0],
}
# Primary and second set of codegen-unit-local destinations.
ALTERNATE = {
    0x15354f0:0x4e4bdb0, 0x1535930:0x4e4c1f0, 0x15393c0:0x4e51a20,
    0x1531e10:0x4e188d0, 0x15ebba0:0x5616320, 0x1538360:0x4e509a0,
    0x63fd760:0x649daa0, 0x63fd790:0x649db18, 0x150bab0:0x4f2cdb0,
    0x63fc0b0:0x649f870, 0x15053f0:0x50ddcc0, 0x1505080:0x50de300,
    0x14cca90:0x4ece850, 0x14cc3a0:0x4ece5e0, 0x63fa318:0x649e538,
    0x1553950:0x582ae20,
}
DIRECT = {
    0x15053f0: (4,'driver..Four'), 0x1505080: (4,'driver..Empty'),
    0x14cca90: (4,'anyhow..Error$GT$4from'), 0x14cc3a0: (4,'9construct'),
    0x63f0a50: (4,'_Unwind_Resume'), 0x15393c0: (4,'curl..Cleanup'),
    0x1531e10: (2,'StringNtNt'), 0x15ebba0: (2,'$RF$T$u20$as'),
    0x63fd790: (2,'.data.rel.ro.'), 0x63fa318: (2,'anon.'),
    0x1553950: (4,'LazyLock'),
}
OPERANDS = {
    0x15354f0: [
        (58, 0x64df480),
        (150, 0x64e0a98),
        (162, 0x63fd760),
        (169, 0x43fecd),
        (185, 0x64df6f0),
        (194, 0x14cca90),
        (303, 0x15ebba0),
        (315, 0x63fd760),
        (322, 0x440ecb),
        (338, 0x64df6f0),
        (351, 0x14cca90),
        (405, 0x64e0a28),
        (461, 0x64e0978),
        (476, 0x1531e10),
        (491, 0x43aafa),
        (513, 0x64df6e8),
        (536, 0x64df4a0),
        (574, 0x63fd790),
        (584, 0x15053f0),
        (611, 0x63fd760),
        (618, 0x44a8f8),
        (634, 0x64df6f0),
        (643, 0x14cca90),
        (673, 0x64df4a0),
        (696, 0x64df4a0),
        (769, 0x1531e10),
        (794, 0x15ebba0),
        (806, 0x4345ba),
        (825, 0x64df6e8),
        (951, 0x64df498),
        (1015, 0x64df4a0),
        (1033, 0x15393c0),
        (1041, 0x64df4c0),
        (1067, 0x64df4a0),
        (1075, 0x63f0a50),
    ],
    0x1535930: [
        (58, 0x64df480),
        (150, 0x64e0a98),
        (162, 0x63fd760),
        (169, 0x43fecd),
        (185, 0x64df6f0),
        (194, 0x14cca90),
        (249, 0x64e0978),
        (264, 0x1531e10),
        (279, 0x43aafa),
        (301, 0x64df6e8),
        (324, 0x64df4a0),
        (362, 0x63fd790),
        (372, 0x1505080),
        (399, 0x63fd760),
        (406, 0x44a8f8),
        (422, 0x64df6f0),
        (435, 0x14cca90),
        (469, 0x64df4a0),
        (527, 0x15ebba0),
        (539, 0x63fd760),
        (546, 0x440ecb),
        (562, 0x64df6f0),
        (575, 0x14cca90),
        (629, 0x64e0a28),
        (718, 0x1531e10),
        (743, 0x15ebba0),
        (755, 0x4345ba),
        (774, 0x64df6e8),
        (888, 0x64df4a0),
        (925, 0x64df498),
        (989, 0x64df4a0),
        (1007, 0x15393c0),
        (1015, 0x64df4c0),
        (1041, 0x64df4a0),
        (1049, 0x63f0a50),
    ],
    0x15393c0: [(36,0x64e0a28),(80,0x64df4a0),(112,0x64df4a0),(120,0x63f0a50)],
    0x14cca90: [(13,0x64e00b8),(21,0x14cc3a0)],
    0x14cc3a0: [(8,0x63fa318),(50,0x64df480),(112,0x64df490),(134,0x1553950),
                (142,0x63f0a50),(148,0x64df4c0)],
    0x1531e10: [(16,0x64df720)], 0x15ebba0: [(15,0x64df720)],
    0x1538360: [(16,0x64df4a0)], 0x150bab0: [(9,0x63fc0b0),(15,0x64df6f0)],
}

def incoming(im):
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    targets = {0x15354f0,0x1535930,0x4e4bdb0,0x4e4c1f0}
    text = im.named['.text']
    a = text['address']
    data = read(im,a,text['size'])
    i = -1
    result = []
    while (i := data.find(b'\xe8',i+1)) >= 0 and i+5 <= len(data):
        pc = a+i
        target = pc+5+struct.unpack_from('<i',data,i+1)[0]
        if target not in targets:
            continue
        lo,hi = im.fde(pc)
        raw = read(im,lo,hi-lo)
        require((pc,5,'call',hex(target)) in md.disasm_lite(raw,lo), 'direct caller')
        result.append(dict(start=lo,pc=pc,target=target,body_sha256=digest(raw)))
    require(len(result)==16 and {r['target'] for r in result}==targets, 'caller coverage')
    for pc in (0x15a3820,0x15a38b3):
        require(read(im,pc,18).hex()=='48c74424080100000048c744241005000000','present five')
    return result

ERROR_TABLE = {
    0x63fa318: [0x14cb740,0x14cb590,0x14cb8d0,0x14cb9c0,0x14cbd30,0x14cb8c0],
    0x649e538: [0x4ecdd70,0x4ecdc90,0x4ecdef0,0x4ece080,0x4ece150,0x4ecdee0],
}

def binding(im, refs, obj, symbols, label, addr, primary, kind, names):
    n,sec,v = label
    rec = dict(symbol=n,destination=addr)
    if addr in GOT:
        token,ptr = GOT[addr]
        require(kind==9 and token in n and refs[addr]==ptr,'slot '+hex(addr))
        rec['resolved'] = ptr
        return rec
    if addr in LITERALS:
        literal = LITERALS[addr]
        require(kind==2 and obj.data[sec][v:v+len(literal)]==literal==read(im,addr,len(literal)),
                'format descriptor')
        rec['literal_hex'] = literal.hex()
        return rec
    if addr in VTABLE or addr in ERROR_TABLE:
        if not sec:
            obj,sec,v = symbols[n]
        require(kind==2 and not v and len(obj.data[sec])==48,'table')
        if addr in VTABLE:
            offsets = [0,24,32,40]
            tokens = ['drop_in_place$LT$alloc..string..String','write_str','write_char','write_fmt']
            pointers = VTABLE[addr]
            require(obj.data[sec][8:24]==read(im,addr+8,16)==struct.pack('<QQ',24,8),'String layout')
        else:
            offsets = range(0,48,8)
            tokens = ['object_drop17','object_ref','object_boxed','object_downcast','object_drop_front','no_backtrace']
            pointers = ERROR_TABLE[addr]
        for off,token,ptr,(pos,k,d,(sym,_,_)) in zip(offsets,tokens,pointers,obj.operands(sec),strict=True):
            require((pos,k,d)==(off,1,0) and token in sym and refs[addr+off]==ptr,'table entry')
            if addr in (0x63fd760,0x649daa0) and off in (0,40):
                which = 0x1538360 if off==0 else 0x150bab0
                key = sym.removeprefix('.text.')
                require(names.setdefault(which,key)==key,'table symbol')
        rec['pointers'] = pointers
        return rec
    k,token = DIRECT[primary]
    require(k==kind and token in n,'binding '+hex(addr))
    if primary in OPERANDS:
        key = n.removeprefix('.text.')
        require(names.setdefault(primary,key)==key,'code reference')
    if primary==0x63fd790:
        (pos,k,d,(_,path,i)), = obj.operands(sec)
        _,size,line,col = struct.unpack('<QQII',obj.data[sec])
        loc = im.location(addr,refs)
        file = 'src/node115-base/src/curl.rs'
        source = obj.data[path][i+d:i+d+size].decode()
        require((pos,k)==(0,1) and source.endswith(file) and loc==('base/src/curl.rs',55,13)
                and (HERE.parents[2]/file).read_text().splitlines()[line-1][col-1:].startswith('write(&path)'),
                'write location')
        rec.update(target_location=loc,source_location=[file,line,col])
    return rec


EXPECTED_BACKEND_RS_EXACT = ['use std::hint::black_box;', '#[inline(never)]', 'pub fn suffix() -> String {', '    black_box(String::new as fn() -> String)()', '}', '#[inline(never)]', 'pub fn remove(path: &str) -> anyhow::Result<bool> {', '    black_box(|_: &str| Ok(false))(path)', '}']

def backend_rs_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_BACKEND_RS_EXACT else 'backend.rs'

EXPECTED_BASE_RS_EXACT = ['//! Edition 2021 build of the three node115-base modules used by the curl packets.', '#[path = "../../../src/node115-base/src/cadence.rs"]', 'pub mod cadence;', '#[path = "../../../src/node115-base/src/curl.rs"]', 'pub mod curl;', '#[path = "../../../src/node115-base/src/sleep_retry.rs"]', 'pub mod sleep_retry;']

def base_rs_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_BASE_RS_EXACT else 'base.rs'


def verify(im,directory):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if backend_rs_exact_mismatch(open(_exact_dir / 'backend.rs').read().splitlines()):
        raise AssertionError('backend.rs exact mismatch')
    if base_rs_exact_mismatch(open(_exact_dir / 'base.rs').read().splitlines()):
        raise AssertionError('base.rs exact mismatch')
    index,symbols = owned['release']['inputs'](directory)
    names = {}
    for a,size in [(0x15354f0,1079),(0x1535930,1053)]:
        names[a], = [n for n,(obj,sec) in index.items() if '4curl16Request' in n and
                     '7prepare17' in n and len(obj.data[sec])==size]
    refs = im.relative()
    callers = incoming(im)
    secs = sections(im.blob)
    frames = {f['start']:f for f in eh_frame_records(im.blob,secs)[1]
              if f['start'] in OPERANDS or f['start'] in ALTERNATE.values()}
    rows,raw = [],bytearray()
    for primary,method,dep in [
            (0x15354f0,'curl prepare four-state body',None),
            (0x1535930,'curl prepare unit body',None),
            (0x15393c0,'curl optional cleanup',None),
            (0x14cca90,'anyhow format error conversion','vendored-crates'),
            (0x14cc3a0,'anyhow format error allocation','vendored-crates'),
            (0x1531e10,'String display','rust-alloc'),
            (0x15ebba0,'str reference display','rust-core'),
            (0x1538360,'String drop','rust-alloc'),
            (0x150bab0,'String write_fmt','rust-core')]:
        name = names[primary]
        obj,sec = index[name]
        body = obj.data[sec]
        masks = fields(obj,sec)
        for a in (primary,ALTERNATE[primary]):
            end = im.exact_fde(a)[1]
            linked = read(im,a,end-a)
            metrics = compare(body,linked,masks)
            require(metrics['relocation_qualified'],hex(a))
            bindings = []
            for mask,(pos,k,d,label),(off,dest) in zip(masks,obj.operands(sec),OPERANDS[primary],strict=True):
                addr = dest if a==primary else ALTERNATE.get(dest,dest)
                require((pos,d)==(off,-4) and destination(a,linked,mask)==addr,'operand '+hex(a))
                bindings.append(dict(offset=pos,**binding(im,refs,obj,symbols,label,addr,dest,k,names)))
                bad = bytearray(linked)
                bad[pos] ^= 1
                require(destination(a,bad,mask)!=addr,'redirect')
            controls = [0]
            if primary in (0x15354f0,0x1535930):
                controls.extend([39,73,86,90,100,247 if primary==0x15354f0 else 233])
            for pos in controls:
                bad = bytearray(linked)
                bad[pos] ^= 1
                require(not compare(body,bad,masks)['relocation_qualified'],'mutation')
            frame = frames[a]
            key = '.gcc_except_table.'+name
            unwind = None
            if frame['lsda']:
                table = obj.data[key]
                require(table and not list(obj.operands(key)) and
                        read(im,frame['lsda'],len(table))==table,'unwind '+hex(a))
                regions = [[e['start']-a,e['end']-a,e['landing'] and e['landing']-a,e['action']]
                           for e in parse_lsda(im.blob,secs,frame)]
                unwind = dict(address=frame['lsda'],table=table.hex(),regions=regions)
            else:
                require(key not in obj.data,'unexpected table')
            rows.append(dict(start=a,end=end,method=method,dependency=dep,symbol=name,
                             target_body_sha256=digest(linked),source_body_sha256=digest(body),
                             source_offset=len(raw),comparison=metrics,relocations=masks,
                             bindings=bindings,controls=controls,unwind=unwind))
            raw.extend(body)
    print(summarize([row['comparison'] for row in rows]))
    print(len(callers),'direct edges,',sum(len(r['bindings']) for r in rows),'redirects,',
          sum(len(r['controls']) for r in rows),'mutations,',
          sum(len(r['unwind']['table'])//2 for r in rows if r['unwind']),'unwind bytes')
    return dict(target_sha256=SHA256,records=rows,callers=callers),raw


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory',type=Path)
    parser.add_argument('--save',action='store_true')
    args = parser.parse_args()
    doc,code = verify(load_image(),args.directory)
    for filename,content in [('records.json',json.dumps(doc,indent=2)+'\n'),('rebuilt.hex',code.hex()+'\n')]:
        path = HERE/filename
        if args.save:
            path.write_text(content)
        else:
            require(path.read_text() == content,f'changed {filename}')

"""RE-005 #3912. Follow the integer adapter through the Expected vtable."""
from pathlib import Path
import json
import struct
import sys

HERE = Path(__file__).resolve().parent
from aqav2 import (capture, compare, definition, demangle, encode, exports, inspect_body,
                   locate, require, rust, uw, unwind)

TOKEN, INTEGER = 0x2120430, 0x1fefb90
VT, METHOD, LITERAL = 0x642b078, 0x26a1c00, 0x94518f
ERROR = 0x18be120
DROP = 0x21d8eb0
INVALID = 0x21df0a0


def anchor(im):
    for caller, offsets, dest in [(0x2159540, [960, 1869], TOKEN), (TOKEN, [88, 119, 150], INTEGER)]:
        for t in offsets:
            require(im.at(caller+t-1, 1) == b'\xe8' and im.operand(caller,t) == dest, 'call')
        print('caller', hex(caller), offsets, hex(dest))
    require(im.pointers[VT+24] == METHOD and im.operand(METHOD,14) == LITERAL
            and im.at(LITERAL,5) == b'usize', 'expected scalar')
    h = INTEGER
    code = im.body(h)
    require(code[7:21].hex() == '0fb606ffc883f8070f87a4010000', 'tag bound')
    table = im.operand(h,24)
    offsets = [table+x-h for x in struct.unpack('<8i', im.at(table,32))]
    require(offsets == [37,292,161,169,46,298,409,178], 'tag order')
    print('switch', hex(table), offsets)
    print('Expected', hex(VT), hex(METHOD), im.body(METHOD).hex(), hex(LITERAL), im.at(LITERAL,5))
    return offsets


def scalar(q,j,idx,ty,im):
    # Follow the actual object vtable relocation. The width of the integer
    # (and even the name deserialize_u64) does not identify this visitor.
    require(q.section(j) == im.at(VT,32) == struct.pack('<4Q',0,0,1,0), 'vtable header')
    (t,(k,s,a)), = q.relocations(j).items()
    require((t,k,a) == (24,1,0), 'vtable slot')
    obj,i,v,n = definition(q,s,idx)
    names, = [names for names,l,w,z in obj.functions() if (l,w,z) == (i,v,n)]
    fmt, = [demangle(name) for name in names if 'Expected' in name and 'PrimitiveVisitor' in name]
    require('<<'+ty+' as ' in fmt, 'visitor symbol')
    (t,(k,s,a)), = obj.relocations(i).items()
    require((v,n,t,k,a) == (0,25,14,2,-4), 'method operand')
    _,_,sec,pos,_ = obj.syms[s]
    d,l,w,z = (obj,sec,pos,obj.syms[s][4]) if sec else definition(obj,s,idx)
    label = d.section(l)[w:w+z if z else None]
    code = obj.section(i)
    require(label == ty.encode() and code[18:23] == b'\xba'+len(label).to_bytes(4,'little'), 'label length')
    ok = (code[:14] == im.body(METHOD)[:14] and code[18:] == im.body(METHOD)[18:]
          and im.at(im.operand(METHOD,14),len(label)) == label)
    print('slot', fmt, code.hex(), label, 'matches', ok)
    require(ok == (ty == 'usize'), 'visitor control')


def check_table(ob,i,s,a,offsets):
    _,_,section,pos,_ = ob.syms[s]
    entries = ob.relocations(section)
    base = pos+a+4
    require(base == 0 and len(ob.section(section)) == 4*len(offsets) and
            sorted(entries) == list(range(0,4*len(offsets),4)), 'table extent')
    source = []
    for t,(k,s,add) in sorted(entries.items()):
        _,_,sec,w,_ = ob.syms[s]
        require(k == 2 and sec == i, 'local switch')
        source.append(w+add-t)
    require(source == offsets and source[:-1]+[source[-1]^1] != offsets, 'switch control')


def family(root,im,node):
    fn, report = capture(root, 'rmp', im, node)
    doc = json.loads((HERE/'comparison.json').read_bytes())
    rows, _ = rust.records(im, {0x2159540:(fn, 'literals')}, b'')
    stored = rust.unpack(doc)[1]
    for key in rust.SOURCE:
        if key != 'source_offset':
            require(encode(rows[0][key]) == encode(stored[key]), 'parent '+key)
    prior = doc['reports']['rmp']
    require(encode(report['edges']) == encode(prior['edges']), 'parent edges')
    for h,row in report['bodies'].items():
        if h == TOKEN:
            require((row['size'],row['raw'],row['fixed']) == (423,391,391), 'token extent')
            print('adapter',row)
        elif h == 0x21defe0:
            old = prior['bodies'][str(h)]
            require(old['padding'] == 4 and 'padding' not in row and
                    all(row[k] == old[k] for k in row if k != 'placed_fde'), 'map end')
            print('map end', row)
        else:
            require(row == prior['bodies'][str(h)], 'prior body '+hex(h))
    objects,u,i,_ = locate(root,'rmp')
    ob = objects[u]
    objects.extend(uw.Object(p.read_bytes()) for p in (root/'rmp'/rust.TRIPLE/'release/deps').glob('family_b_bin-*.serde_core-*.rcgu.o.rcgu.o'))
    idx = exports(objects)
    (q,j,v,n), = {definition(ob,ob.relocations(i)[t][1],idx) for t in (960,1869)}
    require(inspect_body(q,j,v,n,TOKEN,im,node) == report['bodies'][TOKEN], 'adapter binding')
    callers = set()
    for t,(k,s,a) in sorted(q.relocations(j).items()):
        dest = im.operand(TOKEN,t)
        name = demangle(q.symbol(s))
        if t in (88,119,150):
            require(k == 4 and dest == INTEGER and 'deserialize_u64::<<usize as ' in name, 'integer')
            callers.add(definition(q,s,idx))
        elif t == 419:
            require((k,dest,name) == (4,0x63f0a50,'_Unwind_Resume'), 'resume')
        else:
            require((k,dest,name) == (9,0x64df4a0,'_rjem_sdallocx'), 'free')
        require(a == -4, 'adapter fixup')
        print('adapter field', t, k, hex(dest), name)
    (ob,i,v,n), = callers
    require(n == 595 and v == 0, 'integer extent')
    choices = {}
    for obj in objects:
        for names,sec,v,n in obj.functions():
            if n != 595 or v:
                continue
            for name in names:
                if 'ContentDeserializer' not in name or 'deserialize_u64' not in name:
                    continue
                sym = demangle(name)
                for ty in ('usize','u64'):
                    if 'deserialize_u64::<<'+ty+' as ' in sym:
                        require(ty not in choices, 'duplicate visitor')
                        choices[ty] = (obj,sec)
    require(choices['usize'] == (ob,i) and choices['u64'] != (ob,i), 'visitor selection')
    alt,l = choices['u64']
    require(ob.body(i,0,595) == alt.body(l,0,595), 'same code and relocation widths')
    return choices,idx


def invalid_path(direct,idx,im,node):
    ob,i,_,_ = direct[INVALID]
    # Incoming Expected pair in rdx/rcx, preserved across content_unexpected,
    # then referenced by the second argument slot of the format descriptor.
    for t, raw in [(13,'4989ce4989d7'), (38,'4c897c24084c89742410'),
                   (65,'488d4424084889442428'), (82,'4889442430')]:
        require(im.at(INVALID+t,len(raw)//2).hex() == raw, 'Expected argument')
    addrs = {34:0x21dee30, 56:0x64dfed0, 78:0x2d49fb0, 90:0x44f07a, 103:ERROR,
             111:DROP, 136:DROP, 144:0x63f0a50, 150:0x64df4c0}
    rel = ob.relocations(i)
    require(rel.keys() == addrs.keys(), 'invalid_type operands')
    for t,(k,s,a) in sorted(rel.items()):
        dest = im.operand(INVALID,t)
        require(dest == addrs[t] and a == -4, 'invalid_type address')
        print('invalid_type',t,k,a,hex(dest))
        if dest in direct:
            require(k == 4 and definition(ob,s,idx) == direct[dest], 'shared error or drop')
        elif t == 90:
            _,_,sec,v,n = ob.syms[s]
            q,j,w,z = (ob,sec,v,n) if sec else definition(ob,s,idx)
            raw = q.section(j)[w:w+z if z else None]
            require(k == 2 and len(raw) == 30 and raw == im.at(dest,30), 'invalid_type descriptor')
            print('format',raw)
        elif t == 34:
            require(k == 4 and demangle(ob.symbol(s)).endswith('::content_unexpected'), 'unexpected')
            key = definition(ob,s,idx)
            print(hex(dest),inspect_body(*key,dest,im,node))
            q,j,_,_ = key
            (t2,(kind,sym,add)), = q.relocations(j).items()
            table = im.operand(dest,t2)
            require((t2,kind,add,table) == (6,2,-4,0x5e504c), 'unexpected table')
            offsets = [table+x-dest for x in struct.unpack('<22i', im.at(table,88))]
            require(all(0 <= x < len(im.body(dest)) for x in offsets), 'unexpected extent')
            check_table(q,j,sym,add,offsets)
            print('unexpected switch',hex(table),offsets)
        else:
            check_external(ob,s,idx,k,dest,im)


def check_external(ob,s,idx,k,dest,im):
    external = {
        0x64dfed0: (9, '<serde_core::de::Unexpected as core::fmt::Display>::fmt', 0x5c4f380),
        0x2d49fb0: (2, '<&dyn serde_core::de::Expected as core::fmt::Display>::fmt', None),
        0x63f0a50: (4, '_Unwind_Resume', None),
        0x64df4c0: (9, 'core::panicking::panic_in_cleanup', 0x1680cab),
    }
    kind, expected, address = external[dest]
    require(k == kind and demangle(ob.symbol(s)) == expected, 'external binding')
    if k == 9:
        require(im.pointers[dest] == address, 'GOT slot')
    elif k == 2:
        require(definition(ob,s,idx)[3] == len(im.body(dest)) == 16, 'Expected display')


def check(ob,i,idx,ty,im,node,offsets):
    h = INTEGER
    print(ty, hex(h), inspect_body(ob,i,0,595,h,im,node))
    if ty == 'usize':
        print('object code', ob.section(i).hex())
    r = ob.relocations(i)
    tables = set()
    direct = {}
    seen = {}
    fields = []
    for t,(k,s,a) in sorted(r.items()):
        dest = im.operand(h,t)
        _,_,j,v,n = ob.syms[s]
        seen.setdefault(dest, []).append(t)
        fields.append(dict(offset=t, kind=k, addend=a, width=4))
        if ty == 'usize':
            print('operand', t, k, a, hex(dest))
        require(a == -4, 'operand addend')
        if t == 24:
            require(k == 2, 'switch')
            check_table(ob,i,s,a,offsets)
        elif dest == VT:
            require(k == 2 and v == 0 and j, 'vtable')
            tables.add((j,t))
        elif dest == 0x446a6b:
            q,l,w,z = (ob,j,v,n) if j else definition(ob,s,idx)
            raw = q.section(l)[w:w+z if z else None]
            require(k == 2 and len(raw) == 31 and im.at(dest,len(raw)) == raw, 'format')
        elif dest in (DROP, ERROR, INVALID):
            key = definition(ob,s,idx)
            require(k == 4 and direct.setdefault(dest,key) == key, 'direct callee')
        else:
            check_external(ob,s,idx,k,dest,im)
    require(seen == {
        0x5db91c: [24], VT: [86,217,334,444,492], 0x64dfed0: [108,239,356,514],
        0x2d49fb0: [130,261,378,536], 0x446a6b: [142,273,390,548], ERROR: [152,283,400,558],
        DROP: [429,577], INVALID: [454], 0x63f0a50: [585], 0x64df4c0: [591],
    }, 'all 27 fields')
    for t in (7, 589):
        require(not compare(unwind.flip(ob.section(i), t), im.body(h), fields)['relocation_qualified'],
                'fixed byte corruption')
    j, = {j for j,_ in tables}
    require(sorted(t for _,t in tables) == [86,217,334,444,492], 'vtable references')
    scalar(ob,j,idx,ty,im)
    return direct


def json_path(root,im,node):
    # In JSON, the equivalent integer operation sits inside Token's own
    # newtype visitor. Resolve by caller, then check the shared vtable.
    h, adapter, reader, invalid = 0x214fe50, 0x2120f20, 0x1fefa20, 0x21df140
    fn,report = capture(root,'json',im,node)
    doc = json.loads((HERE/'comparison.json').read_bytes())
    require(encode(report) == encode(doc['reports']['json']), 'JSON build drift')
    rows,_ = rust.records(im,{h:(fn,'literals')},b'')
    stored = rust.unpack(doc)[0]
    require(all(encode(rows[0][k]) == encode(stored[k]) for k in rust.SOURCE), 'JSON parent')
    objects,u,i,_ = locate(root,'json')
    parent = objects[u]
    deps = root/'json'/rust.TRIPLE/'release/deps'
    objects.extend(uw.Object(p.read_bytes()) for p in deps.glob('family_b_bin-*.serde_core-*.rcgu.o.rcgu.o'))
    idx = exports(objects)
    (q,j,v,n), = {definition(parent,parent.relocations(i)[t][1],idx) for t in (964,1795)}
    require(inspect_body(q,j,v,n,adapter,im,node) == report['bodies'][adapter], 'JSON adapter')
    print('JSON adapter',hex(adapter), report['bodies'][adapter])
    readers = set()
    for t,(k,s,a) in sorted(q.relocations(j).items()):
        dest = im.operand(adapter,t)
        name = demangle(q.symbol(s))
        require(a == -4, 'JSON adapter addend')
        if t in (74,103,113):
            require(k == 4 and dest == reader and 'votes::Token' in name
                    and 'visit_newtype_struct' in name, 'JSON Token')
            readers.add(definition(q,s,idx))
        elif t == 204:
            check_external(q,s,idx,k,dest,im)
        else:
            require((k,dest,name) == (9,0x64df4a0,'_rjem_sdallocx'), 'JSON free')
        print('JSON field', t, k, hex(dest), name)
    key, = readers
    print('JSON visitor',hex(reader),inspect_body(*key,reader,im,node))
    ob,i,_,_ = key
    print('object code',ob.section(i).hex())
    methods, direct = set(), {}
    for addr,x,y in [(reader,ob,i),(invalid,None,None)]:
        if addr == invalid:
            x,y,_,_ = direct[addr]
        sites = {}
        for t,(k,s,a) in sorted(x.relocations(y).items()):
            dest = im.operand(addr,t)
            print('JSON operand',hex(addr),t,k,a,hex(dest))
            sites.setdefault(dest,[]).append(t)
            require(a == -4,'JSON addend')
            if dest == VT:
                _,_,sec,v,_ = x.syms[s]
                require(k == 2 and sec and v == 0, 'JSON vtable')
                methods.add((x,sec))
            elif dest == 0x5db8fc:
                offsets = [dest+b-addr for b in struct.unpack('<8i', im.at(dest,32))]
                require(k == 2 and offsets == [39,164,103,108,48,170,218,114], 'JSON switch')
                check_table(x,y,s,a,offsets)
                print('JSON switch',offsets)
            elif dest in (DROP,invalid,0x21dee30):
                callee = definition(x,s,idx)
                require(k == 4 and direct.setdefault(dest,callee) == callee,'JSON direct')
            elif dest in (0x64e0910,0x64e0900):
                name, target = {0x64e0910:('invalid_value',0x5c54c30),0x64e0900:('invalid_type',0x5c54bd0)}[dest]
                require(k == 9 and im.pointers[dest] == target and demangle(x.symbol(s)) ==
                        '<serde_json::error::Error as serde_core::de::Error>::'+name, 'JSON error')
            else:
                check_external(x,s,idx,k,dest,im)
        if addr == reader:
            require(sites == {0x5db8fc:[26], VT:[78,139,196,254,295], 0x64e0910:[94,155,212,311],
                              DROP:[231,336], invalid:[264], 0x63f0a50:[344], 0x64df4c0:[350]}, 'JSON visitor fields')
        else:
            require(sites == {0x21dee30:[30], 0x64e0900:[45], DROP:[56,82],
                              0x63f0a50:[90], 0x64df4c0:[96]}, 'JSON invalid fields')
    method, = methods
    scalar(*method,idx,'usize',im)
    for dest,callee in direct.items():
        print('JSON callee',hex(dest),inspect_body(*callee,dest,im,node))


if __name__ == '__main__':
    im = rust.Image(rust.NODE.read_bytes())
    node = uw.Image(im.data,uw.TARGET_NAMES)
    print('RE-005 #3912 node #115',rust.SHA)
    offsets = anchor(im)
    root, json_root = sys.argv[1:]
    choices,idx = family(Path(root), im, node)
    direct = check(*choices['usize'],idx,'usize',im,node,offsets)
    control = check(*choices['u64'],idx,'u64',im,node,offsets)
    require(direct == control, 'shared definitions')
    for dest,key in direct.items():
        print('callee',hex(dest),inspect_body(*key,dest,im,node))
    invalid_path(direct,idx,im,node)
    json_path(Path(json_root),im,node)

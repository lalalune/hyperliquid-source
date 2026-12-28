"""RE-010 #3920. Test one House layout and the same L1Error definition for both operations."""
import args
from args import HERE, Path, display, e, require, digest, subprocess, sys
from tree import literal
import importlib.util

GUARD = HERE.parent/'RE-010-dex-approval-guard'
spec = importlib.util.spec_from_file_location('admission',GUARD/'census.py')
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)


def compose(out):
    src = (out/'caps.rs').read_text(encoding="utf-8")
    src = src[:src.index('mod allocator')] + src[src.index('#[repr(C)]'):]
    src = src[:src.index('fn main()')] + src[src.index("fn take<"):src.index('// Synthetic storage')]
    src = src.replace('kind: u64,','kind: i64,').replace('rest: [u8; 0x120],','''gap: [u8; 0x88],
    entries: Option<Entries>,
    rest: [u8; 0x78],''').replace('tail: [u8; 0x68],','tail: std::cell::Cell<[u8; 0x68]>,')
    guard = (GUARD/'guard.rs').read_text(encoding="utf-8")
    guard = guard[guard.index('use std::collections'):guard.index('#[cfg(test)]')]
    guard = guard[:guard.index('#[repr(C)]')] + guard[guard.index('#[inline(never)]'):]
    guard = guard.replace('houses.get(pdi).ok_or(L1Error::UnknownPdi).unwrap()',
                          'clearinghouses::get(houses,pdi)')
    guard = guard.replace('::Missing','::E413').replace('::Restricted','::E288')
    src += 'use support::L1Error;\n'+guard+'''
const _: () = {
    assert!(size_of::<House>() == 0x510);
    assert!(std::mem::offset_of!(House, entries) == 0x408);
    assert!(std::mem::offset_of!(House, schema) == 0x4a0);
    assert!(std::mem::offset_of!(Schema, caps) == 0x30);
};
'''
    rel = 'l1/src/dex_registry/clearinghouses.rs'
    getter = (HERE.parent/'RE-007-i3920-dex-registry-approval'/rel).read_text(encoding="utf-8")
    getter = getter.replace('use support::Failure;', 'use support::L1Error as Failure;')
    getter = getter.replace('let v = houses.get(i);','let v = houses.get(i); use Failure::UnknownPdi;')
    getter = getter.replace('    v.ok_or(Failure::NoDex)', '        v.ok_or(UnknownPdi)')
    getter += """#[inline(always)]
pub fn lookup(houses: &mut [House], i: usize) -> &mut House {
    use Failure::UnknownPdi;
    if let Some(h) = houses.get_mut(i) { drop(UnknownPdi); return h; }
                Err(UnknownPdi).unwrap()
}
"""
    require(getter.splitlines()[16].index('unwrap')==32, 'mutable lookup column')
    (out/rel).write_text(getter, encoding="utf-8")
    (out/'guard.rs').write_text(src, encoding="utf-8")
    return digest(src.encode()),digest(getter.encode())


def measure(out, deps, node, frames, relative, linked):
    sources = compose(out)
    flags = ['rustc','+1.95.0','--edition=2024','-Awarnings',
             *[x for x in g.FLAGS if not x.startswith('-Ccodegen-units')]]
    for dep in deps:
        flags += ['-L','dependency='+str(dep)]
    flags += ['--extern','support=libsupport-cap.rlib','guard.rs']
    results = []
    for n in (3,1):
        unit = out/str(n)
        unit.mkdir()
        subprocess.run(flags+[f'-Ccodegen-units={n}','--out-dir',str(unit)],cwd=out,check=True)
        functions = {}
        for path in unit.glob('*.o'):
            obj = e.ELFFile(e.io.BytesIO(path.read_bytes()))
            for sym in obj.get_section_by_name('.symtab').iter_symbols():
                if sym['st_info']['type']=='STT_FUNC' and sym['st_size']:
                    sec = obj.get_section(sym['st_shndx'])
                    require(sym['st_value']==0 and sym['st_size']==sec.data_size,'extent')
                    functions[sym.name] = (obj,sec)
        keys = ('5guard5guard','5guard5apply','support..L1Error$GT$','11search_tree','5guard4find')
        sizes = []
        for part in keys:
            sizes.append(sorted(t.data_size for name,(_,t) in functions.items() if part in name))
        print(n,'CGUs',sizes)
        name, = [k for k in functions if keys[0] in k]
        obj,sec = functions[name]
        body = sec.data()
        def qualify(selected):
            records = {}
            for va,fn in selected:
                o,t = functions[fn]
                raw = e.read(node,va,frames[va]['end']-va,'.text')
                placed = bytearray(t.data())
                fields = []
                for off,k,a,label,_ in e.relas(o,t):
                    fragment,kind,dst = g.PINS[off] if va==g.START else ('memcmp',9,0x64dfb50)
                    if va==g.START and off in (0x3e,0x19f):
                        fragment = keys[2]
                    require(fragment in label and (k,a)==(kind,-4) and placed[off:off+4]==bytes(4),
                            'wrong call')
                    e.struct.pack_into('<i',placed,off,dst-va-off-4)
                    fields.append(dict(offset=off,kind=k,width=4,addend=a,symbol=label,destination=dst))
                if va!=g.START:
                    require(len(fields)==(1 if va==g.TREE else 5) and all(
                        r['symbol']=='memcmp' for r in fields), 'memcmp count')
                comp = e.bp.compare(t.data(),raw,fields)
                require(placed==raw and comp['relocation_qualified'],'placement')
                require(not e.bp.compare(t.data(),raw,fields[1:])['relocation_qualified'],'missing field')
                require(not e.bp.compare(t.data(),bytes([raw[0]^1])+raw[1:],fields)['relocation_qualified'],
                        'opcode')
                records[hex(va)] = dict(symbol=fn,frame=frames[va],fields=fields,body=t.data().hex(),
                                        target=digest(raw),raw_equal=comp['raw_equal_bytes'],
                                        unwind=e.unwind(node,frames[va],fn,o,t))
                print(hex(va),comp['raw_equal_bytes'],len(raw),len(fields))
            return records

        if n==3:
            require(len(body)==460, 'guard negative')
            # Follow the mismatched caller's actual relocations. These offsets
            # are in this object only. No aligned comparison of the guard.
            refs = {r[0]:r for r in e.relas(obj,sec)}
            tree,find = refs[0xc0],refs[0xf6]
            require(tree[1:3]==find[1:3]==(4,-4) and '11search_tree' in tree[3]
                    and '5guard4find' in find[3], 'search edges')
            o,stub = functions[find[3]]
            jump, = e.relas(o,stub)
            require(stub.data()==b'\xe9'+bytes(4) and jump[:3]==(1,4,-4) and
                    '16binary_search_by' in jump[3], 'deque trampoline')
            records = qualify(((g.TREE,tree[3]),(g.FIND,jump[3])))
            results.append(dict(sizes=sizes,body=body.hex(),records=records,
                                edges=[r[:4] for r in (tree,find,jump)],stub=stub.data().hex()))
            continue
        require(body==(GUARD/'bodies.bin').read_bytes(), 'guard')
        edges = {r[0]:r for r in e.relas(obj,sec)}
        require(list(edges)==list(g.PINS),'fields')
        drop,debug = e.relas(obj,edges[0x179][4])
        require(drop[:3]==(0,1,0) and drop[3]==edges[0x3e][3]==edges[0x19f][3]
                and keys[2] in drop[3] and debug[:3]==(24,1,0)
                and 'support..L1Error$u20$as$u20$core..fmt..Debug' in debug[3], 'error slots')
        (dbg_obj,dbg_sec), = linked[debug[3]]
        prior = e.json.loads((HERE/'error.json').read_text(encoding="utf-8"))['matches']['0x46ef6d0']
        require(dbg_sec.data().hex()==prior['body'],'Debug definition')
        require(edges[0x179][4].data()==e.read(node,0x648c5f8,32,'.data.rel.ro')
                and all(relative[a]==v for a,v in g.LINKS.items()),'vtable and RELATIVE')
        loc = literal(obj,edges[0x180][4],node,0x648b990,relative)
        require(loc[1:3]==[11,29], 'getter Location')
        require(edges[0x172][4].data()==e.read(node,0x7d3212,43,'.rodata'),'message')
        records = qualify(((g.START,name),(g.FIND,edges[0xe9][3])))
        require(records[hex(g.FIND)]['body']==results[0]['records'][hex(g.FIND)]['body'],
                'same deque body')
        failed = {}
        for va,fn in ((g.TREE,edges[0xbf][3]),(0x44e0810,drop[3])):
            _,t = functions[fn.removeprefix('.text.')]
            size = frames[va]['end']-va
            require(t.data_size!=size,'unexpected equal length')
            failed[hex(va)] = [size,t.data().hex()]
            print(hex(va),t.data_size,'vs',size)
        results.append(dict(sizes=sizes,records=records,location=loc,debug=debug[3],failed=failed))
    return dict(sources=sources,builds=results)


if __name__=='__main__':
    data = e.BINARY_PATH.read_bytes()
    require(digest(data)==e.EXPECTED_BINARY_SHA256,'#115')
    print(digest(data))
    node = e.ELFFile(e.io.BytesIO(data))
    frames = {f['start']:f for f in e.eh_frame_records(data)[1]}
    g.inspect_target(node,frames)
    relative = {o:a for o,t,a in e.struct.iter_unpack('<QQq',node.get_section_by_name('.rela.dyn').data()) if t==8}
    cache = Path(sys.argv[1]).resolve()
    deps = (e.dependencies(cache),args.chrono_deps(cache),args.primitive_deps(cache))
    prior = e.json.loads((HERE/'args.json').read_text(encoding="utf-8"))
    builds = []
    for _ in range(2):
        with e.tempfile.TemporaryDirectory(dir=cache) as directory:
            out = Path(directory)
            funcs,inputs = e.build(out,deps[0],True,args.source(display.model(True),True),*deps[1:],16)
            require(inputs==prior['inputs'],'argument source')
            builds.append(measure(out,deps,node,frames,relative,funcs))
    require(builds[0]==builds[1],'repeat')
    text = e.json.dumps(dict(node115=digest(data),inputs=inputs,**builds[0]),sort_keys=True)+'\n'
    path = HERE/'shared.json'
    if sys.argv[2:]==['--write']:
        path.write_text(text, encoding="utf-8")
    require(text==path.read_text(encoding="utf-8"),'replay')
    print('PASS shared layout')

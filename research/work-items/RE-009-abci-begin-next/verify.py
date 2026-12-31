"""RE-009 #3923. Advance both TWAP request iterators on both ABCI begin-block routes."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    'lists', 'research/work-items/RE-009-abci-row-lists/verify.py')
lists = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lists)
from dispatch import Target, compare, require, sha
import unwind_compare_115 as unwind

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
base, fold, prior = lists.base, lists.fold, lists.prior
SHORT, WIDE = 0x5acf840, 0x5ace710
ERROR, EVENT, RESUME = 0x42320d0, 0x5b0d0d0, 0x63f0a50
FREE, PANIC, UNWRAP = 0x64df4a0, 0x64df4c0, 0x64df6a0
GOT = {FREE:(0x635de30,'_rjem_sdallocx'), PANIC:(0x1680cab,'panic_in_cleanup'),
       UNWRAP:(0x1680c30,'unwrap_failed')}
TEXT, VTABLE, LOC = 0x7c95fa, 0x6484140, 0x6483e20
SYMBOL = {0x5a16040:'gather_rows',0x5a15290:'gather_rows',0x593a7a0:'publish_all',
          0x593b2f0:'publish_all',RESUME:'_Unwind_Resume',ERROR:'run..Error',EVENT:'run..Event'}
EXPECTED = {a:[FREE,ERROR,g,p,FREE,FREE,ERROR,g,p] + [TEXT,VTABLE,LOC,UNWRAP]*2 +
            [ERROR,PANIC,ERROR,PANIC,FREE,RESUME,EVENT,RESUME,PANIC]
            for a,g,p in [(SHORT,0x5a16040,0x593a7a0),(WIDE,0x5a15290,0x593b2f0)]}


def routes(t):
    rows = []
    for a, pc, target in [
        (0x5a04e40,0x5a04fe9,0x5483850), (0x5483850,0x5483a78,0x54b66b0),
        (0x54b66b0,0x54bb75f,0x5b8ec40), (0x5a06600,0x5a067ad,0x5483f50),
        (0x5483f50,0x5484194,0x54a9c70), (0x54a9c70,0x54aeeef,0x5b95470),
        (0x5b8ec40,0x5b8ec5f,SHORT), (0x5b8ec40,0x5b8ef0d,SHORT),
        (0x5b95470,0x5b9548f,WIDE), (0x5b95470,0x5b9573d,WIDE),
        (0x5acf840,0x5acf975,0x5a16040), (0x5acf840,0x5acf999,0x593a7a0),
        (0x5ace710,0x5ace845,0x5a15290), (0x5ace710,0x5ace869,0x593b2f0),
    ]:
        ins, va = base.edges(t,a)[pc-a+1]
        require(ins.address == pc and va == target and ins.mnemonic == 'call', 'caller')
        rows.append(dict(start=hex(a), end=hex(t.fdes[a]['end']), call=hex(pc),
                         raw=ins.bytes.hex(), target=hex(va)))
        print(hex(pc), 'calls', hex(va))
    return rows


def measure(t, image, a, unit, fs):
    code, fields = unit[2:]
    native = t.body(a)
    require(len(native) == len(code), (hex(a),len(code)))
    relocs = prior.rows(fields)
    result = compare(code, native, relocs)
    require(result['relocation_qualified'], (hex(a), result))
    edges = base.edges(t,a)
    require(sorted(edges) == [r[0] for r in fields], 'field coverage')
    require([edges[p][1] for p in sorted(edges)] == EXPECTED[a], 'destinations')
    placed, links = bytearray(code), []
    for p,k,add,ref,*_ in fields:
        ins, va = edges[p]
        require(add == -4 and code[p:p+4] == bytes(4), 'RELA')
        row = dict(offset=p, site=hex(ins.address), target=hex(va), raw=ins.bytes.hex(),
                   symbol=base.parallel.stable(ref))
        if va in (TEXT,VTABLE,LOC):
            require(k == 2 and ins.mnemonic == 'lea',row)
            row['object'] = {TEXT:'message',VTABLE:'error_debug',LOC:'location'}[va]
        elif va in GOT:
            dest, token = GOT[va]
            require(k == 9 and token in ref and t.relative[va] == dest, row)
            row['destination'] = hex(dest)
        else:
            require(k == 4 and SYMBOL[va] in ref and ins.mnemonic in ('call','jmp','jne'), row)
            if va == RESUME:
                require(prior.imports(t)[va] == ref, 'import')
            else:
                child = fs[ref.removeprefix('.text.')]
                row.update(source_length=len(child[2]), target_length=len(t.body(va)),
                           qualifies=prior.qualifies(child[2],t.body(va),child[3]))
                require(not row['qualifies'], row)
        links.append(row)
        struct.pack_into('<i', placed, p, va-a-p-4)
    require(placed == native, 'placement')
    src, dst = base.frame(unit), image.frame(a)
    require((src['personality'],dst['personality']) in
            [(None,None),('rust_eh_personality','0x5cad7b0')], 'personality')
    status = unwind.cause(dict(src,personality=dst['personality']),dst)
    require(status == 'equal' and src['cfa'] == dst['cfa'] and src['lsda'] == dst['lsda'], (hex(a),status))
    mask = {p+i for p in edges for i in range(4)}
    for pos in range(len(native)):
        changed = bytearray(native)
        changed[pos] ^= 1
        require(compare(code,changed,relocs)['relocation_qualified'] == (pos in mask)
                and changed != placed, 'mutation')
    swaps = []
    for p,(_,dest) in edges.items():
        for group in [(0x5a16040,0x5a15290),(0x593a7a0,0x593b2f0)]:
            if dest not in group:
                continue
            other = group[1-group.index(dest)]
            bad = bytearray(native)
            struct.pack_into('<i',bad,p,other-a-p-4)
            require(compare(code,bad,relocs)['relocation_qualified'] and bad != placed,'swapped path')
            swaps.append([p,hex(other)])
    hits = [hex(x) for x,f in t.fdes.items() if f['end']-x == len(code)
            and prior.qualifies(code,t.body(x),fields)]
    return dict(start=a, end=a+len(code), fde=t.fdes[a], symbol=base.parallel.stable(unit[1]),
                source_body_sha256=sha(code), target_body_sha256=sha(native), comparison=result,
                relocations=relocs, bindings=links, source_frame=src, target_frame=dst,
                unwind=status, swaps=swaps, hits=hits)


def object_data(dst,name):
    from elftools.elf.elffile import ELFFile
    from elftools.elf.relocation import RelocationSection
    matches = []
    for path in sorted(dst.glob('run.*.o')):
        with path.open('rb') as stream:
            elf = ELFFile(stream)
            for sym in elf.get_section_by_name('.symtab').get_symbol_by_name(name) or []:
                section = sym['st_shndx']
                if section == 'SHN_UNDEF':
                    continue
                require(sym['st_value'] == 0, 'object offset')
                raw = elf.get_section(section).data()
                require(len(raw) == sym['st_size'], 'object size')
                refs = {}
                for sec in elf.iter_sections():
                    if not isinstance(sec,RelocationSection) or sec['sh_info'] != section:
                        continue
                    for rel in sec.iter_relocations():
                        require(rel['r_info_type'] == 1 and rel['r_addend'] == 0, 'data RELA')
                        refs[rel['r_offset']] = elf.get_section(sec['sh_link']).get_symbol(rel['r_info_sym']).name
                matches.append((raw,refs))
    obj, = matches
    return obj


def data(t,dst,u,fs):
    refs = {p:s for p,_,_,s,*_ in u[3]}
    for p in (0x432,0x439,0x440):
        require(refs[p] == refs[p+0x2e], 'shared panic data')
    text,links = object_data(dst,refs[0x432])
    require(text == t.read(TEXT,43) == b'called `Result::unwrap()` on an `Err` value' and not links,'message')
    table,links = object_data(dst,refs[0x439])
    require(table == t.read(VTABLE,32) == struct.pack('<4Q',0,112,16,0),'table')
    require(set(links) == {0,24} and links[0] == refs[0xc4] and 'fmt..Debug' in links[24], 'vtable refs')
    require((t.relative[VTABLE],t.relative[VTABLE+24]) == (ERROR,0x46ef6d0),'vtable target')
    children = []
    for off,symbol in links.items():
        va = t.relative[VTABLE+off]
        obj = fs[symbol]
        require(not prior.qualifies(obj[2],t.body(va),obj[3]),'vtable child')
        children.append(dict(offset=off,symbol=base.parallel.stable(symbol),va=hex(va),
                             source_size=len(obj[2]),target_size=len(t.body(va))))
    loc,path_ref = object_data(dst,refs[0x440])
    require(set(path_ref) == {0},'location')
    path,links = object_data(dst,path_ref[0])
    _,length,line,column = struct.unpack('<QQII',loc)
    require(not links and length == 6 and path == b'run.rs'+bytes(1),(path,length,links))
    _,n,l,c = struct.unpack('<QQII',t.read(LOC,24))
    real = t.read(t.relative[LOC],n).decode()
    require((real,l,c) == ('l1/src/dex_registry/perp_dex.rs',34,33),'native location')
    return dict(message=text.decode(),vtable=table.hex(),children=children,
                source_location=[path[:length].decode(),line,column],target_location=[real,l,c])


def replay(t,tmp,deps):
    trace = routes(t)
    source = (HERE/'advance.rs').read_text()
    image = unwind.Image(t.data)

    def build(name,model):
        dst = tmp/name
        dst.mkdir()
        (dst/'run.rs').write_text(model)
        alloc, = deps.glob('libtikv_jemallocator-*.rlib')
        subprocess.run([*fold.base.BASE,'-Ccodegen-units=4','-Crelocation-model=pie',
                        '--crate-type=rlib','--emit=obj','-L',f'dependency={deps}',
                        '--extern',f'tikv_jemallocator={alloc}','--out-dir',dst,'run.rs',
                        '-Cllvm-args=-inline-threshold=225'],check=True,cwd=dst)
        fs = {u[1]:u for u in prior.functions(
            [prior.read_object(p) for p in sorted(dst.glob('run.*.o'))])}
        unit, = [u for sym,u in fs.items() if 'FlatMap' in sym and '4next17h' in sym]
        return unit,fs

    def run(name):
        u,fs = build(name,source)
        rows = []
        for a in (WIDE,SHORT):
            r = measure(t,image,a,u,fs)
            require(r['hits'] == ['0x22b40c0',hex(WIDE),hex(SHORT)], 'peers')
            r['source_offset'] = 0
            rows.append(r)
        return u[2],rows,data(t,tmp/name,u,fs)

    body,rows,binding = run('first')
    require((body,rows,binding) == run('repeat'),'repeat')
    for row in rows:
        c = row['comparison']
        print(hex(row['start']),'raw',c['raw_equal_bytes'],'/',c['bytes'],'outside',
              c['equal_non_relocation_bytes'],'fields',len(row['relocations']),'unwind',row['unwind'],
              'mutations',c['bytes'],'swaps',row['swaps'],'hits',row['hits'])
    print('binding',binding)
    controls = []
    for old,new in [('0x156','0x155'),('let _ = &mut *ctx;', '')]:
        require(source.count(old)==1,old)
        model = source.replace(old,new)
        u,_ = build('bad'+str(len(controls)),model)
        for a in (WIDE,SHORT):
            require(not prior.qualifies(u[2],t.body(a),u[3]),old)
        controls.append(dict(before=old,after=new,size=len(u[2]),sha256=sha(u[2])))
        print('rejected',controls[-1])
    return body,dict(target_sha256=SHA,source_sha256=sha(source.encode()),records=rows,
                     controls=controls,routes=trace,panic_data=binding)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--deps', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    t = Target()
    require(sha(t.data) == SHA, 'node')
    print('RE-009 #3923', SHA)
    subprocess.run(['rustc','+1.95.0','-Vv'],check=True)
    os.environ['CARGO_BUILD_JOBS'] = '4'
    with tempfile.TemporaryDirectory(dir='work') as root:
        tmp = Path(root).resolve()
        if not args.deps:
            fold.runner.dependencies(tmp/'deps')
        code, report = replay(t,tmp,(args.deps or tmp/'deps/release/deps').resolve())
    for name, raw in [('bodies.bin',code),('census.json',(json.dumps(report,indent=2,default=bytes.hex, sort_keys=True)+'\n').encode())]:
        print(name,sha(raw))
        if args.write:
            (HERE/name).write_bytes(raw)
        require((HERE/name).read_bytes() == raw, name)

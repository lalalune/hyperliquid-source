"""RE-009 #3923. Tracker destruction in the two ABCI state images and root descriptors."""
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
FREE, PANIC, RESUME = 0x64df4a0, 0x64df4c0, 0x63f0a50
GOT = {FREE:(0x635de30,'_rjem_sdallocx'), PANIC:(0x1680cab,'panic_in_cleanup')}
# Drop -> history, quorum vector cleanup, time cleanup.
PATHS = {
    0x484f530: (0x486d370, 0x4858b00, 0x48517a0),
    0x4854c20: (0x486ed80, 0x485dfd0, 0x48517a0),
    0x56216f0: (0x562cc30, 0x5626ce0, 0x5622960),
    0x5624f10: (0x562da90, 0x5629a60, 0x5622960),
}
PEERS = {a:b for a,b in zip(PATHS, (0x4854c20,0x484f530,0x5624f10,0x56216f0))}


def routes(t):
    rows = []
    for index, (a, visitor) in enumerate(((0x56216f0,0x5ad0690),(0x5624f10,0x5ad07c0))):
        pc = 0x54429d3 + index*30
        ins, table = base.edges(t,0x54423c0)[pc-0x54423c0+3]
        require(ins.mnemonic == 'lea' and ins.address == pc and table == 0x64a87f0+40*index, 'builder')
        desc = t.read(table,40)
        require(struct.unpack('<5Q',desc) == (0,184,8,0,0), 'descriptor layout')
        links = [t.relative.get(table+off) for off in range(0,40,8)]
        require(links == [a,None,None,visitor,0x5ad0630], 'descriptor pointers')
        rows.append(dict(site=hex(pc), lea=ins.bytes.hex(), table=hex(table), raw=desc.hex(),
                         links=links, sizes=[len(t.body(x)) for x in links if x]))
    for caller, pair, offset, sites in [
        (0x4854da0,0,0x2278,[0x4855669,0x4855add]),
        (0x5634bf0,2,0x2278,[0x56354b9,0x563592a]),
        (0x563e6b0,2,0x4908,[0x563f2d9,0x563f92f]),
        (0x5642360,2,0x3d98,[0x5642c29,0x564309d]),
    ]:
        edges = base.edges(t,caller)
        for site in sites:
            for i in (0,1):
                pc = site+12*i
                ins, va = edges[pc-caller+1]
                require(ins.address == pc and ins.mnemonic == 'call' and va == list(PATHS)[pair+i], 'call')
                raw = t.read(pc-7,12)
                require(raw[:3] == bytes.fromhex('488dbd') and
                        int.from_bytes(raw[3:7],'little') == offset+184*i, 'rbp displacement')
                rows.append(dict(caller=hex(caller), end=hex(t.fdes[caller]['end']), site=hex(pc),
                                 raw=raw.hex(), field=hex(offset+184*i), drop=hex(va)))
    return rows


def measure(t, image, a, unit, fs):
    code, fields = unit[2:]
    native = t.body(a)
    require(len(native) == len(code) == 383, 'extent')
    relocs = prior.rows(fields)
    result = compare(code,native,relocs)
    require(result['relocation_qualified'], (hex(a),result))
    edges = base.edges(t,a)
    h,v,m = PATHS[a]
    expected = [h,0x5b0d830,FREE,FREE,0x51dc470,v,0x5b0d830,FREE,m,RESUME,PANIC,PANIC]
    symbols = {h:'run..History',0x5b0d830:'run..Votes',0x51dc470:'dying_next',
               v:'Vec$LT$run..Quorum',m:'VecDeque$LT$$LP$u64',RESUME:'_Unwind_Resume'}
    require(sorted(edges) == [r[0] for r in fields] and
            [edges[p][1] for p in sorted(edges)] == expected, 'field coverage')
    placed, links = bytearray(code), []
    for p,k,add,ref,*_ in fields:
        ins, va = edges[p]
        require(add == -4 and code[p:p+4] == bytes(4), 'RELA')
        row = dict(offset=p, site=hex(ins.address), target=hex(va), raw=ins.bytes.hex(),
                   symbol=base.parallel.stable(ref))
        if va in GOT:
            dest,token = GOT[va]
            require(k == 9 and token in ref and t.relative[va] == dest, row)
            row['destination'] = hex(dest)
        else:
            require(k == 4 and symbols[va] in ref and ins.mnemonic == 'call', row)
            if va == RESUME:
                require(prior.imports(t)[va] == ref, 'import')
            else:
                child = fs[ref.removeprefix('.text.')]
                row.update(source_length=len(child[2]), target_length=len(t.body(va)),
                           qualifies=prior.qualifies(child[2],t.body(va),child[3]))
                require(row['qualifies'] == (va in (v,m)), 'helper comparison')
                if row['qualifies']:
                    row['child_targets'] = [hex(x) for _,x in base.edges(t,va).values()]
                    row['child_symbols'] = [base.parallel.stable(r[3]) for r in child[3]]
                    ordered = [0x5b0d830,FREE,0x5b0d830,FREE,RESUME,PANIC] if va == v else [FREE,0x51dc470]
                    child_edges = base.edges(t,va)
                    require(sorted(child_edges) == [r[0] for r in child[3]],'child fields')
                    for (q,kind,adj,s,*_),dest in zip(child[3],ordered,strict=True):
                        require(child_edges[q][1] == dest and adj == -4 and
                                kind == (9 if dest in GOT else 4) and
                                (GOT[dest][1] if dest in GOT else symbols[dest]) in s,'helper links')
        links.append(row)
        struct.pack_into('<i',placed,p,va-a-p-4)
    require(placed == native, 'placement')
    src, dst = base.frame(unit), image.frame(a)
    require((src['personality'],dst['personality']) == ('rust_eh_personality','0x5cad7b0'), 'personality')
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
        if dest in (h,v):
            other = PATHS[PEERS[a]][PATHS[a].index(dest)]
            bad = bytearray(native)
            struct.pack_into('<i',bad,p,other-a-p-4)
            require(compare(code,bad,relocs)['relocation_qualified'] and bad != placed,'swapped path')
            swaps.append([p,hex(other)])
    return dict(start=a,end=a+len(code),fde=t.fdes[a],symbol=base.parallel.stable(unit[1]),
                source_offset=0,source_body_sha256=sha(code),target_body_sha256=sha(native),
                comparison=result,relocations=relocs,bindings=links,source_frame=src,target_frame=dst,
                unwind=status,swaps=swaps)


def table_data(obj, name, t, va):
    from elftools.elf.elffile import ELFFile
    from io import BytesIO
    elf = ELFFile(BytesIO(obj.data))
    sec = elf.get_section_by_name(name)
    rel = elf.get_section_by_name('.rela'+name)
    require(sec and rel and sec.data() == t.read(va,40), ('descriptor bytes',name,hex(va)))
    symbols = elf.get_section(rel['sh_link'])
    refs = {}
    for r in rel.iter_relocations():
        require(r['r_info_type'] == 1 and r['r_addend'] == 0, 'R_X86_64_64')
        sym = symbols.get_symbol(r['r_info_sym'])
        s = sym.name or elf.get_section(sym['st_shndx']).name
        refs[r['r_offset']] = s.removeprefix('.text.')
    dest = {p:t.relative[va+p] for p in range(0,40,8) if va+p in t.relative}
    require(refs.keys() == dest.keys() and set(dest) in ({0,24,32},{24,32}), 'pointer slots')
    return dict(address=hex(va),raw=sec.data().hex(),pointers=[
        dict(offset=p,symbol=base.parallel.stable(refs[p]),target=hex(a),size=len(t.body(a)))
        for p,a in dest.items()]), refs


def descriptors(t,fs,unit,image):
    wrapper = fs['descriptor']
    (p,k,add,name,*_), = wrapper[3]
    require((p,k,add) == (6,2,-4),'descriptor reference')
    records = []
    for table,a,visit in [(0x64a87f0,0x56216f0,0x5ad0690),
                          (0x64a8818,0x5624f10,0x5ad07c0)]:
        row,refs = table_data(wrapper[0],name,t,table)
        require(refs[0] == unit[1] and '5visit17h' in refs[24] and '8children17h' in refs[32], 'methods')
        methods = []
        for off,va in [(24,visit),(32,0x5ad0630)]:
            child = fs[refs[off]]
            code,fields = child[2:]
            relocs = prior.rows(fields)
            result = compare(code,t.body(va),relocs)
            require(result['relocation_qualified'], ('method',va))
            edges = base.edges(t,va)
            require(sorted(edges) == [r[0] for r in fields],'method fields')
            if off == 24:
                expected = [0x64bc438,0x64bc460,0x64bb3a0,0x64bc488,0x64bc4b0,0x64bc4d8,0x4e1ab10]
                if va == 0x5ad07c0:
                    expected[0],expected[1],expected[5] = 0x64bc500,0x64bc528,0x64bc550
                require([edges[q][1] for q in sorted(edges)] == expected,'visitor children')
            placed,bindings = bytearray(code),[]
            for p,k,add,ref,*_ in fields:
                ins,target = edges[p]
                require(add == -4 and code[p:p+4] == bytes(4),'method addend')
                link = dict(offset=p,target=hex(target),raw=ins.bytes.hex())
                if off == 32:
                    slot,token,fn = {11:(0x64df480,'_rjem_malloc',0x6355830),
                                     89:(0x64df498,'handle_error',0x141e264)}[p]
                    require(k == 9 and target == slot and token in ref and t.relative[slot] == fn,'allocation')
                    link['destination'] = hex(fn)
                elif p == 291:
                    require(k == 4 and 'group' in ref and target == 0x4e1ab10,'runner')
                    link['source_size'] = len(fs[ref.removeprefix('.text.')][2])
                    link['target_size'] = len(t.body(target))
                else:
                    require(k == 2 and ins.mnemonic == 'lea','child descriptor')
                    link['descriptor'],_ = table_data(child[0],ref,t,target)
                bindings.append(link)
                struct.pack_into('<i',placed,p,target-va-p-4)
            require(placed == t.body(va),'method placement')
            src,dst = base.frame(child),image.frame(va)
            require(unwind.cause(src,dst) == 'equal','method frame')
            methods.append(dict(start=hex(va),body=code.hex(),relocations=relocs,bindings=bindings,
                                comparison=result,unwind=unwind.cause(src,dst)))
        row['methods'] = methods
        records.append(row)
    return records


def replay(t,tmp,deps):
    trace = routes(t)
    source = (HERE/'tracker.rs').read_text()
    image = unwind.Image(t.data)

    def build(name,model):
        dst = tmp/name
        dst.mkdir()
        (dst/'run.rs').write_text(model)
        alloc, = deps.glob('libtikv_jemallocator-*.rlib')
        subprocess.run([*fold.base.BASE,'-Ccodegen-units=8','-Crelocation-model=pie',
                        '--crate-type=bin','-Clto=thin','-Csave-temps',
                        '-Clink-arg=-Wl,--unresolved-symbols=ignore-all','-L',f'dependency={deps}',
                        '--extern',f'tikv_jemallocator={alloc}','--out-dir',dst,'run.rs',
                        '-Cllvm-args=-inline-threshold=225 -rotation-max-header-size=0'],check=True,cwd=dst)
        fs = {u[1]:u for u in prior.functions(
            [prior.read_object(p) for p in sorted(dst.glob('run.run.*.rcgu.o'))])}
        unit, = [u for sym,u in fs.items() if 'drop_in_place$LT$run..Tracker$GT$' in sym]
        return unit,fs

    def run(name):
        unit,fs = build(name,source)
        hits = [x for x,f in t.fdes.items() if f['end']-x == len(unit[2])
                and prior.qualifies(unit[2],t.body(x),unit[3])]
        require(hits == list(PATHS), ('peers',hits))
        return unit[2],[measure(t,image,a,unit,fs) for a in hits],descriptors(t,fs,unit,image)

    body,rows,tables = run('first')
    require((body,rows,tables) == run('repeat'),'repeat')
    for row in rows:
        c = row['comparison']
        print(hex(row['start']),'raw',c['raw_equal_bytes'],'/',c['bytes'],'outside',
              c['equal_non_relocation_bytes'],'fields',len(row['relocations']),'unwind',row['unwind'],
              'mutations',c['bytes'],'swaps',row['swaps'],
              'child matches',[r['target'] for r in row['bindings'] if r.get('qualifies')])
    for table in tables:
        print(table['address'],'methods',[(m['start'],m['comparison']['raw_equal_bytes'],
              m['comparison']['bytes'],m['unwind']) for m in table['methods']])
    controls = []
    for old,new in [('Addresses, Addresses, [u8; 32]', 'Addresses, Addresses, [u8; 40]'),
                    ('Times, u64, Other','u64, Times, Other')]:
        require(source.count(old)==1,old)
        model = source.replace(old,new)
        if old.startswith('Addresses'):
            model = model.replace('Quorum>() == 104','Quorum>() == 112')
        else:
            model = model.replace('Tracker, 2) == 96','Tracker, 3) == 104')
        u,_ = build('bad'+str(len(controls)),model)
        for a in PATHS:
            require(not prior.qualifies(u[2],t.body(a),u[3]),old)
        controls.append(dict(before=old,after=new,size=len(u[2]),sha256=sha(u[2])))
        print('rejected',controls[-1])
    return body,dict(target_sha256=SHA,source_sha256=sha(source.encode()),records=rows,
                     controls=controls,routes=trace,descriptors=tables)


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
    for name, raw in [('bodies.bin',code),('census.json',(json.dumps(report,indent=2,default=bytes.hex)+'\n').encode())]:
        print(name,sha(raw))
        if args.write:
            (HERE/name).write_bytes(raw)
        require((HERE/name).read_bytes() == raw, name)

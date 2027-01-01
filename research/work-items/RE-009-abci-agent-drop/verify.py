"""RE-009 #3923. AgentTracker drop in ABCI state and the slot 3 descriptor."""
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

from io import BytesIO
from elftools.elf.elffile import ELFFile

TREE = 0x5246b60
LOC = {0x649e8b8:(2489,9), 0x649ea60:(169,43)}
GOT[0x64df520] = (0x1681da0,'panic_const_add_overflow')
# Pending, nonce and extra bucket vectors followed by maps 1 through 4.
PATHS = {
    0x4875f20:(0x4864220,0x48528d0,0x4859130,0x4853f00,0x484f6b0,0x487f300,0x48608f0),
    0x4df69e0:(0x4defa20,0x4de8890,0x4debd30,0x4de8e90,0x4dfb6f0,0x4dfe180,0x4dee120),
    0x56368c0:(0x562bb50,0x5623a20,0x56278d0,0x56247c0,0x56218c0,0x5644270,0x562a4d0),
    0x5a4e120:(0x5a45600,0x5a3e990,0x5a42510,0x5a3f350,0x5a55ce0,0x5a5c170,0x5a44800),
}
WAVE = Path('research/work-items/RE-002-node115-indexmap-hashbrown-wave21-census/harness/hb_small')


def routes(t):
    pc = 0x5442414
    ins,table = base.edges(t,0x54423c0)[pc-0x54423c0+3]
    require(ins.mnemonic == 'lea' and ins.address == pc and table == 0x64a81d8, 'builder')
    require([t.relative.get(table+i) for i in (0,24,32)] ==
            [0x56368c0,0x3d25960,0x3d25900], 'descriptor')
    rows = [dict(site=hex(pc),lea=ins.bytes.hex(),table=hex(table))]
    for caller,a,offset,sites in [
        (0x4854da0,0x4875f20,0x1fd0,[0x4854e64,0x48559be]),
        (0x4de94a0,0x4df69e0,0x1fd0,[0x4de98d4,0x4dea5f7]),
        (0x5634bf0,0x56368c0,0x1fd0,[0x5634cb4,0x563580b]),
        (0x563e6b0,0x56368c0,0x4660,[0x563eae4,0x563f81b]),
        (0x5642360,0x56368c0,0x3af0,[0x5642424,0x5642f7e]),
        (0x5a48ab0,0x5a4e120,0x1fd0,[0x5a48c18,0x5a49807]),
        (0x5a52a00,0x5a4e120,0x4660,[0x5a52e34,0x5a53b68]),
        (0x5a57e10,0x5a4e120,0x3af0,[0x5a57ed4,0x5a58a2b]),
    ]:
        edges = base.edges(t,caller)
        for pc in sites:
            ins,va = edges[pc-caller+1]
            raw = t.read(pc-7,12)
            prefix = '488dbb' if caller == 0x5a48ab0 else '488dbd'
            require(ins.mnemonic == 'call' and va == a and
                    raw[:7] == bytes.fromhex(prefix)+struct.pack('<I',offset), 'state path')
            rows.append(dict(caller=hex(caller),end=hex(t.fdes[caller]['end']),site=hex(pc),
                             field=hex(offset),drop=hex(a),raw=raw.hex()))
    return rows


def location(objects,ref,t,va):
    # ThinLTO can define the Location in a sibling object.
    found = []
    for obj in objects:
        elf = ELFFile(BytesIO(obj.data))
        for sym in elf.get_section_by_name('.symtab').get_symbol_by_name(ref) or []:
            idx = sym['st_shndx']
            if not isinstance(idx,int):
                continue
            sec = elf.get_section(idx)
            rel, = elf.get_section_by_name('.rela'+sec.name).iter_relocations()
            require(rel['r_offset']==0 and rel['r_info_type']==1,'path relocation')
            tab = elf.get_section_by_name('.symtab')
            path = tab.get_symbol(rel['r_info_sym'])
            n,line,col = struct.unpack_from('<QII',sec.data(),8)
            start = path['st_value']+rel['r_addend']
            path = elf.get_section(path['st_shndx']).data()[start:start+n]
            raw = t.read(va,24)
            target = t.read(t.relative[va],struct.unpack_from('<Q',raw,8)[0])
            suffix = b'hashbrown-0.15.2/src/raw/mod.rs'
            require(path.endswith(suffix) and target.endswith(suffix) and
                    (line,col)==LOC[va] and raw[16:]==sec.data()[16:],'hashbrown Location')
            found.append(dict(file=suffix.decode(),line=line,column=col,target=hex(va),raw=raw.hex()))
    item, = found
    return item


def measure(t,image,a,unit,fs,locations):
    helpers = PATHS[a]
    symbols = {TREE:'btree..map..BTreeMap',RESUME:'_Unwind_Resume'}
    tokens = ['BTreeSet','VecDeque','run..Extras','run..Extras','run..User','VecDeque','BTreeSet']
    symbols.update(zip(helpers,tokens,strict=True))
    bindings = {}
    def check(addr,u):
        code, fields = u[2:]
        native = t.body(addr)
        relocs = prior.rows(fields)
        result = compare(code,native,relocs)
        require(result['relocation_qualified'],(hex(addr),result))
        edges = base.edges(t,addr)
        require(sorted(edges)==[r[0] for r in fields], 'field coverage')
        placed,links = bytearray(code),[]
        for p,k,add,ref,*_ in fields:
            ins,va = edges[p]
            require(add==-4 and code[p:p+4]==bytes(4),'RELA')
            sym = ref.removeprefix('.text.')
            row = dict(offset=p,site=hex(ins.address),target=hex(va),raw=ins.bytes.hex(),
                       symbol=base.parallel.stable(ref))
            if va in GOT:
                dest,token = GOT[va]
                require(k==9 and token in ref and t.relative[va]==dest,row)
                row['destination'] = hex(dest)
            elif va in LOC:
                require(k==2 and ins.mnemonic=='lea' and locations[ref]==va,row)
            else:
                require(k==4 and symbols[va] in ref and ins.mnemonic=='call',row)
                if va==RESUME:
                    require(prior.imports(t)[va]==ref,'unwind')
                elif va in helpers:
                    tag = 'Vec$LT$indexmap..Bucket' if helpers.index(va)<3 else 'run..SeqMap'
                    require(tag in ref,'cleanup class')
            require(bindings.setdefault(sym,va)==va,'inconsistent binding')
            links.append(row)
            struct.pack_into('<i',placed,p,va-addr-p-4)
        require(placed==native,'placement')
        src,dst = base.frame(u),image.frame(addr)
        if src.get('personality'):
            require((src['personality'],dst['personality'])==('rust_eh_personality','0x5cad7b0'),'personality')
            src_compare = dict(src,personality=dst['personality'])
        else:
            src_compare = src
        status = unwind.cause(src_compare,dst)
        require(status=='equal',(hex(addr),status))
        return dict(start=addr,end=addr+len(code),fde=t.fdes[addr],symbol=base.parallel.stable(u[1]),
                    source_offset=0,source_body_sha256=sha(code),target_body_sha256=sha(native),
                    comparison=result,relocations=relocs,bindings=links,source_frame=src,target_frame=dst,
                    unwind=status)
    main = check(a,unit)
    require(main['end']==a+1259 and len(unit[3])==43,'drop extent')
    for k in (TREE,*helpers):
        name, = [s for s,v in bindings.items() if v==k]
        child = fs[name]
        if k==TREE:
            c = compare(child[2],t.body(k),prior.rows(child[3]))
            require(not c['relocation_qualified'],'tree scheduling difference')
            mask = {r[0]+i for r in child[3] for i in range(4)}
            mismatch = [i for i,(x,y) in enumerate(zip(child[2],t.body(k),strict=True))
                        if x!=y and i not in mask]
            require(mismatch==[67,68,69,70,72,73,74,500,501,502,503,505,506,507],'tree offsets')
            main['tree'] = dict(address=hex(k),comparison=c,mismatch=mismatch)
        else:
            main.setdefault('cleanup',[]).append(check(k,child))
    native,code = t.body(a),unit[2]
    mask = {r[0]+i for r in unit[3] for i in range(4)}
    for pos in range(len(code)):
        change = bytearray(native)
        change[pos] ^= 1
        require(compare(code,change,main['relocations'])['relocation_qualified']==(pos in mask)
                and change!=native,'mutation')
    swaps = []
    for p,(_,va) in base.edges(t,a).items():
        if va in helpers:
            other = helpers[(helpers.index(va)+1)%7]
            change = bytearray(native)
            struct.pack_into('<i',change,p,other-a-p-4)
            require(compare(code,change,main['relocations'])['relocation_qualified'] and change!=native,'swap')
            swaps.append([p,hex(other)])
    main['swaps'] = swaps
    return main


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
    for table,a,visit in [(0x64a81d8,0x56368c0,0x3d25960)]:
        row,refs = table_data(wrapper[0],name,t,table)
        require(refs[0] == unit[1] and '5visit17h' in refs[24] and '8children17h' in refs[32], 'methods')
        methods = []
        for off,va in [(24,visit),(32,0x3d25900)]:
            child = fs[refs[off]]
            code,fields = child[2:]
            relocs = prior.rows(fields)
            result = compare(code,t.body(va),relocs)
            require(result['relocation_qualified'], ('method',va))
            edges = base.edges(t,va)
            require(sorted(edges) == [r[0] for r in fields],'method fields')
            if off == 24:
                expected = [0x6478ac0,0x6478ae8,0x6478b10,0x6478b38,0x6478b60,0x41ad070]
                require([edges[q][1] for q in sorted(edges)] == expected,'visitor children')
            placed,bindings = bytearray(code),[]
            for p,k,add,ref,*_ in fields:
                ins,target = edges[p]
                require(add == -4 and code[p:p+4] == bytes(4),'method addend')
                link = dict(offset=p,target=hex(target),raw=ins.bytes.hex())
                if off == 32:
                    slot,token,fn = {11:(0x64df480,'_rjem_malloc',0x6355830),
                                     85:(0x64df498,'handle_error',0x141e264)}[p]
                    require(k == 9 and target == slot and token in ref and t.relative[slot] == fn,'allocation')
                    link['destination'] = hex(fn)
                elif p == 239:
                    require(k == 4 and 'group' in ref and target == 0x41ad070,'runner')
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
    source = (HERE/'agents.rs').read_text()
    image = unwind.Image(t.data)

    def build(name,model):
        dst = tmp/name
        dst.mkdir()
        (dst/'run.rs').write_text(model)
        idx, = deps.glob("libindexmap-*.rlib")
        alloc, = deps.glob('libtikv_jemallocator-*.rlib')
        subprocess.run([*fold.base.BASE,'-Ccodegen-units=8','-Crelocation-model=pie',
                        '--crate-type=bin','-Clto=thin','-Csave-temps',
                        '-Clink-arg=-Wl,--unresolved-symbols=ignore-all','-L',f'dependency={deps}',
                        '--extern',f'indexmap={idx}','--extern',f'tikv_jemallocator={alloc}','--out-dir',dst,'run.rs',
                        '-Cllvm-args=-inline-threshold=450'],check=True,cwd=dst)
        objects = [prior.read_object(p) for p in sorted(dst.glob('run.run.*.rcgu.o'))]
        fs = {u[1]:u for u in prior.functions(objects)}
        unit, = [u for sym,u in fs.items() if 'drop_in_place$LT$run..AgentTracker$GT$' in sym]
        return unit,fs,objects

    def run(name):
        unit,fs,objects = build(name,source)
        hits = [x for x,f in t.fdes.items() if f['end']-x == len(unit[2])
                and prior.qualifies(unit[2],t.body(x),unit[3])]
        require([x for x in hits if 0x4303b90<=x<0x6400000]==list(PATHS),hits)
        locations,details = {},[]
        for pos,k,_,ref,*_ in unit[3]:
            if k==2 and ref not in locations:
                va = base.edges(t,0x56368c0)[pos][1]
                details.append(location(objects,ref,t,va))
                locations[ref] = va
        require(set(locations.values())==set(LOC),'Location coverage')
        return unit[2],[measure(t,image,a,unit,fs,locations) for a in PATHS],descriptors(t,fs,unit,image),details,hits

    result = run('first')
    require(result==run('repeat'),'repeat')
    body,rows,tables,details,hits = result
    print('all matches',list(map(hex,hits)))
    for row in rows:
        c = row['comparison']
        print(hex(row['start']),'raw',c['raw_equal_bytes'],'/',c['bytes'],'outside',
              c['equal_non_relocation_bytes'],'fields',len(row['relocations']),'unwind',row['unwind'],
              'mutations',c['bytes'],'swaps',len(row['swaps']),
              'verified cleanup',[hex(r['start']) for r in row['cleanup']])
    for table in tables:
        print(table['address'],'methods',[(m['start'],m['comparison']['raw_equal_bytes'],
              m['comparison']['bytes'],m['unwind']) for m in table['methods']])
    controls = []
    for old,new in [('BTreeSet<(Address, Time)>','(Address, Time)'), ('VecDeque<u64>', 'VecDeque<u32>')]:
        u,_,_ = build('bad'+str(len(controls)),source.replace(old,new))
        for a in PATHS:
            require(not prior.qualifies(u[2],t.body(a),u[3]),old)
        controls.append(dict(before=old,after=new,size=len(u[2]),sha256=sha(u[2])))
        print('rejected',controls[-1])
    return body,dict(target_sha256=SHA,source_sha256=sha(source.encode()),records=rows,
                     controls=controls,routes=trace,descriptors=tables,locations=details,all_matches=hits)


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
            subprocess.run(['cargo','+1.95.0','build','--locked','--offline','--release',
                            '--target-dir',tmp/'deps','--manifest-path',WAVE/'Cargo.toml',
                            '-p','hl_w21_ihb_bin_hb_small'],check=True)
        code, report = replay(t,tmp,(args.deps or tmp/'deps/release/deps').resolve())
    for name, raw in [('bodies.bin',code),('census.json',(json.dumps(report,indent=2,default=bytes.hex, sort_keys=True)+'\n').encode())]:
        print(name,sha(raw))
        if args.write:
            (HERE/name).write_bytes(raw)
        require((HERE/name).read_bytes() == raw, name)

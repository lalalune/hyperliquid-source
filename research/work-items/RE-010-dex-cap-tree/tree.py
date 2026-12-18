"""RE-010, issue 3920. Follow actual cap-map object edges to the first mismatch."""
import io
import json
import struct
import sys
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(Path('research/work-items/RE-010-dex-cap-apply').resolve()))
import joint
from census import (LINKS, PINS, check_data, BINARY_PATH, EXPECTED_BINARY_SHA256, ROOT, STARTS, bp,
                    destination, digest, eh_frame_records, read, relocations, require)

# The small L1Error projection and step trampoline are not complete definitions.
GAPS = ({0x2391270, 0x2447830, 0x24465c0, 0x44e0810, 0x23a3e50, 0x24b9e30},
        {0x513c740, 0x51da3a0, 0x51db960, 0x44e0810, 0x5158390, 0x57ee100})


def relas(obj, sec):
    if obj.get_section_by_name('.rela'+sec.name):
        return list(relocations(obj, sec))
    return []


def unwind(node, frame, name, obj, text):
    table = obj.get_section_by_name('.eh_frame')
    links = relas(obj, table)
    pc, = [o for o,k,a,s,t in links if (k,a) == (2,0) and t and t.name == text.name]
    addr = frame['fde']
    buf = table.data()
    src = buf[pc-8:pc-4+struct.unpack_from('<I',buf,pc-8)[0]]
    size = 4+int.from_bytes(read(node,addr,4,'.eh_frame'),'little')
    tgt = read(node,addr,size,'.eh_frame')
    lsda = obj.get_section_by_name('.gcc_except_table.'+name)
    require(bool(lsda) == bool(frame['lsda']), 'LSDA presence')
    pos = 21 if lsda else 17
    require(src[12:17] == tgt[12:17] and src[16] == pos-17, 'frame range')
    padding = len(src)-len(tgt)
    require(abs(padding) in (0,4) and
            src[pos:]+bytes(max(-padding,0)) == tgt[pos:]+bytes(max(padding,0)),
            ('CFI',hex(frame['start']),src.hex(),tgt.hex()))
    require(int.from_bytes(tgt[4:8],'little') == addr+4-frame['cie']
            and int.from_bytes(tgt[8:12],'little',signed=True) == frame['start']-addr-8,
            'CIE and PC placement')
    parent = pc-4-int.from_bytes(src[4:8],'little')
    common = bytearray(buf[parent:parent+4+struct.unpack_from('<I',buf,parent)[0]])
    if lsda:
        require(int.from_bytes(tgt[17:21],'little',signed=True) == frame['lsda']-addr-17,
                'placed LSDA')
        require(any((o,k,a) == (pc+9,2,0) and t.name == lsda.name
                    for o,k,a,s,t in links), 'LSDA edge')
        require(not relas(obj,lsda) and lsda.data() ==
                read(node,frame['lsda'],lsda.data_size,'.gcc_except_table'), 'LSDA')
        require(any((o,k,a,s) == (parent+19,2,0,'DW.ref.rust_eh_personality')
                    for o,k,a,s,t in links), 'CIE relocation')
        struct.pack_into('<i',common,19,0x64efa28-frame['cie']-19)
    require(common == read(node,frame['cie'],len(common),'.eh_frame'), 'CIE')
    return [src.hex(), tgt.hex(), lsda.data().hex() if lsda else None]


def literal(obj, sec, node, addr, relative):
    region = '.data.rel.ro' if sec.name.startswith('.data.rel.ro') else '.rodata'
    raw = sec.data()
    require(raw == read(node,addr,len(raw),region), ("constant",hex(addr)))
    if region == '.rodata':
        require(not relas(obj,sec),'literal relocation')
        return [raw.decode()]
    require(len(raw) == 24 and addr in relative, 'Location')
    table = obj.get_section_by_name('.rela'+sec.name)
    r, = table.iter_relocations()
    sym = obj.get_section(table['sh_link']).get_symbol(r['r_info_sym'])
    require((r['r_offset'],r['r_info_type']) == (0,1), 'path pointer')
    off = sym['st_value']+r['r_addend']
    n,line,col = struct.unpack_from('<QII',raw,8)
    path = obj.get_section(sym['st_shndx']).data()[off:off+n]
    target = read(node,relative[addr],n,'.rodata')
    require(len(path) == n and path == target, "Location path")
    return [path.decode(),line,col,hex(relative[addr])]


def trace(node, frames, relative, funcs, i, original, insert=False, iterator=False, scalar=False, sort=False, collector=False):
    failures = ({0x24465c0,0x2344480} if i==0 else {0x51db960}) if insert else GAPS[i]
    if insert and not sort:
        failures = failures | {0x4e8b7d0}
    if scalar:
        failures = ({0x2dcd2b0,0x44e0810,0x23a3e50,0x24b9e30,0x2c8f590},
                    {0x44e0810,0x5158390,0x57ee100,0x562a860})[i]
    if iterator:
        failures = {0x44e0810, (0x2dcd2b0,0x4ddda90)[i],
                    (0x2dc3ef0,0x4dd5560)[i], (0x2c8f590,0x562a860)[i]}
    if collector:
        require(insert and i == 0, "lower promotion only")
        failures = {0x1d0f560, 0x4f40c30}
    defs = {}
    for obj in {obj for items in funcs.values() for obj,sec in items}:
        for s in obj.get_section_by_name('.symtab').iter_symbols():
            if s.name and s['st_info']['type'] == 'STT_OBJECT' and isinstance(s['st_shndx'],int):
                defs.setdefault(s.name,[]).append((obj,obj.get_section(s['st_shndx'])))
    records, gaps, constants, slots = {}, {}, {}, {}
    visited = set()
    assignments = {}
    mismatch = []

    def walk(name, va):
        if (name,va) in visited:
            return
        visited.add((name,va))
        bound = assignments.setdefault(name,va)
        # A single finish_grow definition cannot occupy both addresses.
        if bound != va:
            require(insert and 'finish_grow' in name and {bound,va} ==
                    {0x43bd550,(0x231dc90,0x5963650)[i]}, ('divergent function binding',name,bound,va))
        (obj,sec), = funcs[name]
        frame = frames[va]
        src = sec.data()
        target = read(node,va,frame['end']-va,'.text')
        refs = relas(obj,sec)
        if va == STARTS[i]:
            require([r[0] for r in refs] == list(PINS), 'caller fields')
            check_data(obj,node,{r[0]:r for r in refs})
            require(all(destination(target,va,o) == PINS[o][i+2] for o in PINS), 'caller links')
        if '4step17h' in name:
            r, = refs
            require(src == b'\xe9'+bytes(4) and r[:3] == (1,4,-4), 'step')
            return walk(r[3],va)
        fields = [dict(offset=o,kind=k,addend=a,width=4) for o,k,a,s,t in refs]
        comp = bp.compare(src,target,fields) if len(src)==len(target) else None
        summary = dict(symbol=name.split('.llvm.')[0], frame=frame, source=digest(src),
                       length=len(src), target=digest(target))
        if not comp or not comp['relocation_qualified']:
            require(va in failures, (name,hex(va)))
            gaps[hex(va)] = dict(**summary, raw_equal=sum(x==y for x,y in zip(src,target)))
            return
        require(va not in failures, 'recheck improved body')
        if hex(va) in records:
            require('binary_search_by' in name and not refs and src == target, 'unexpected alias')
            records[hex(va)]['alias'] = name
            return
        edges = []
        records[hex(va)] = dict(**summary, raw_equal=comp['raw_equal_bytes'],
                                differences=[n for n,(x,y) in enumerate(zip(src,target)) if x!=y],
                                edges=edges, unwind=unwind(node,frame,name,obj,sec))
        if refs:
            require(not bp.compare(src,target,fields[1:])['relocation_qualified'], 'missing field')
        bad = bytearray(target)
        bad[0] ^= 1
        require(not bp.compare(src,bad,fields)['relocation_qualified'], 'opcode mutation')
        for off,kind,add,s,t in refs:
            require(kind in (2,4,9) and add == -4 and src[off:off+4] == bytes(4), 'ELF field')
            dst = destination(target,va,off)
            redirect = bytearray(target)
            redirect[off] ^= 1
            require(bp.compare(src,redirect,fields)['relocation_qualified']
                    and destination(redirect,va,off) != dst, 'field mutation')
            edges.append([off,kind,hex(dst)])
            if kind == 4:
                if s == '_Unwind_Resume':
                    require(dst == 0x63f0a50, 'unwind PLT')
                else:
                    walk(s.removeprefix('.text.'),dst)
            elif kind == 9:
                require(slots.setdefault(s,hex(dst)) == hex(dst), 'GOT disagreement')
                if insert and s in funcs:
                    walk(s,relative[dst])
            elif va != STARTS[i]:
                unit = obj
                if t is None:
                    (unit,t), = defs[s]
                if original and dst in (0x642faf0,0x649cc08):
                    require(t.data_size == 24 and t.data() != read(node,dst,24,'.data.rel.ro'),
                            'unconstrained Location unexpectedly matches')
                    mismatch.append([hex(dst),t.data().hex()])
                    continue
                item = literal(unit,t,node,dst,relative)
                require(constants.setdefault(hex(dst),item) == item, 'data disagreement')
    if collector:
        root, = [s for s in funcs if 'BTreeMap' in s and '9from_iter17h' in s]
        walk(root,0x23a3e50)
    elif insert:
        root, = [s for s in funcs if 'L1Map' in s and '6insert17h' in s]
        walk(root,PINS[0x202][i+2])
    else:
        root, = [s for s in funcs if s.startswith('_ZN4caps5apply17h')]
        walk(root,STARTS[i])
    require(set(map(hex,failures)) == set(gaps), 'missing negative')
    count = 3 if iterator else 18+i if insert else 17
    if scalar:
        count = (11,19)[i]
    if sort:
        count += 4
    if collector:
        count = 3
    require(len(records)==count and len(mismatch)==int(original), 'extent count')
    return dict(matches=records,gaps=gaps,constants=constants,got=slots,mismatch=mismatch)


def sources(out):
    original = joint.source(out)
    src = out/'l1_map.rs'
    code = src.read_text()
    start = code.index('/// The single bounds check')
    end = code.index('\n}', start)+2
    helper = code[start:end].replace('.expect(', '\n               .expect(')
    helper = '\n'*(63-next(n for n,s in enumerate(helper.splitlines()) if '.expect(' in s))+helper
    path = out/'base/src/l1_map/entry.rs'
    path.parent.mkdir(parents=True)
    path.write_text(helper+'\n')
    src.write_text(code[:start]+'include!("base/src/l1_map/entry.rs");'+code[end:])
    return [*original,digest(src.read_bytes()),digest(path.read_bytes())]


def library(out, deps, units, collector=False):
    """Build the same probe as a dependency. Do not execute the linked driver."""
    import subprocess
    src = out/'caps.rs'
    src.write_text(src.read_text().replace('fn main() {','pub fn main() {'))
    driver = out/'root.rs'
    driver.write_text('fn main(){caps::main()}')
    flags = ['rustc','+1.95.0','--edition=2024','-Copt-level=3','-Coverflow-checks=yes',
             '-Csave-temps','--emit=link','-L','dependency='+str(deps)]
    libs = []
    for lib in ('support','tikv_jemallocator'):
        path, = deps.glob('lib'+lib+'-*.rlib')
        libs.extend(['--extern',lib+'='+str(path)])
    subprocess.run(flags+libs+['--crate-type=rlib','-Cembed-bitcode=yes',
                               f'-Ccodegen-units={units}','caps.rs'],cwd=out,check=True)
    subprocess.run(flags+['--extern','caps=libcaps.rlib','-Ccodegen-units=3',
                          '-Clto=thin','root.rs'],cwd=out,check=True)
    funcs = {}
    for path in out.glob('root.caps.*.rcgu.o'):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for s in obj.get_section_by_name('.symtab').iter_symbols():
            if s['st_info']['type']=='STT_FUNC' and s['st_size']:
                sec = obj.get_section(s['st_shndx'])
                require(not s['st_value'] and s['st_size']==sec.data_size,'symbol extent')
                funcs.setdefault(s.name,[]).append((obj,sec))
    if not collector:
        apply, = [v[0][1] for k,v in funcs.items() if '5apply17h' in k]
        require(apply.data_size==696,'library parent negative')
    return funcs, [digest(f.read_bytes()) for f in (src,driver)]


def promotion(cache,node,frames,relative,groups,units):
    repeats = []
    for _ in range(2):
        with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
            hashes = sources(Path(tmp))
            funcs, extra = library(Path(tmp),cache/'release/deps',units)
            outputs = []
            for i,g in enumerate(groups):
                trial = trace(node,frames,relative,funcs,i,False,insert=True,sort=units==9)
                for va,item in trial['matches'].items():
                    if va in g['matches']:
                        require(item['source']==g['matches'][va]['source'], 'common body')
                for symbol,slot in trial['got'].items():
                    if symbol in g['got']:
                        require(slot==g['got'][symbol][0], 'shared slot')
                    else:
                        require(relative[int(slot,16)] in frames, 'library GOT')
                    trial['got'][symbol] = g['got'][symbol] if symbol in g['got'] else [slot,hex(relative[int(slot,16)])]
                siblings = trial['matches']
                first = siblings[('0x231dc90','0x5963650')[i]]
                second = siblings['0x43bd550']
                require(first['symbol']==second['symbol'] and first['source']==second['source']
                        and first['edges']==second['edges'], 'finish_grow copies')
                outputs.append(trial)
            repeats.append(dict(inputs=hashes+extra,groups=outputs))
    require(repeats[0]==repeats[1], 'library repeat')
    for i,g in enumerate(repeats[0]['groups']):
        for section in ('matches','gaps'):
            for va,item in g[section].items():
                print('library',units,section,va,item['length'],item['frame']['end']-item['frame']['start'],
                      item['raw_equal'],len(item['edges']) if 'edges' in item else '-')
    return repeats[0]


def scalar_iterators(cache,node,frames,relative,groups):
    """Reach both 938-byte iterator types from the caller in one compilation."""
    builds = []
    for _ in range(2):
        with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
            out = Path(tmp)
            hashes = sources(out)
            src = out/'caps.rs'
            anchors = ''.join(f'std::hint::black_box(L1Map::<u64,u64>::{m} as *const ());'
                              for m in ('get','get_mut'))
            src.write_text(src.read_text().replace('fn main() {','fn main() {'+anchors))
            funcs = joint.compile_units(out,cache/'release/deps',7)
            outputs = []
            for i,base in enumerate(groups):
                trial = trace(node,frames,relative,funcs,i,False,scalar=True)
                for symbol,slot in trial['got'].items():
                    require(slot==base['got'][symbol][0], 'scalar slot')
                    trial['got'][symbol] = base['got'][symbol]
                for va,item in trial['matches'].items():
                    if va in base['matches']:
                        require(item['source']==base['matches'][va]['source'], 'common scalar body')
                scalar = ('0x24465c0','0x51db960')[i]
                update = ('0x2447830','0x51da3a0')[i]
                a,b = (trial['matches'][key] for key in (scalar,update))
                require(a['length']==b['length']==938 and a['symbol']!=b['symbol'], 'iterator types')
                masks = {j for off,kind,dst in a['edges'] for j in range(off,off+4)}
                wrong = read(node,int(update,16),938,'.text')
                body = next(sec.data() for definitions in funcs.values() for obj,sec in definitions
                            if digest(sec.data())==a['source'])
                diff = [j for j,x in enumerate(body) if j not in masks and x!=wrong[j]]
                require(len(diff)==260, 'swapped iterator')
                trial['swap_differences'] = diff
                outputs.append(trial)
            builds.append(dict(inputs=hashes+[digest(src.read_bytes())],groups=outputs))
    require(builds[0]==builds[1], 'scalar repeat')
    for trial in builds[0]['groups']:
        print('swapped iterator unmasked differences',len(trial['swap_differences']))
        for section in ('matches','gaps'):
            for va,row in trial[section].items():
                print('scalar',section,va,row['length'],row['frame']['end']-row['frame']['start'],
                      row['raw_equal'],len(row['edges']) if 'edges' in row else '-')
    return builds[0]


def run(cache):
    data = BINARY_PATH.read_bytes()
    require(digest(data)==EXPECTED_BINARY_SHA256, 'node #115')
    node = ELFFile(io.BytesIO(data))
    frames = {r['start']:r for r in eh_frame_records(data)[1]}
    relative = {off:add for off,info,add in struct.iter_unpack('<QQq',
                node.get_section_by_name('.rela.dyn').data()) if info == 8}
    require(all(relative.get(a)==v for a,v in LINKS.items()), 'caller dynamic pointers')
    dyn = node.get_section_by_name('.dynsym')
    imports = {off:dyn.get_symbol(info>>32).name for off,info,add in struct.iter_unpack(
        '<QQq',node.get_section_by_name('.rela.dyn').data()) if (info & 0xffffffff)==6 and add==0}
    print(EXPECTED_BINARY_SHA256)
    groups = []
    for i,units in enumerate((16,6)):
        builds = []
        for original in (True,False,False):
            with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
                hashes = (joint.source if original else sources)(Path(tmp))
                funcs = joint.compile_units(Path(tmp),cache/'release/deps',units)
                builds.append(dict(units=units,inputs=hashes,**trace(node,frames,relative,funcs,i,original)))
        control,a,b = builds
        require(a==b, 'repeat')
        for key in ('matches','gaps','got'):
            require(a[key]==control[key], 'source path changed code')
        require(len(a['constants'])==35 and len(control['constants'])==34
                and control['constants'].items() <= a['constants'].items(), 'constant control')
        a['unconstrained_location'] = control['mismatch']
        print(units,'unconstrained',control['mismatch'],'corrected',
              a['constants'][control['mismatch'][0][0]])
        for symbol,slot in a['got'].items():
            addr = int(slot,16)
            if symbol in ('memcpy','memmove'):
                require(imports[addr]==symbol,'GLOB_DAT name')
                a['got'][symbol] = [slot,imports[addr]]
            else:
                require(relative[addr] in frames, ('GOT code',symbol))
                a['got'][symbol] = [slot,hex(relative[addr])]
        groups.append(a)
        for section in ('matches','gaps'):
            for va,row in a[section].items():
                print(units,section,va,row['length'],row['frame']['end']-row['frame']['start'],
                      row['raw_equal'],len(row['edges']) if 'edges' in row else '-')
    require(groups[0]['got']==groups[1]['got'], 'GOT copies')
    lib = promotion(cache,node,frames,relative,groups,16)
    sort = promotion(cache,node,frames,relative,groups,9)
    scalar = scalar_iterators(cache,node,frames,relative,groups)
    for a,b in zip(lib['groups'],sort['groups']):
        before,after = a['matches'],b['matches']
        require(set(after)-set(before)=={'0x4e8b7d0','0x540a190','0x53e15e0','0x4e63ca0'},
                'quicksort subtree')
        for va,row in before.items():
            require(row['source']==after[va]['source'] and row['edges']==after[va]['edges'],
                    'promotion results changed')
        quick = after['0x4e8b7d0']
        require([864,9,'0x64eb590'] in quick['edges'] and relative[0x64eb590]==0x4e8b7d0
                and [1512,4,'0x4f5ed00'] in quick['edges'], 'recursive edges')
    return json.dumps(dict(node115=EXPECTED_BINARY_SHA256,groups=groups,library=lib,sort=sort,scalar=scalar),sort_keys=True)+'\n'


if __name__ == '__main__':
    result = run(Path(sys.argv[1]).resolve())
    path = HERE/'tree.json'
    if sys.argv[2:] == ['--write']:
        path.write_text(result)
    require(result==path.read_text(),'trace replay')
    print('PASS two builds and one path control per group, opcode, redirect and missing fields')

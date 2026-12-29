"""RE-010 #3920. Follow the allocation branches of the cap update and error path."""
from pathlib import Path
import contextlib
import io
import json
import struct
import sys

HERE = Path(__file__).resolve().parent
PANIC = Path('research/work-items/RE-010-dex-panic').resolve()
sys.path.insert(0, str(PANIC))
import replay as r
from replay import e, require, digest, code

# Shared runtime boundaries. The pairs name the target slot and RELATIVE addend.
BOUNDARY = {
    0x64df580: (0x635a790, '_rjem_rallocx'),
    0x64df588: (0x635a7a0, '_rjem_realloc'),
    0x64df590: (0x63577f0, '_rjem_mallocx'),
    0x64df480: (0x6355830, '_rjem_malloc'),
    0x64df4a0: (0x635de30, '_rjem_sdallocx'),
    0x64df6b8: (0x1680e80, '9panic_fmt'),
    0x64df6f0: (0x1680500, '4core3fmt5write'),
    0x64df4c0: (0x1680cab, '16panic_in_cleanup'),
    0x64e06a8: (0x5c843b0, '14lock_contended'),
    0x64ec928: (0x5c9af30, '19get_backtrace_style'),
    0x64ec6b0: (0x5ca58d0, '16DisplayBacktrace'),
    0x64df6c8: (0x1689420, '7Display3fmt'),
    0x64df570: (0x16817e0, '16slice_index_fail'),
    0x64e06b0: (0x5c9f140, '17is_zero_slow_path'),
}
STORAGE = {0x64fffb8: ('5alloc4HOOK', 8), 0x650005a: ('PREV_ALLOC_FAILURE', 1),
           0x6500080: ('9backtrace4lock4LOCK', 8), 0x6500090: ('GLOBAL_PANIC_COUNT', 8)}
IMPORTS = {0x64ec518:'abort', 0x64dffc0:'write', 0x64dffc8:'__errno_location', 0x64e06b8:'syscall'}
TABLE = {0:0x5c742f0, 24:0x5ca5c70, 32:0x5cad190, 40:0x5cad230}


# Object name fragments for the shared text reached by GOT or direct call.
# The writer destructor is folded with a Cursor adapter in the sysroot.
BODIES = {
    0x5c9d130:'9backtrace4lock',
    0x141e251:'18handle_alloc_error', 0x141e264:'12handle_error',
    0x141e280:'17capacity_overflow', 0x1680c10:'13unwrap_failed', 0x1680e60:'5panic',
    0x5c7f850:'21do_reserve_and_handle', 0x5c8b9f0:'11finish_grow',
    0x5c827a0:'26___rust_alloc_error_handler', 0x5c9af00:'8rust_oom',
    0x5c78370:'26___rust_end_short_backtrace', 0x5c81140:'5alloc8rust_oom0',
    0x5c9ad9a:'24default_alloc_error_hook', 0x5c9b050:'7process5abort',
    0x5c9fd70:'14abort_internal', 0x5c74d60:'13BacktraceLock',
    0x5c731f0:'6Resultu', 0x5c74b90:'2io5error5Error',
    0x5cad560:'6StderrNtNtBa_2io5Write9write_fmt', 0x5c742f0:'7Adapter',
    0x5ca5c70:'9write_str', 0x5cad190:'10write_char', 0x5cad230:'9write_fmt',
}


def objects(out):
    funcs = r.definitions(out)
    for file in out.glob('caps.alloc-*.rcgu.o'):
        obj = e.ELFFile(io.BytesIO(file.read_bytes()))
        for sym in obj.get_section_by_name('.symtab').iter_symbols():
            if sym['st_info']['type'] == 'STT_FUNC' and sym['st_size']:
                sec = obj.get_section(sym['st_shndx'])
                require(sym['st_value']==0 and sym['st_size']==sec.data_size, 'alloc extent')
                funcs.setdefault(sym.name, []).append((obj, sec))
    return funcs


def follow(out, node, frames, relative, prior, joint=False):
    funcs = objects(out)
    dyn = node.get_section_by_name('.dynsym')
    imports = {x['r_offset']:dyn.get_symbol(x['r_info_sym']).name
               for x in node.get_section_by_name('.rela.dyn').iter_relocations()
               if x['r_info_type']==6 and not x['r_addend']}
    bss = node.get_section_by_name('.bss')
    storage = {}
    for obj in {o for entries in funcs.values() for o,_ in entries}:
        for sym in obj.get_section_by_name('.symtab').iter_symbols():
            if sym['st_size'] and sym['st_info']['type']=='STT_OBJECT':
                sec = obj.get_section(sym['st_shndx'])
                if sec['sh_type']=='SHT_NOBITS':
                    storage[sym.name] = sym['st_size']
    pending, roots = [], []
    for group in ('operations','records'):
        for caller,row in prior[group].items():
            for field in row['fields']:
                dst = field['destination']
                if dst not in (0x5c7f850,0x64df830,0x64df490,0x64df498):
                    continue
                va = relative.get(dst,dst)
                name = code(field['symbol'])
                require((field['kind'],field['addend'])==(4 if dst==va else 9,-4),'edge kind')
                roots.append((caller,field['offset'],hex(dst),hex(va),name))
                pending.append((va,name))
    require({x[2] for x in roots} >= {'0x5c7f850','0x64df830','0x64df490'}, 'roots')
    records, constants, slots = {}, {}, {}

    def data(obj, ref, sym, dst, va):
        if dst in STORAGE:
            return static(ref.name.removeprefix('.bss.'),dst)
        if dst == 0x948708:
            require(va==0x5c9ad9a and ref.data()==bytes(16),'switch')
            entries = []
            for off,kind,add,label,_ in e.relas(obj,ref):
                require(kind==2 and code(label)==name and off==4*len(entries),'case symbol')
                entries.append(va+add-off)
            require(entries==[0x5c9ae44,0x5c9ae78,0x5c9aeac,0x5c9aecd],'switch destinations')
            raw = e.read(node,dst,16,'.rodata')
            require(raw==struct.pack('<4i',*(x-dst for x in entries)),'switch bytes')
            for i in range(4):
                require(raw!=struct.pack('<4i',*(x-dst+int(j==i) for j,x in enumerate(entries))),
                        'redirected switch cell')
            return dict(cases=entries,raw=raw.hex())
        if dst == 0x64c2ec0:
            raw = e.read(node,dst,48,'.data.rel.ro')
            require(raw==ref.data()==struct.pack('<6Q',0,16,8,0,0,0),'writer layout')
            actual = {i:relative[dst+i] for i in range(0,48,8) if dst+i in relative}
            require(actual==TABLE, 'writer slot VAs')
            methods = []
            for off,kind,add,label,_ in e.relas(obj,ref):
                require((kind,add)==(1,0) and off in TABLE,'writer absolute relocation')
                require((actual | {off:actual[off]+1})!=TABLE,'shifted method')
                methods.append([off,actual[off],code(label)])
                pending.append((actual[off],code(label)))
            require([x[0] for x in methods]==list(TABLE),'writer methods')
            return dict(slots=methods,raw=raw.hex())
        if ref.name.startswith('.data.rel.ro'):
            item = r.literal(obj,ref,node,dst,relative)
            return dict(pointer=item,raw=ref.data().hex())
        start = sym['st_value']
        size = sym['st_size'] or ref.data_size
        raw = ref.data()[start:start+size]
        require(ref.name.startswith('.rodata') and size and len(raw)==size
                and raw==e.read(node,dst,size,'.rodata'),'literal bytes')
        return dict(offset=start,raw=raw.hex())

    def static(label,addr):
        tag,size = STORAGE[addr]
        require(tag in label and storage[label]==size and bss['sh_type']=='SHT_NOBITS'
                and bss['sh_addr']<=addr<=bss['sh_addr']+bss.data_size-size,'zero storage')
        return dict(symbol=label,size=size)

    while pending:
        va,name = pending.pop()
        key = hex(va)
        if key in records:
            require(records[key]['symbol']==name,'ambiguous placement')
            continue
        require(BODIES[va] in name, ('callee identity',key,name))
        (obj,sec), = funcs[name]
        frame = frames[va]
        src = sec.data()
        raw = e.read(node,va,frame['end']-va,'.text')
        require(len(src)==len(raw),('FDE length',key))
        placed = bytearray(src)
        fields = []
        tab = obj.get_section_by_name('.rela'+sec.name)
        for rel in tab.iter_relocations():
            sym = obj.get_section(tab['sh_link']).get_symbol(rel['r_info_sym'])
            ref = obj.get_section(sym['st_shndx']) if isinstance(sym['st_shndx'],int) else None
            label = sym.name or ref.name
            off,k,a = rel['r_offset'],rel['r_info_type'],rel['r_addend']
            adjacent = va==0x5c9d130 and off in (44,86)
            require((k,a)==(2,0) if adjacent else k in (2,4,9) and a==-4,'kind and addend')
            require(placed[off:off+4]==bytes(4),'operand')
            dst = e.destination(raw,va,off)
            if adjacent:
                require(dst==0x6500084,'adjacent lock field')
                dst -= 4
            f = dict(offset=off,width=4,kind=k,addend=a,symbol=label,destination=dst)
            if k==2:
                record = data(obj,ref,sym,dst,va)
                require(constants.setdefault(hex(dst),record)==record,'inconsistent data')
            elif k==4:
                if label=='_Unwind_Resume':
                    require(dst==0x63f0a50,'resume')
                else:
                    pending.append((dst,code(label)))
            elif dst in IMPORTS:
                require(imports[dst]==label==IMPORTS[dst] and ref is None,'external')
                f['referent'] = label
            else:
                addr = relative[dst]
                f['referent'] = addr
                if addr in STORAGE:
                    constants[hex(addr)] = static(label,addr)
                elif dst in BOUNDARY:
                    target,tag = BOUNDARY[dst]
                    require(addr==target and tag in label and addr in frames,'boundary')
                else:
                    pending.append((addr,label))
            if k==9:
                require(slots.setdefault(label,dst)==dst,'inconsistent GOT')
            struct.pack_into('<i',placed,off,dst+a-va-off)
            fields.append(f)
        result = e.bp.compare(src,raw,fields)
        require(result['relocation_qualified'] and placed==raw,('placement',key))
        require(not e.bp.compare(src,bytes([raw[0]^1])+raw[1:],fields)['relocation_qualified'],'opcode')
        for i,f in enumerate(fields):
            bad = bytearray(raw)
            bad[f['offset']] ^= 1
            require(e.bp.compare(src,bad,fields)['relocation_qualified'] and bad!=placed,'redirect')
            require(not e.bp.compare(src,raw,fields[:i]+fields[i+1:])['relocation_qualified'],'omit')
        print(key,len(src),result['raw_equal_bytes'],len(fields))
        records[key] = dict(symbol=name,frame=frame,body=src.hex(),target=digest(raw),
                            raw_equal=result['raw_equal_bytes'],fields=fields,
                            unwind=e.unwind(node,frame,name,obj,sec))
    require(set(map(hex,STORAGE))<=constants.keys() and set(IMPORTS)<=set(slots.values()),'coverage')
    require(set(map(hex,BODIES)) == records.keys(), 'reachable bodies')
    require(set(BOUNDARY) <= set(slots.values()), 'boundary slots')
    require({k for k,v in records.items() if v['frame']['lsda']} ==
            {'0x5c9ad9a','0x5c74b90','0x5cad560','0x5ca5c70'}, 'LSDA sites')
    if joint:
        from style import measure
        style = measure(None,None,node,frames,relative,objects,out)['matches']
        require(records['0x5c9ad9a']['fields'] and any(
            f['destination']==0x64ec928 and f.get('referent')==0x5c9af30
            and f['symbol']==style['0x5c9af30']['symbol']
            for f in records['0x5c9ad9a']['fields']), 'hook to style')
        return dict(records=records, roots=sorted(roots),constants=constants,style=style)
    style = relative[0x64ec928]
    symbol, = [name for name in funcs if '19get_backtrace_style' in name]
    (obj,sec), = funcs[symbol]
    src = sec.data()
    raw = e.read(node,style,frames[style]['end']-style,'.text')
    fields = [dict(offset=o,width=4,kind=k,addend=a,symbol=s) for o,k,a,s,_ in e.relas(obj,sec)]
    require((len(src),len(raw))==(297,252) and all(f['addend']==-4 for f in fields),'style extent')
    require([f['offset'] for f in fields]==[19,103,120,143,161,177,279] and
            '19from_bytes_with_nul' in fields[1]['symbol'] and '6getenv' in fields[3]['symbol'],
            'style calls')
    require(raw[89:96].hex()=='488d9550feffff' and raw[96]==0xe8
            and e.destination(raw,style,97)==0x5c81950,'target getenv')
    print('unmatched',hex(style),len(src),len(raw),'CStr check retained')
    negative = dict(frame=frames[style],symbol=symbol,body=src.hex(),target=digest(raw),
                    fields=fields,source_length=len(src))
    return dict(records=records,roots=sorted(roots),constants=constants,unmatched=negative)


def differences(a, b, path=()):
    """Keep changed values from a relative to the named parent record b."""
    if a == b:
        return
    if isinstance(a, dict):
        require(a.keys() == b.keys(), ('keys',path))
        for key in sorted(a):
            yield from differences(a[key], b[key], path+(key,))
    elif isinstance(a, list):
        for i,(x,y) in enumerate(zip(a,b,strict=True)):
            yield from differences(x,y,path+(i,))
    else:
        symbol = path[-1]=='symbol' or (path[:2]==('admission','fields') and path[-1]==3)
        require(symbol or path==('diagnostic','bindings') or path[-2:]==('unwind',0),
                ('changed caller',path))
        yield [path,a]


def linked(base, lower, deps, node, frames, relative, prior, original):
    from iter import MATCH
    jem, = deps[0].glob('libtikv_jemallocator-*.rlib')
    flags = ['rustc','+1.95.0','--edition=2024','-Awarnings','-Copt-level=3',
             '-Coverflow-checks=yes','-Ccodegen-units=7','-Csave-temps','-Clto=thin',
             '-Cllvm-args=-import-instr-limit=85','--emit=link']
    for dep in deps:
        flags += ['-L','dependency='+str(dep)]
    for lib in ('big','tables','support'):
        filename = 'libsupport-cap.rlib' if lib=='support' else 'lib'+lib+'.rlib'
        flags += ['--extern',lib+'='+str(lower/filename)]
    flags += ['-L',str(lower),'--extern','tikv_jemallocator='+str(jem),'caps.rs']
    results = {}
    for split,key in enumerate(('lower','upper'),2):
        out = base/('retained-'+key)
        out.mkdir()
        for name in ('base','l1'):
            e.shutil.copytree(lower/name,out/name)
        e.shutil.copyfile(lower/'l1_map.rs',out/'l1_map.rs')
        src = (lower/'caps.rs').read_text(encoding="utf-8")
        if split==3:
            require(src.count('updates.iter().into_iter()')==1,'iterator')
            src = src.replace('updates.iter().into_iter()',MATCH)
        require(digest(src.encode())==prior['inputs'][-8 if split==2 else -4],'driver input')
        require(src.count('fn main() {')==1,'main')
        src = src.replace('fn main() {','fn main() {std::hint::black_box(std::env::var_os::<&str> as *const ());')
        (out/'caps.rs').write_text(src, encoding="utf-8")
        e.subprocess.run(flags,cwd=out,check=True)
        with contextlib.redirect_stdout(io.StringIO()):
            rebuilt = r.compare(out,node,frames,relative,split)
        changes = list(differences(json.loads(json.dumps(rebuilt)),prior[key]))
        print('joint',key,'import 85')
        result = follow(out,node,frames,relative,rebuilt,True)
        expected = list(original['roots'])
        if split==3:
            old, = [root for root in expected if root[:3]==('0x26dfa40',139,'0x64df830')]
            expected.remove(old)
            expected.append(('0x51d6f00',279,*old[2:]))
        require(result['roots']==sorted(expected),'allocation roots')
        for group,reference in (('records',original['records']),('style',original['alternate']['matches'])):
            require(result[group].keys()==reference.keys(),'shared set')
            for va,row in result[group].items():
                old = reference[va]
                require(row['body']==old['body'] and row['frame']==old['frame'],'same complete body')
                for f,g in zip(row['fields'],old['fields'],strict=True):
                    require(all(f[k]==g[k] for k in ('offset','width','kind','addend','destination')),
                            'same placement')
        results[key] = dict(driver=digest(src.encode()),caller_changes=changes,**result)
    return results


def run(cache):
    binary = e.BINARY_PATH.read_bytes()
    sha = digest(binary)
    prior = json.loads((PANIC/'records.json').read_bytes())
    require(sha == prior['node115'] == e.EXPECTED_BINARY_SHA256, 'node #115')
    print('RE-010 #3920 dex-registry node #115', sha)
    node = e.ELFFile(io.BytesIO(binary))
    frames = {f['start']:f for f in e.eh_frame_records(binary)[1]}
    relative = {o:a for o,t,a in struct.iter_unpack('<QQq',node.get_section_by_name('.rela.dyn').data())
                if t == 8}
    deps = (e.dependencies(cache), r.args.chrono_deps(cache), r.args.primitive_deps(cache))
    runs = []
    for attempt in range(2):
        with e.tempfile.TemporaryDirectory(dir=cache) as tmp:
            base = Path(tmp)
            _, inputs = e.build(base, deps[0], True, r.args.source(r.display.model(True), True),
                                *deps[1:], 16)
            out = base/'lower'
            out.mkdir()
            for name in ('caps.rs','l1_map.rs','libsupport-cap.rlib'):
                e.shutil.copyfile(base/name,out/name)
            for name in ('base','l1'):
                e.shutil.copytree(base/name,out/name)
            hashes = r.projected(out, deps, 2)
            require(inputs == prior['inputs'][:len(inputs)] and hashes == prior['inputs'][-8:-4],
                    'lower inputs')
            with contextlib.redirect_stdout(io.StringIO()):
                rebuilt = r.compare(out,node,frames,relative,2)
            require(json.loads(json.dumps(rebuilt)) == prior['lower'], 'caller comparison')
            print('build', attempt+1, 'VA length raw_equal fields')
            result = follow(out, node, frames, relative, rebuilt)
            rows = result['records']
            require(not rows.keys() & (rebuilt['operations'].keys() | rebuilt['records'].keys()),
                    'duplicate caller')
            counts = (len(result['roots']),len(rows),sum(len(v['body'])//2 for v in rows.values()),
                      sum(v['raw_equal'] for v in rows.values()),sum(len(v['fields']) for v in rows.values()))
            print('root fields, FDEs, bytes, raw equal, fields', *counts)
            require(counts == (23,23,1905,1609,91), 'totals')
            from style import measure
            result["alternate"] = measure(base,deps,node,frames,relative,objects)
            result["joint"] = linked(base,out,deps,node,frames,relative,prior,result)
            runs.append(dict(node115=sha,inputs=inputs+hashes,**result))
    require(runs[0] == runs[1], 'fresh build')
    return json.dumps(runs[0],sort_keys=True)+'\n'


if __name__ == '__main__':
    result = run(Path(sys.argv[1]).resolve())
    path = HERE/'records.json'
    if sys.argv[2:] == ['--write']:
        path.write_text(result, encoding="utf-8")
    require(path.read_text(encoding="utf-8") == result, 'records')
    print('PASS both links, caller comparison, placement and mutation controls')

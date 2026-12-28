"""RE-010 #3920. Compare the two callers and the common cleanup and vtable path."""
import os
import shutil
import subprocess
from tree import (BINARY_PATH, EXPECTED_BINARY_SHA256, HERE, ROOT, ELFFile, LINKS, STARTS,
                  PINS, bp, check_data, destination, digest, eh_frame_records, io, json,
                  Path, read, relas, require, sources, struct, sys, tempfile, unwind)

MODEL = HERE.parent/'RE-005-node115-error-drop-glue/candidate/src'
LOCK = HERE.parent/'RE-010-node115-error-drop-copies'


def dependencies(cache):
    # Same directory depth as the error-drop-copies verifier, for the local Cargo patches.
    require(cache.parent == ROOT/'work', 'supply work/<directory>')
    cache.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=cache) as tmp:
        model = Path(tmp)
        (model/'src').mkdir()
        for f in ('Cargo.toml','Cargo.lock'):
            shutil.copyfile(LOCK/f,model/f)
        for f in ('tags.rs','lib.rs'):
            shutil.copyfile(MODEL/f,model/'src'/f)
        subprocess.run(['cargo','+1.95.0','rustc','--release','--offline','--locked','--quiet',
                        '--','-Awarnings','--cfg','c44e0810'],cwd=model,check=True,
                       env=dict(os.environ,CARGO_HOME=str(cache/'cargo'),CARGO_BUILD_JOBS='5',
                                CARGO_TARGET_DIR=str(cache/'error-target')))
    return cache/'error-target/release/deps'


def build(out, deps, expanded, model=None, chrono=None, primitive=None, support_units=None):
    inputs = sources(out)
    lookup = out/'l1/src/dex_registry/clearinghouses.rs'
    if expanded:
        shutil.copyfile(HERE/'lookup.rs',lookup)
    src = out/'caps.rs'
    src.write_text(src.read_text(encoding="utf-8").replace('#[global_allocator]', 'mod allocator { #[global_allocator]')
                   .replace('= tikv_jemallocator::Jemalloc;', '= tikv_jemallocator::Jemalloc; }'), encoding="utf-8")
    tags = (MODEL/'tags.rs').read_text(encoding="utf-8").replace('pub enum Error {','#[repr(u16)] pub enum L1Error {')
    tags = tags.replace(',E342,',',UnknownPdi,').replace('E0([u64; 11])','E0([u128; 6])')
    support = out/'support.rs'
    support.write_text(model if model is not None else tags+'\n'+(HERE/'format.rs').read_text(encoding="utf-8"), encoding="utf-8")
    def external(lib):
        path, = deps.glob('lib'+lib+'-*.rlib')
        return ['--extern',lib+'='+str(path)]
    flags = ['rustc','+1.95.0','-Copt-level=3','-Coverflow-checks=yes','-L','dependency='+str(deps)]
    libs = sum((external(lib) for lib in ('anyhow','rmp_serde','bytes','serde_json')),[])
    if chrono is not None:
        flags += ['-L','dependency='+str(chrono)]
        lib, = chrono.glob('libchrono-*.rlib')
        libs += ['--extern','chrono='+str(lib)]
    if primitive is not None:
        flags += ['-L','dependency='+str(primitive)]
        lib, = primitive.glob('libprimitive_types-*.rlib')
        libs += ['--extern','primitive_types='+str(lib)]
    units = ['-Ccodegen-units='+str(support_units)] if support_units else []
    subprocess.run(flags+libs+units+['--edition=2021','--crate-type=rlib','-Awarnings','-Cembed-bitcode=yes',
                               'support.rs','-o','libsupport-cap.rlib'],cwd=out,check=True)
    subprocess.run(flags+external('tikv_jemallocator')+['--edition=2024','--extern','support=libsupport-cap.rlib',
                   '-Ccodegen-units=16','-Csave-temps','-Clto=thin','--emit=link','caps.rs'],cwd=out,check=True)
    funcs = {}
    patterns = ['caps.caps.*.rcgu.o','caps.libsupport-cap.*.rcgu.o']
    if primitive is not None:
        patterns.extend(['caps.chrono-*.rcgu.o','caps.primitive_types-*.rcgu.o','caps.core-*.rcgu.o'])
    for pattern in patterns:
        for path in out.glob(pattern):
            obj = ELFFile(io.BytesIO(path.read_bytes()))
            for s in obj.get_section_by_name('.symtab').iter_symbols():
                if s['st_info']['type']=='STT_FUNC' and s['st_size']:
                    if pattern.startswith('caps.core-') and not any(part in s.name for part in
                            ('4core3fmt5write','3num3impy','3num3impm','3fmt5floatd',
                             'DebugList5entry','DebugStruct5field','PadAdapter',
                             '9Formatter3pad','9Formatter12pad_integral','do_count_chars',
                             '3num3implNtB9_7Display3fmt','float_to_decimal_common_',
                             'grisu','dragon','6bignum','9panicking','16slice_index_fail',
                             '3fmtRyNtB6_5Debug','3fmtRDNtB6_5Debug','3fmtReNtB6_7Display',
                             '9ArgumentsNtB5_7Display','panicking5panic','panicking18panic_bounds_check',
                             'digits_to_dec_str','write_formatted_parts','pad_formatted_parts')):
                        continue
                    sec = obj.get_section(s['st_shndx'])
                    require(s['st_value']==0 and s['st_size']==sec.data_size,'extent')
                    funcs.setdefault(s.name,[]).append((obj,sec))
    return funcs, inputs+[digest(p.read_bytes()) for p in (src,lookup,support,LOCK/'Cargo.lock',LOCK/'Cargo.toml')]


def tables(obj, sec, node, links):
    # The four PC-relative table operands refer into one object section.
    region, = {r[4].name for r in links if r[1]==2}
    table = obj.get_section_by_name(region)
    cells = relas(obj,table)
    require(table.data()==bytes(900) and [r[0] for r in cells]==list(range(0,900,4)), '225 cells')
    bases = sorted(r[2]+4 for r in links if r[1]==2)
    require(bases==[0,624,728,872],'table order')
    entries = []
    for off,kind,add,s,ref in cells:
        require(kind==2 and ref.name==sec.name,'jump-table target')
        base = max(x for x in bases if x<=off)
        delta = add-(off-base)
        require(0<=delta<sec.data_size,'case range')
        entries.append(0x44e0810 + delta - (0x7cfc80 + base))
    placed = struct.pack('<225i',*entries)
    raw = read(node,0x7cfc80,900,'.rodata')
    require(placed==raw and placed!=read(node,0x7cfc84,900,'.rodata'),'table placement')
    return entries


def compare(node,frames,relative,funcs,display_size=70):
    def symbol(part):
        name, = (k for k in funcs if part in k)
        return name

    def definition(name):
        (obj,sec), = funcs[name]
        return obj,sec

    root = symbol('5apply17h')
    obj,sec = definition(root)
    require(sec.data()==(HERE.parent/'RE-010-dex-cap-apply/bodies.bin').read_bytes(),'parent')
    refs = {r[0]:r for r in relas(obj,sec)}
    check_data(obj,node,refs)
    drop,debug = relas(obj,refs[0x2f6][4])
    names = {va:root for va in STARTS}
    names[0x44e0810] = drop[3].removeprefix('.text.')
    names[0x46ef6d0] = debug[3].removeprefix('.text.')
    names[0x44e1180] = symbol('drop_in_place$LT$std..io..error..Error')
    names[0x44e41b0] = symbol('drop_in_place$LT$support..tm..T')
    # The full Display build pools the two-byte Debug template in rodata.
    unit,text = definition(names[0x46ef6d0])
    tab = unit.get_section_by_name('.rela'+text.name)
    symtab = unit.get_section(tab['sh_link'])
    debug_links = []
    for i,r in enumerate(tab.iter_relocations()):
        sym = symtab.get_symbol(r['r_info_sym'])
        ndx = sym['st_shndx']
        section = unit.get_section(ndx) if isinstance(ndx,int) else None
        offset = sym['st_value']
        if i==1:
            require(section.name.startswith('.rodata') and sym['st_size']==2,'template extent')
            template = section.data()[offset:offset+2]
        else:
            require(offset==0,'Debug function offset')
        debug_links.append((r['r_offset'],r['r_info_type'],r['r_addend'],
                            sym.name or section.name,section))
    adapter = debug_links[0][3].removeprefix('.text.')
    require('$$RF$T$u20$as$u20$core..fmt..Display' in adapter, 'reference adapter')
    names[0x46dd810] = adapter
    require('support..L1Error' in names[0x44e0810] and 'Debug' in names[0x46ef6d0], 'vtable type')
    addresses = dict(LINKS)
    addresses.update({0x64df6f0:0x1680500,0x64e28a0:0x46ef710})
    require(all(relative[a]==v for a,v in addresses.items()),'RELATIVE')
    free, resume = 0x64df4a0,0x63f0a50
    io_drop, inner = 0x44e1180,0x44e41b0
    edges = {va:[v[i+2] for v in PINS.values()] for i,va in enumerate(STARTS)}
    edges.update({0x44e0810:[0x7cfc80,0x7cfef0,free,free,io_drop,free,0x7cffe8,io_drop,
                            0x7cff58,io_drop,inner,free,free,inner,free,resume],
                  io_drop:[free]*4+[resume],inner:[free]*3+[resume],
                  0x46ef6d0:[0x46dd810,0x43b857,0x64df6f0],0x46dd810:[0x64e28a0]})
    records = {}
    for va,name in names.items():
        obj,sec = definition(name)
        frame = frames[va]
        raw = read(node,va,frame['end']-va,'.text')
        src = sec.data()
        links = debug_links if va==0x46ef6d0 else relas(obj,sec)
        fields = [dict(offset=o,kind=k,width=4,addend=a) for o,k,a,s,t in links]
        require(len(src)==len(raw) and len(links)==len(edges[va]),'whole function')
        comp = bp.compare(src,raw,fields)
        require(comp['relocation_qualified'],'unmasked difference')
        require(not bp.compare(src,raw,fields[1:])['relocation_qualified'],'missing field')
        require(not bp.compare(src,bytes([raw[0]^1])+raw[1:],fields)['relocation_qualified'],'opcode')
        placed = bytearray(src)
        for (pos,k,add,s,t),dst in zip(links,edges[va]):
            require(k in (2,4,9) and src[pos:pos+4]==bytes(4),'RELA')
            if va in STARTS:
                require(k==PINS[pos][1],'parent field')
            if dst in names:
                require(s.removeprefix('.text.')==names[dst],'wrong direct symbol')
            if dst==free:
                require(k==9 and s=='_rjem_sdallocx','allocator')
            if dst==resume:
                require(k==4 and s=='_Unwind_Resume','unwind')
            if va==0x44e0810 and k==2:
                require(dst==0x7cfc80+add+4,'table addend')
            else:
                require(add==-4,'addend')
            if dst==0x43b857:
                require(k==2 and template==read(node,dst,2,'.rodata')==b'\xc0\x00','template')
            if dst==0x64df6f0:
                require(k==9 and s.endswith('fmt5write'),'writer')
            if dst==0x64e28a0:
                require(k==9 and 'support..L1Error' in s and 'Display' in s,'Display GOT')
                display = definition(s)[1]
                require(display.data_size==display_size and frames[0x46ef710]['end']-0x46ef710==14879,'Display extent')
            struct.pack_into('<i',placed,pos,dst-va-pos-4)
            bad = bytearray(raw)
            bad[pos] ^= 1
            require(bp.compare(src,bad,fields)['relocation_qualified'] and
                    destination(bad,va,pos)!=dst,'redirect')
        require(placed==raw,'placed bytes')
        rec = dict(symbol=name,frame=frame,body=src.hex(),target=digest(raw),fields=fields,
                   destinations=list(map(hex,edges[va])),raw_equal=comp['raw_equal_bytes'],
                   unwind=unwind(node,frame,name,obj,sec))
        if va==0x44e0810:
            rec['cases'] = tables(obj,sec,node,links)
        records[hex(va)] = rec
    return records


def run(cache):
    raw = BINARY_PATH.read_bytes()
    require(digest(raw)==EXPECTED_BINARY_SHA256,'node #115')
    node = ELFFile(io.BytesIO(raw))
    frames = {r['start']:r for r in eh_frame_records(raw)[1]}
    relative = {off:add for off,info,add in struct.iter_unpack('<QQq',
                node.get_section_by_name('.rela.dyn').data()) if info==8}
    deps = dependencies(cache)
    results = []
    print(EXPECTED_BINARY_SHA256)
    for expanded in (False,True,True):
        with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
            funcs,inputs = build(Path(tmp),deps,expanded)
            if not expanded:
                (obj,sec), = next(v for k,v in funcs.items() if '5apply17h' in k)
                require(sec.data_size==844,'ok_or control')
                negative = dict(inputs=inputs,source=digest(sec.data()),length=sec.data_size)
                print('ok_or',negative['length'],negative['source'])
                continue
            results.append(dict(inputs=inputs,matches=compare(node,frames,relative,funcs)))
    a,b = results
    require(a==b,'repeat')
    for va,r in a['matches'].items():
        print(va,len(r['body'])//2,r['raw_equal'],len(r['fields']),
              [len(u)//2 if u else 0 for u in r['unwind']])
    print('Display',hex(0x46ef710),70,frames[0x46ef710]['end']-0x46ef710)
    return json.dumps(dict(node115=EXPECTED_BINARY_SHA256,control=negative,**a),sort_keys=True)+'\n'


if __name__=='__main__':
    result = run(Path(sys.argv[1]).resolve())
    path = HERE/'error.json'
    if sys.argv[2:]==['--write']:
        path.write_text(result, encoding="utf-8")
    require(result==path.read_text(encoding="utf-8"),'error replay')
    print('PASS 225 cases, two builds, opcode, redirect, missing field, table shift')

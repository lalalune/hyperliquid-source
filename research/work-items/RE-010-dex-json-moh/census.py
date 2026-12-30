"""RE-010 #3920, pretty JSON MainOrHip3 writer. Compile only, no probe execution."""
import io
import json
import os
from pathlib import Path
import runpy
import struct
import sys
import tempfile
import types

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
PARENT = ROOT / 'research/work-items/RE-010-dex-moh'
WINDOW_PREFIX = 'node115-dex-json-moh-'
VA, END, CALLER = 0x449f3b0, 0x449f7b7, 0x44f3d00
PREFIX = '/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json'


def build_delta(records, bodies_sha, census_sha):
    row, = records
    base = HERE.relative_to(ROOT).as_posix()
    body, doc = base+'/bodies.bin', base+'/census.json'
    window = dict(id=WINDOW_PREFIX+'449f3b0', component='dex-registry',
                  label='MainOrHip3 pretty JSON writer (0x449f3b0)',
                  target='node115', start=VA, end=END, evidence=doc,
                  target_body_sha256=row['target_body_sha256'],
                  source=dict(path=body, encoding='binary', offset=0, length=END-VA,
                              body_sha256=row['source_body_sha256']),
                  source_kind='first-party clean-room rebuild',
                  boundary_basis='Complete #115 FDE and rustc 1.95.0 ThinLTO DexMetadata STT_FUNC',
                  relocations=dict(path=doc, pointer=['records', 0, 'relocations']))
    return dict(evidence_sha256={body:bodies_sha, doc:census_sha}, windows=[window])


def stage(path, named):
    parent.stage(path)
    main = path/'src/main.rs'
    src = main.read_text(encoding="utf-8").replace('#[derive(Serialize)]\npub enum DexMetadata','pub enum DexMetadata')
    start, end = src.index('pub enum DexMetadata'), src.index('pub struct Keys')
    src = src[:start]+''.join(line for line in src[start:end].splitlines(True)
                              if 'skip_serializing_if' not in line)+src[end:]
    src = src.replace('fn main() {', '''fn main() {
    core::hint::black_box(ss_count as fn(&Option<Hip3StarState>) -> usize);''')
    impl = (HERE/'metadata.rs').read_text(encoding="utf-8")
    if named:
        impl = impl.replace('match self {','let finished = match self {').replace(
            '}\n        .end()', '};\n        finished.end()')
        require('finished.end()' in impl, 'negative control edit')
    main.write_text(src+impl, encoding="utf-8")
    return parent.digest(main.read_bytes())


def candidate(funcs, marker, size):
    name, = [n for n,(_,s) in funcs.items() if marker in n and s.data_size==size]
    return name


def setup():
    global parent, require
    load = runpy.run_path(str(PARENT/'census.py'))['load_support']
    load()
    parent = types.SimpleNamespace(**load.__globals__)
    require = parent.require
    vendor = ROOT / 'src/node-runtime/vendor/serde_json-1.0.154'
    os.environ['CARGO_ENCODED_RUSTFLAGS'] = '\x1f'.join(
        ['-C','save-temps','--remap-path-prefix='+str(vendor)+'='+PREFIX])


def objects(cache):
    for p in sorted((cache/'release/deps').glob('dex_codec115-*.dex_codec115.*.rcgu.o')):
        yield parent.ELFFile(io.BytesIO(p.read_bytes()))


def data_symbol(obj, sec, off, units):
    table = obj.get_section_by_name('.rela'+sec.name)
    r, = [r for r in table.iter_relocations() if r['r_offset']==off]
    sym = obj.get_section(table['sh_link']).get_symbol(r['r_info_sym'])
    if sym['st_shndx']=='SHN_UNDEF':
        (obj,sym), = [(o,s) for o in units for s in o.get_section_by_name('.symtab').iter_symbols()
                   if s.name==sym.name and s['st_shndx']!="SHN_UNDEF"]
    return obj, obj.get_section(sym['st_shndx']), sym

CALLS = {
    0x43ce100:'serialize_struct_variant', 0x4652bb0:'serialize_entry', 0x4651bc0:'serialize_entry',
    0x4713ba0:'serialize_key', 0x4229a80:'..Guard', 0x449e340:'..Hip3Limits',
    0x449ea90:'..Hip3Schema', 0x449dfe0:'..Hip3State', 0x45016b0:'SerializeStructVariant$GT$3end',
    0x43bd910:'do_reserve_and_handle', 0x45014a0:'serialize_field', 0x4501170:'serialize_field',
    0x45015a0:'serialize_field', 0x4501520:'serialize_field',
}


def measure(node,frames,funcs,units):
    from tree import literal
    rel = {off:add for off,info,add in struct.iter_unpack('<QQq',
           node.get_section_by_name('.rela.dyn').data()) if info==8}
    require(frames[VA]['end']==END and frames[CALLER]['end']==CALLER+201, 'extents')
    wrapper = candidate(funcs,'7put_moh17h',201)
    caller = parent.compare(node,frames,CALLER,wrapper,*funcs[wrapper])
    edge, = [f for f in caller['relocations'] if f['offset']==91]
    require(edge['base']==VA and edge['kind']==4 and
            parent.read(node,CALLER+90,1,'.text')==b'\xe8','incoming field call')
    name = edge['symbol'].removeprefix('.text.')
    require(name==candidate(funcs,'DexMetadata',1031),'writer symbol')
    obj,sec = funcs[name]
    row = parent.compare(node,frames,VA,name,obj,sec)
    row.update(start=VA,end=END,source_offset=0)
    require('unwind' in row and len(row['relocations'])==35,'writer comparison')
    helpers, constants = {}, {}
    panic = 'internal error: entered unreachable code'
    for item, fn in [(caller,wrapper),(row,name)]:
        o,s = funcs[fn]
        for f in item['relocations']:
            off,k,addr = f['offset'],f['kind'],f['base']
            key = hex(addr)
            symbol = f['symbol'].removeprefix('.text.')
            require(f['addend']==-4,'addend')
            if k==2:
                u,section,sym = data_symbol(o,s,off,units)
                if addr in (0x648de40,0x6493ad0):
                    location = literal(u,section,node,addr,rel)
                    line = 747 if addr==0x648de40 else 664
                    require(location==[PREFIX+'/src/ser.rs',line,42,'0x449ad3'],'panic Location')
                    constants[key] = location
                else:
                    start = sym['st_value']
                    size = sym['st_size'] or section.data_size
                    data = section.data()[start:start+size]
                    expected = panic if addr in (0x7d247d,0x7db8e6) else parent.KEYS[addr]
                    require(data==expected.encode()==parent.read(node,addr,size,'.rodata'),'rodata')
                    require(bytes([data[0]^1])+data[1:]!=parent.read(node,addr,size,'.rodata'),'mutation')
                    constants[key] = data.decode()
            elif k==9:
                needle,target = {0x64df730:('panicking5panic',0x1680e60),
                                 0x64e0b08:('Error6syntax',0x5c54800)}[addr]
                require(needle in symbol and rel[addr]==target and target in frames,'GOT')
                constants[key] = [symbol,hex(target)]
            elif addr!=VA:
                require(k==4 and s.data()[off-1]==0xe8 and CALLS[addr] in symbol,'call')
                if key not in helpers:
                    helpers[key] = parent.compare(node,frames,addr,symbol,*funcs[symbol])
                require(helpers[key]['symbol']==symbol,'repeated edge')
    require(set(helpers)==set(map(hex,CALLS)),'callee set')
    print('wrapper',hex(CALLER),caller['comparison']['raw_equal_bytes'],201,'call',hex(CALLER+90))
    print('writer',hex(VA),row['comparison']['raw_equal_bytes'],1031,'outside',
          row['comparison']['equal_non_relocation_bytes'],'fields',len(row['relocations']))
    for key,r in sorted(helpers.items()):
        print('callee',key,r['source_length'],r['frame']['end']-int(key,16),
              r.get('comparison',{}).get('raw_equal_bytes','-'),'qualifies' if 'unwind' in r else 'gap')
    return dict(records=[row],caller=caller,helpers=helpers,constants=constants),sec.data()


def run():
    setup()
    raw = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(parent.digest(raw)==parent.NODE_SHA,'node #115')
    node = parent.ELFFile(io.BytesIO(raw))
    frames = {r['start']:r for r in parent.eh_frame_records(raw)[1]}
    print('RE-010 #3920 dex-registry node #115',parent.NODE_SHA)
    builds = []
    for i in (1,2):
        with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
            path,cache = Path(tmp)/'driver',Path(tmp)/'cache'
            source = stage(path,False)
            funcs = parent.build(path,cache)
            print('build',i)
            builds.append(measure(node,frames,funcs,list(objects(cache))))
            if i==1:
                ctl = Path(tmp)/'control'
                negative = stage(ctl,True)
                bad = parent.build(ctl,cache)
                name = candidate(bad,'DexMetadata',1031)
                miss = parent.compare(node,frames,VA,name,*bad[name])
                diffs = miss['comparison']['non_relocation_difference_offsets']
                require(diffs==[13,797,802,813],'named compound')
                print('named compound control',diffs)
    require(builds[0]==builds[1],'fresh builds')
    doc,body = builds[0]
    doc.update(target=parent.NODE_SHA,source=source,control_source=negative,negative=miss,
               parent_manifest=parent.digest((PARENT/'MANIFEST.sha256').read_bytes()))
    for name,data in [('census.json',(json.dumps(doc,sort_keys=True)+'\n').encode()),('bodies.bin',body)]:
        if sys.argv[1:]==['--write']:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes()==data,name)
    print('PASS caller, writer, keys, panic locations, unwind, controls and two fresh builds')


if __name__=='__main__':
    run()

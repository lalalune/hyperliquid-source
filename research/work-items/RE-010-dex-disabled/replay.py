"""RE-010 #3920. Identify the 710-byte decoder by both EnumAccess seeds."""
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import sys
import tempfile
import types

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
ITEMS = ROOT/'research/work-items'
PARENT = ITEMS/'RE-001-i3925-p01-unit-enum-json-2'
p = types.SimpleNamespace(**runpy.run_path(str(PARENT/'packet.py')))
sys.path.insert(0,str(ITEMS/'RE-010-dex-cap-tree'))
from tree import ELFFile, bp, eh_frame_records, require, unwind, relas, destination

A = 0x2bc44a0
VISITOR = 0x2b954f0
NAMES = [b'Na', b'UserDisabled', b'ValidatorDisabled', b'm']


def compile_driver(tmp, control=False):
    dest = tmp/'enum/harness'
    source = dest/'src/main.rs'
    if not control:
        shutil.copytree(PARENT/'harness',dest)
    extra = (HERE/'state.rs').read_text(encoding="utf-8")
    if control:
        extra = extra.replace('rename = "m"','rename = "x"')
    src = (PARENT/'harness/src/main.rs').read_text(encoding="utf-8")
    src = src.replace('fn main() {',extra+'\nfn main() {')
    src = src.replace('    let p: P =','    std::hint::black_box(serde_json::from_str::<Hip3State>(&a[1]).unwrap());\n    let p: P =')
    source.write_text(src, encoding="utf-8")
    flags = '-Csave-temps --remap-path-prefix='+str(ROOT/'src/global-constants/vendor/serde_json-1.0.152')
    env = dict(os.environ, CARGO_NET_OFFLINE='true', CARGO_TARGET_DIR=str(tmp/'target'),
               RUSTFLAGS=flags+'=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json')
    env.pop('CARGO_ENCODED_RUSTFLAGS',None)
    subprocess.run(['cargo','+1.95.0','build','--release','--offline','--locked','-j5'],
                   env=env,cwd=dest,check=True)
    return tmp/'target/release/deps'


def by_size(build,size):
    item, = [(o,f) for o in build.objs for f in o.funcs if 'DisabledState' in f[0] and len(f[1])==size]
    return item


def measure(tmp):
    deps = compile_driver(tmp)
    shutil.copyfile(HERE/'plan.json',tmp/'plan.json')
    p.write(tmp,deps)
    p.verify(tmp,deps)
    target,build = p.Target(),p.Build(deps)
    node = ELFFile(io.BytesIO(target.raw))
    frames = {r['start']:r for r in eh_frame_records(target.raw)[1]}
    units,objects = {},[]
    for path in sorted(deps.glob('en-*.rcgu.o')):
        if not path.with_suffix('.thin-lto-after-pm.bc').exists():
            continue
        u = ELFFile(io.BytesIO(path.read_bytes()))
        objects.append(u)
        for sym in u.get_section_by_name('.symtab').iter_symbols():
            if sym['st_info']['type']=='STT_FUNC' and isinstance(sym['st_shndx'],int):
                units[sym.name] = (u,u.get_section(sym['st_shndx']))
    links = {}
    def follow(a,obj,fn):
        name,src,fields,_,_ = fn
        ref = p.resolve(target,build,obj,fn,a)
        require(all('!' not in f[5] for f in ref),'unresolved data')
        rel = [dict(offset=i,kind=k,addend=add,width=4) for i,k,_,add in fields]
        tgt = target.read(a,frames[a]['end']-a)
        cmp = bp.compare(src,tgt,rel)
        require(cmp['relocation_qualified'] and src==units[name][1].data(),'body')
        for j in range(len(rel)):
            require(not bp.compare(src,tgt,rel[:j]+rel[j+1:])['relocation_qualified'],'omitted field')
        eh = unwind(node,frames[a],name,*units[name])
        print(hex(a),len(src),cmp['raw_equal_bytes'],cmp['non_relocation_bytes'],'CFI and LSDA OK')
        links[hex(a)] = dict(frame=frames[a],unwind=eh,comparison=cmp,
                             source=p.sha(src),target=p.sha(tgt),references=ref)
        return {i:(label,va) for i,_,_,label,va,_ in ref}

    def edge(refs,i,a):
        label,dest = refs[i]
        require(dest==a and len(build.by_name[label])==1,'destination')
        return follow(a,*build.by_name[label][0])

    def expected(label,site,table,method,literal,text):
        # Join the single method in each Expected vtable through its object relocation.
        obj,sec = units[label]
        (_,kind,add,_,data), = [r for r in relas(obj,sec) if r[0]==site]
        require((kind,add)==(2,-4) and data.data()==target.read(table,32)==struct.pack('<4Q',0,0,1,0),
                'Expected vtable')
        (at,k,a,fn,_), = relas(obj,data)
        require((at,k,a)==(24,1,0) and target.rel[table+24]==method and 'Expected$GT$3fmt' in fn,'fmt')
        obj,sec = units[fn]
        (off,k,a,symbol,item), = relas(obj,sec)
        if item is None:
            (u,sym), = [(u,s) for u in objects for s in u.get_section_by_name('.symtab').iter_symbols()
                        if s.name==symbol and isinstance(s['st_shndx'],int)]
            require(sym['st_value']==0 and sym['st_size']==len(text),'cross-unit constant')
            item = u.get_section(sym['st_shndx'])
        require((off,k,a)==(14,2,-4) and item.data()==text==target.read(literal,len(text)),'fmt text')
        raw = target.read(method,frames[method]['end']-method)
        cmp = bp.compare(sec.data(),raw,[dict(offset=off,kind=k,width=4,addend=a)])
        require(cmp['relocation_qualified'] and destination(raw,method,off)==literal,'fmt body')
        eh = unwind(node,frames[method],fn,obj,sec)
        links[hex(method)] = dict(frame=frames[method],unwind=eh,comparison=cmp,table=table,
                                  literal=literal,text=text.decode(),source=p.sha(sec.data()),target=p.sha(raw))
        print(hex(table),hex(method),hex(literal),text.decode())

    root = by_size(build,710)
    call = follow(A,*root)
    first = edge(call,120,0x1e204c0)
    second = edge(call,211,0x1df0260)
    require(len({call[i] for i in (244,334,359,386)})==1,'shared unit_variant')
    unit = edge(call,244,0x1e3e7c0)
    require(first[238][1]==0x6423fa0 and unit[251][1]==0x6424400,'Expected slots')
    expected(call[120][0],238,0x6423fa0,0x2c7ccc0,0x7d08b6,b'variant identifier')
    expected(call[244][0],251,0x6424400,0x26a1760,0x459e48,b'unit')
    require(first[202]==second[176] and 'DisabledState' in first[202][0], 'seed convergence')
    field = edge(first,202,VISITOR)
    require(field[157][1]==0x644cbe8,'name table')
    for j,text in enumerate(NAMES):
        slot = 0x644cbe8+j*16
        require(struct.unpack('<Q',target.read(slot+8,8))[0]==len(text)
                and target.read(target.rel[slot],len(text))==text,'wire spelling')
        print(hex(slot),hex(target.rel[slot]),text.decode())
    caller = frames[0x1e53280]
    for i in (0x1e538b9,0x1e53add):
        b = target.read(i,5)
        require(caller['start']<=i and i+5<=caller['end'] and b[0]==0xe8
                and i+5+struct.unpack_from('<i',b,1)[0]==A,'Hip3State edge')
        print('parent',hex(i),b.hex())
    control = p.Build(compile_driver(tmp,True))
    _,wrong = by_size(control,710)
    require(p.same_function(target,wrong,A),'wrong spelling still matches outer code')
    _,bad = by_size(control,199)
    require(not p.same_function(target,bad,VISITOR),'wrong spelling must fail visitor')
    print('renamed m to x: decoder still qualifies, visitor rejected')
    (tmp/'edges.json').write_text(json.dumps(links,sort_keys=True,separators=(',',':'))+'\n', encoding="utf-8")


if __name__=='__main__':
    print('node #115',p.SHA)
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as folder:
        dest = Path(folder)
        measure(dest)
        for name in ('census.json','bodies.bin','edges.json'):
            data = (dest/name).read_bytes()
            if sys.argv[1:]==['--write']:
                (HERE/name).write_bytes(data)
            else:
                require(not sys.argv[1:] and (HERE/name).read_bytes()==data,name)

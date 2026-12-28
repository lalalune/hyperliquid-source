"""RE-010 #3920. Resolve the d operand of three PerpDexKeyTracker JSON parents."""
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

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
ITEMS = ROOT/'research/work-items'
PROBE = ITEMS/'RE-007-node115-dex-registry-rmp-key-tracker/probe'
WINDOW_PREFIX = 'node115-dex-key-decay-'
PAIRS = [(0x2752560,0x2751a50), (0x4207c20,0x4207750), (0x4d73520,0x4d72a90)]
SITES = [
    [0x5f6d13,0x26077c0,0x27513e0,0x5f66ce,0x2590810,0x5f66cc,0x25a16e0,
     0x5f67b3,0x25a2440,0x5f679a,0x25a2440,0x282d950,0x64e0b08,0x231e050,
     0x5f2167,0x6433bb0,0x64df730,0x231e050,0x643b6d0,0x64df520],
    [0x7c8a30,0x4713ba0,0x4207110,0x7c89f4,0x4648c20,0x7c8432,0x4643ed0,
     0x7c8a31,0x4649840,0x7c8a32,0x4649840,0x4308380,0x64e0b08,0x43bd910,
     0x7db8e6,0x6493ad0,0x64df730,0x43bd910,0x6484888,0x64df520],
    [0x916814,0x510d230,0x4d72960,0x9160e2,0x507d670,0x9169d6,0x509f0d0,
     0x916a25,0x5072220,0x9166b7,0x5072220,0x4e0b200,0x64e0b08,0x5963a10,
     0x91c251,0x64a1eb8,0x64df730,0x5963a10,0x649cec8,0x64df520],
]


def build_delta(records, bodies_sha, census_sha):
    r, = records
    base = HERE.relative_to(ROOT).as_posix()
    body, doc = base+'/bodies.bin', base+'/census.json'
    row = dict(id=WINDOW_PREFIX+'2751a50', component='dex-registry', target='node115',
               label='PerpDexKeyTracker nested JSON record d (0x2751a50)', evidence=doc,
               start=r['start'], end=r['end'], target_body_sha256=r['target_body_sha256'],
               source=dict(path=body, encoding='binary', offset=0, length=r['end']-r['start'],
                           body_sha256=r['source_body_sha256']),
               source_kind='first-party clean-room rebuild',
               boundary_basis='Complete #115 FDE and rustc 1.95.0 ThinLTO KeyDecay STT_FUNC',
               relocations=dict(path=doc, pointer=['records',0,'relocations']))
    return dict(evidence_sha256={body:bodies_sha, doc:census_sha}, windows=[row])


def stage(tmp):
    path = tmp/'probe'
    shutil.copytree(PROBE,path)
    toml = (path/'Cargo.toml.in').read_text(encoding="utf-8").replace('@ROOT@',str(ROOT))
    toml = toml.replace('@RMPS@',str(ROOT/'src/node-runtime/vendor/rmp-serde-1.3.0'))
    toml = toml.replace('node-runtime/vendor/itoa-1.0.19','node115-risk-question-entry/vendor/itoa-1.0.11')
    (path/'Cargo.toml').write_text(toml, encoding="utf-8")
    lock = path/'Cargo.lock'
    old = 'name = "itoa"\nversion = "1.0.19"'
    if lock.read_text(encoding="utf-8").count(old)!=1:
        raise ValueError('itoa lock')
    lock.write_text(lock.read_text(encoding="utf-8").replace(old,old.replace('1.0.19','1.0.11')), encoding="utf-8")
    main = path/'src/main.rs'
    src = main.read_text(encoding="utf-8")
    a = src.index('#[derive(Serialize)]\npub struct KeyDecay')
    b = src.index('#[derive(Serialize)]\npub struct PerpDexKeyTracker',a)
    src = src[:a]+(HERE/'decay.rs').read_text(encoding="utf-8")+src[b:]
    main.write_text(src.replace('fn main() {','fn main() {\n    std::hint::black_box(flag_count as fn(&bool) -> usize);'), encoding="utf-8")
    return path


def measure(cache):
    setup = runpy.run_path(str(ITEMS/'RE-010-dex-json-moh/census.py'))['setup']
    setup()
    j = types.SimpleNamespace(**setup.__globals__)
    m = j.parent
    from tree import literal, require
    raw = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(m.digest(raw)==m.NODE_SHA,'node #115')
    node = m.ELFFile(io.BytesIO(raw))
    frames = {r['start']:r for r in m.eh_frame_records(raw)[1]}
    relative = {o:a for o,t,a in struct.iter_unpack('<QQq',node.get_section_by_name('.rela.dyn').data()) if t==8}
    units = [m.ELFFile(io.BytesIO(p.read_bytes())) for p in sorted((cache/'release/deps').glob('dex_codec115-*.rcgu.o'))]
    funcs = {}
    for obj in units:
        for sym in obj.get_section_by_name('.symtab').iter_symbols():
            if sym['st_info']['type']=='STT_FUNC' and isinstance(sym['st_shndx'],int):
                funcs[sym.name] = (obj,obj.get_section(sym['st_shndx']),sym)

    def compare(addr,name):
        obj,sec,sym = funcs[name]
        require(sym['st_value']==0 and sym['st_size']==sec.data_size, 'extent')
        row = m.compare(node,frames,addr,name,obj,sec)
        require('unwind' in row, (hex(addr),name,row.get('source_length')))
        c = row['comparison']
        print(hex(addr),c['bytes'],'raw',c['raw_equal_bytes'],'outside',c['equal_non_relocation_bytes'],
              '/',c['non_relocation_bytes'],'fields',len(row['relocations']),'unwind OK')
        return row

    parent, = [n for n,(_,s,_) in funcs.items() if 'PerpDexKeyTracker' in n and s.data_size==675]
    rows,helpers = [],{}
    print('node #115',m.NODE_SHA)
    for (a,v),sites in zip(PAIRS,SITES,strict=True):
        caller = compare(a,parent)
        edge, = [f for f in caller['relocations'] if f['offset']==172]
        n = edge['symbol']
        require('KeyDecay' in n and edge['base']==v and edge['kind']==4 and edge['addend']==-4
                and bytes.fromhex(caller['object'])[171]==0xe8,'d edge')
        obj,sec,_ = funcs[n]
        row = compare(v,n)
        require([f['base'] for f in row['relocations']]==sites and len(sec.data())==501,'observed operands')
        row.update(start=v,end=frames[v]['end'],source_offset=0,caller=caller)
        data = {}
        for f in row['relocations']:
            off,k,base,sym = (f[key] for key in ('offset','kind','base','symbol'))
            require(f['addend']==-4,'addend')
            if k==2:
                u,item,_ = j.data_symbol(obj,sec,off,units)
                got = literal(u,item,node,base,relative)
                if off in (434,491):
                    expected = [j.PREFIX+'/src/ser.rs',664 if off==434 else 2022,42 if off==434 else 9,'0x449ad3']
                else:
                    expected = [{84:'m',182:'n',224:'r',276:'k',316:'c',427:'internal error: entered unreachable code'}[off]]
                require(got==expected,'key or location')
                data[hex(base)] = got
            elif k==9:
                addr,token = {373:(0x5c54800,'Error6syntax'),445:(0x1680e60,'panicking5panic'),
                              497:(0x1681da0,'panic_const_add_overflow')}[off]
                require(token in sym and relative[base]==addr,'GOT')
                data[hex(base)] = hex(addr)
            else:
                require(k==4 and sec.data()[off-1]==0xe8,'direct edge')
                name = sym.removeprefix('.text.')
                if hex(base) not in helpers:
                    helpers[hex(base)] = compare(base,name)
                require(helpers[hex(base)]['symbol']==name,'shared callee')
        row['data'] = data
        rows.append(row)
    require(len(helpers)==21 and len({r['object'] for r in rows})==1,'deduplicate')
    require(len({r['target_body_sha256'] for r in rows})==3,'distinct target bodies')
    body = bytes.fromhex(rows[0]['object'])
    # Swap n and r call targets, keeping both masks and opcodes intact.
    for row in rows:
        v = row['start']
        original = m.read(node,v,501,'.text')
        redirect = bytearray(original)
        n,r = [x for x in row['relocations'] if x['offset'] in (198,237)]
        for site,other in [(n,r),(r,n)]:
            off = site['offset']
            struct.pack_into('<i',redirect,off,other['base']-v-off-4)
            require(m.destination(redirect,v,off)!=site['base'],'wrong field destination')
        require(m.bp.compare(body,redirect,row['relocations'])['relocation_qualified'],'redirect control')
    print('Swapped n and r edges survive masking and fail placement on all three sites')
    return body,dict(target_sha256=m.NODE_SHA,records=rows[:1],peers=rows[1:],helpers=helpers)


if __name__=='__main__':
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as directory:
        tmp = Path(directory)
        path = stage(tmp)
        flags = '-C save-temps --remap-path-prefix='+str(ROOT/'src/node-runtime/vendor/serde_json-1.0.154')
        env = dict(os.environ, CARGO_NET_OFFLINE='true', CARGO_TARGET_DIR=str(tmp/'target'),
                   RUSTFLAGS=flags+'=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json')
        env.pop('CARGO_ENCODED_RUSTFLAGS',None)
        subprocess.run(['cargo','+1.95.0','build','--offline','--locked','--release','-j5'],
                       cwd=path,env=env,check=True)
        body,doc = measure(tmp/'target')
    text = json.dumps(doc,sort_keys=True,separators=(',',':'))+'\n'
    if sys.argv[1:]==['--write']:
        (HERE/'bodies.bin').write_bytes(body)
        (HERE/'census.json').write_text(text, encoding="utf-8")
    elif sys.argv[1:] or body!=(HERE/'bodies.bin').read_bytes() or text!=(HERE/'census.json').read_text(encoding="utf-8"):
        raise SystemExit('usage: census.py [--write], or stale packet')

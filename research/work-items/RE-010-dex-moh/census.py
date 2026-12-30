"""RE-010 #3920. Compare the two MainOrHip3 MessagePack field writers and direct callees."""
from pathlib import Path
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
PACKETS = ROOT / 'research/work-items'
PROBE = PACKETS / 'RE-007-node115-dex-registry-rmp-records/probe'
WINDOW_PREFIX = 'node115-dex-moh-'
# Start, extent, count of candidate symbols, caller FDE, call instruction, field count
WRITERS = [(0x44fc220, 1070, 1, 0x4481b40, 0x44820b6, 37),
           (0x44f6f40, 1914, 2, 0x4481380, 0x448194e, 38)]
SLOTS = {
    0x41c6110:'write_str', 0x41c6610:'write_str',
    0x3d4f6d0:'write_map_len', 0x3d4f9a0:'write_map_len',
    0x3d50270:'write_array_len', 0x3d50540:'write_array_len',
    0x4229ed0:'..Guard', 0x4229cc0:'..Guard', 0x43bd910:'do_reserve_and_handle',
    0x41614a0:'collect_seq', 0x4177e10:'collect_seq',
    0x449e4e0:'..Hip3Limits', 0x449e700:'..Hip3Limits',
    0x449ecf0:'..Hip3Schema', 0x449ef90:'..Hip3Schema',
    0x449d950:'..Hip3State', 0x449dbc0:'..Hip3State',
}
for addr in (0x4127140,0x4128510,0x4128a00,0x4127370,0x4127750,
             0x4125e20,0x4126a10,0x4128630,0x41277b0,0x4129010):
    SLOTS[addr] = 'SerializeStructVariant$GT$15serialize_field'

KEYS = {0x7d1b04:'moh', 0x45a148:'Main', 0x45a1b0:'Hip3', 0x7d06f0:'asset_to_recent_oi',
        0x7d0702:'override_max_oi_per_second', 0x7d071c:'reset_recent_oi_bucket_guard',
        0x7d0738:'assets_at_open_interest_cap', 0x7d0753:'limits', 0x7d0759:'schema',
        0x7d075f:'state', 0x7d0764:'hip3_backstop_liquidator_state', 0x7d0782:'ss', 0x7d0784:'df'}


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    body, doc = base+'/bodies.bin', base+'/census.json'
    rows = []
    for i, r in enumerate(records):
        rows.append(dict(id=WINDOW_PREFIX+format(r['start'], 'x'), component='dex-registry',
                         label=f"MainOrHip3 MessagePack field moh ({r['start']:#x})",
                         target='node115', start=r['start'], end=r['end'], evidence=doc,
                         target_body_sha256=r['target_body_sha256'],
                         source=dict(path=body, encoding='binary', offset=r['source_offset'],
                                     length=r['end']-r['start'], body_sha256=r['source_body_sha256']),
                         source_kind='first-party clean-room rebuild',
                         boundary_basis='Complete #115 FDE and rustc 1.95.0 ThinLTO put_moh STT_FUNC',
                         relocations=dict(path=doc, pointer=['records', i, 'relocations'])))
    return dict(evidence_sha256={body: bodies_sha, doc: census_sha}, windows=rows)


# Keep the parent probe's locked graph. No patches to crate sources.
def stage(path, control=False):
    shutil.copytree(PROBE, path)
    toml = (path/'Cargo.toml.in').read_text(encoding="utf-8").replace('@ROOT@', str(ROOT))
    (path/'Cargo.toml').write_text(toml.replace('@RMPS@', str(ROOT/'src/node-runtime/vendor/rmp-serde-1.3.0')), encoding="utf-8")
    main = path/'src/main.rs'
    src = main.read_text(encoding="utf-8")
    for old,new in [
        ('pub struct Guard { a: u64, b: u64 }',
         'pub struct Guard { last_bucket: u64, bucket_millis: NonZeroU64 }'),
        ('"is_default")]\n        ss: SettleState,',
         '"Option::is_none")]\n        ss: Option<Hip3StarState>,'),
        ('    both::<Cap2>();\n',''),
        ('both::<DexMetadata>();','both::<Envelope>();\n    both::<Others>();')]:
        require(src.count(old)==1,old)
        src = src.replace(old,new)
    old = '#[derive(Serialize)]\npub struct DeployerFees { x: Vec<u8>, y: [u64; 3], n: u64, z: [u64; 2] }'
    require(src.count(old)==1,'fees layout')
    src = src.replace(old,(HERE/'fees.rs').read_text(encoding="utf-8").strip())
    assoc = path/'src/assoc.rs'
    assoc.write_text(assoc.read_text(encoding="utf-8")+'\n'+(HERE/'buckets.rs').read_text(encoding="utf-8"), encoding="utf-8")
    if control:
        src = src.replace('"Option::is_none"', '"is_default"').replace(
            '#[derive(Serialize)]\npub struct Hip3StarState',
            '#[derive(Serialize, PartialEq)]\npub struct Hip3StarState')
    main.write_text(src+'\n'+(HERE/'envelope.rs').read_text(encoding="utf-8"), encoding="utf-8")
    return [digest(p.read_bytes()) for p in (main,assoc)]


RMP_PATH = '/home/ubuntu/hl/code_Mainnet/z_vendor/rmp-serde'


def build(path, cache):
    env = dict(os.environ, CARGO_TARGET_DIR=str(cache), RUSTFLAGS='-C save-temps --remap-path-prefix='+
               str(ROOT/'src/node-runtime/vendor/rmp-serde-1.3.0')+'='+RMP_PATH)
    subprocess.run(['cargo','+1.95.0','build','--offline','--locked','--release','-j','5'],
                   check=True, cwd=path, env=env)
    funcs = {}
    for p in sorted((cache/'release/deps').glob('dex_codec115-*.dex_codec115.*.rcgu.o')):
        obj = ELFFile(io.BytesIO(p.read_bytes()))
        for sym in obj.get_section_by_name('.symtab').iter_symbols():
            if sym['st_info']['type']!='STT_FUNC' or not sym['st_size']:
                continue
            sec = obj.get_section(sym['st_shndx'])
            require(sym['st_value']==0 and sym['st_size']==sec.data_size, 'symbol extent')
            require(sym.name not in funcs, 'duplicate definition')
            funcs[sym.name] = (obj,sec)
    return funcs


def fields(obj,sec):
    table = obj.get_section_by_name('.rela'+sec.name)
    if not table:
        return []
    result = []
    for ref in table.iter_relocations():
        sym = obj.get_section(table['sh_link']).get_symbol(ref['r_info_sym'])
        item = obj.get_section(sym['st_shndx']) if isinstance(sym['st_shndx'],int) else None
        off,kind,add = ref['r_offset'], ref['r_info_type'], ref['r_addend']
        require(kind in (2,4,9) and sec.data()[off:off+4]==bytes(4),'RELA')
        row = dict(offset=off,kind=kind,addend=add,width=4,symbol=sym.name or item.name)
        if item and kind==2 and item.name.startswith('.rodata'):
            start = sym['st_value']
            end = start+sym['st_size'] if sym['st_size'] else item.data_size
            row.update(literal=item.data()[start:end].hex(),symbol_offset=start)
        result.append(row)
    return sorted(result,key=lambda r:r['offset'])


def load_support():
    global ELFFile, bp, digest, read, destination, require, unwind, eh_frame_records, NODE_SHA
    sys.path.insert(0,str(PACKETS/'RE-010-dex-cap-tree'))
    from tree import (ELFFile, bp, digest, read, destination, require, unwind,
                      eh_frame_records, EXPECTED_BINARY_SHA256 as NODE_SHA)


def compare(node, frames, va, name, obj, sec, writer=False):
    frame = frames[va]
    src = sec.data()
    raw = read(node,va,frame['end']-va,'.text')
    rel = fields(obj,sec)
    row = dict(frame=frame, symbol=name, source_body_sha256=digest(src), source_length=len(src),
               target_body_sha256=digest(raw),relocations=rel)
    if not writer:
        row['object'] = src.hex()
    if len(src)!=len(raw):
        require(not writer,'writer extent')
        return row
    check = bp.compare(src,raw,rel)
    row['comparison'] = check
    if not check['relocation_qualified']:
        require(not writer,'writer mismatch')
        return row
    placed = bytearray(src)
    require(not bp.compare(src,bytes([raw[0]^1])+raw[1:],rel)['relocation_qualified'],'opcode')
    for j,f in enumerate(rel):
        i,a,k = f['offset'],f['addend'],f['kind']
        base = destination(raw,va,i)-4-a
        f['base'] = base
        struct.pack_into('<i',placed,i,base+a-va-i)
        bad = bytearray(raw)
        bad[i] ^= 1
        require(bad[i]!=placed[i] and bp.compare(src,bad,rel)['relocation_qualified'],'redirect masked')
        require(not bp.compare(src,raw,rel[:j]+rel[j+1:])['relocation_qualified'],'omission')
        if not writer:
            continue
        if k==2:
            lit = bytes.fromhex(f['literal'])
            require(lit==KEYS[base].encode()==read(node,base,len(lit),'.rodata'),'key')
            require(a==(8 if va==0x44f6f40 and i==381 else -4),'key addend')
            require(bytes([lit[0]^1])+lit[1:]!=read(node,base,len(lit),'.rodata'),'key mutation')
        else:
            require(k==4 and a==-4 and src[i-1]==0xe8 and SLOTS[base] in f['symbol'],'call')
    require(placed==raw,'placement')
    row['unwind'] = unwind(node,frame,name,obj,sec)
    return row


def fee_edges(node, frames, funcs, records, dependencies):
    """Follow both df writers through the common pair serializer, once per destination."""
    from tree import literal, relas
    rel = {off:add for off,info,add in struct.iter_unpack('<QQq',
           node.get_section_by_name('.rela.dyn').data()) if info==8}
    slots = {0x64df480:('_rjem_malloc',0x6355830), 0x64df4a0:('_rjem_sdallocx',0x635de30),
             0x64df520:('panic_const_add_overflow',0x1681da0), 0x64df498:('handle_error',0x141e264)}
    calls = {0x41bef00:'T0$C$T1$RP$$GT$9serialize', 0x41acd70:'SerializeSeq$GT$3end',
             0x41acea0:'SerializeSeq$GT$3end', 0x41d16b0:'17serialize_element',
             0x41cfc10:'17serialize_element', 0x41d3f60:'SerializeTuple$GT$3end',
             0x41d4150:'SerializeTuple$GT$3end', 0x3d517e0:'write_uint', 0x3d51450:'write_uint',
             0x44a1410:'DeployerFeeState', 0x44a1660:'DeployerFeeState'}
    queue = [row['fee_path']['collector'] for row in records]
    found, got, locations = {}, {}, []
    for row in queue:
        require('unwind' in row, 'fee loop or tuple')
        va = row['frame']['start']
        o,sec = funcs[row['symbol']]
        refs = {off:item for off,k,a,s,item in relas(o,sec)}
        for f in row['relocations']:
            off,addr,k = f['offset'],f['base'],f['kind']
            fn = f['symbol'].removeprefix('.text.')
            require(f['addend']==-4,'fee addend')
            if k==2:
                require(addr==0x6481ff8,'counter overflow site')
                location = literal(o,refs[off],node,addr,rel)
                require(location==[RMP_PATH+'/src/encode.rs',525,17,'0x43ec7e'],'overflow location')
                locations.append(location)
            elif k==9:
                needle,target = slots[addr]
                require(needle in fn and rel[addr]==target and target in frames,'fee GOT')
                got[hex(addr)] = [fn,hex(target)]
            elif addr==0x63f0a50:
                require(fn=='_Unwind_Resume','unwind PLT')
            else:
                key = hex(addr)
                require((calls.get(addr) or SLOTS[addr]) in fn and sec.data()[off-1]==0xe8,'fee call')
                if key not in dependencies and key not in found:
                    found[key] = compare(node,frames,addr,fn,*funcs[fn])
                    if addr==0x41bef00:
                        queue.append(found[key])
                existing = dependencies.get(key) or found[key]
                require(digest(funcs[fn][1].data())==existing['source_body_sha256'],'fee alias')
    require(set(found)==set(map(hex,calls)) and len(locations)==2 and len(got)==4,'fee edges')
    for key,r in sorted(found.items()):
        print('fee edge',key,r['source_length'],r['frame']['end']-int(key,16),
              r.get('comparison',{}).get('raw_equal_bytes','-'),'qualifies' if 'unwind' in r else 'gap')
    return dict(edges=found,got=got,overflow=locations)


def measure(node,frames,funcs):
    records, dependencies = [], {}
    bodies = bytearray()
    for va,length,count,parent,call,nfields in WRITERS:
        require(frames[va]['end']==va+length and parent<=call<=frames[parent]['end']-5,'ranges')
        code = read(node,call,5,'.text')
        require(code[0]==0xe8 and destination(code,call,1)==va,'incoming call')
        candidates = []
        for name,(o,s) in sorted(funcs.items()):
            if '7put_moh17h' not in name or s.data_size!=length:
                continue
            row = compare(node,frames,va,name,o,s,True)
            require(len(row['relocations'])==nfields,'field count')
            for f in row['relocations']:
                if f['kind']!=4:
                    continue
                addr = f['base']
                fn = f['symbol'].removeprefix('.text.')
                key = hex(addr)
                if addr in (0x4127750,0x4129010):
                    fee = compare(node,frames,addr,fn,*funcs[fn])
                    link = fee['relocations'][-1]
                    target = 0x417f870 if addr==0x4127750 else 0x4170660
                    called = link['symbol'].removeprefix('.text.')
                    require(link['base']==target and '11collect_seq' in called,'deployer fee loop')
                    fee['collector'] = compare(node,frames,target,called,*funcs[called])
                    row['fee_path'] = fee
                    collector = fee['collector']
                    print('df',hex(addr),hex(target),collector['source_length'],
                          collector.get('comparison',{}).get('raw_equal_bytes','-'))
                if key not in dependencies:
                    dependencies[key] = compare(node,frames,addr,fn,*funcs[fn])
                else:
                    require(digest(funcs[fn][1].data())==dependencies[key]['source_body_sha256'],'callee alias')
            candidates.append(row)
        require(len(candidates)==count,'candidate count')
        if count==2:
            candidates.sort(key=lambda r:'unwind' not in r['fee_path']['collector'])
            require(['unwind' in r['fee_path']['collector'] for r in candidates]==[True,False],
                    'collector discriminant')
        row = candidates[0]
        for other in candidates[1:]:
            require(row['source_body_sha256']==other['source_body_sha256'],'source alias')
        records.append(dict(start=va,end=va+length,caller=frames[parent],call=call,
                            source_offset=len(bodies),alternate=candidates[1:],**row))
        bodies.extend(funcs[row['symbol']][1].data())
        print('writer',hex(va),length,row['comparison']['raw_equal_bytes'],nfields,count)
    require(set(dependencies)==set(map(hex,SLOTS)),'callee set')
    require(sum('unwind' in d for d in dependencies.values())==23,'direct matches')
    for va,d in sorted(dependencies.items()):
        print('direct',va,d['source_length'],d['frame']['end']-int(va,16),
              d.get('comparison',{}).get('raw_equal_bytes','-'),'qualifies' if 'unwind' in d else 'gap')
    fees = fee_edges(node,frames,funcs,records,dependencies)
    return dict(records=records,dependencies=dependencies,fees=fees),bytes(bodies)


def run():
    load_support()
    node_bytes = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(digest(node_bytes)==NODE_SHA,'node #115')
    print('RE-010 #3920 dex-registry node #115',NODE_SHA)
    node = ELFFile(io.BytesIO(node_bytes))
    frames = {r['start']:r for r in eh_frame_records(node_bytes)[1]}
    if sys.argv[1:]==['--fetch']:
        with tempfile.TemporaryDirectory(dir=ROOT/'work') as directory:
            path = Path(directory)/'probe'
            stage(path)
            subprocess.run(['cargo','+1.95.0','fetch','--locked'],check=True,cwd=path)
        return
    builds = []
    for round_no in (1,2):
        with tempfile.TemporaryDirectory(dir=ROOT/'work') as directory:
            dst = Path(directory)
            path,cache = dst/'probe',dst/'deps'
            source = stage(path)
            funcs = build(path,cache)
            print('build',round_no,'VA length raw_equal fields candidates')
            builds.append(measure(node,frames,funcs))
            if round_no==1:
                # Same word size, independent tuple instantiation.
                stage(dst/'usize')
                main = dst/'usize/src/main.rs'
                main.write_text(main.read_text(encoding="utf-8").replace('Buckets<u64, DeployerFeeState>',
                                                         'Buckets<usize, DeployerFeeState>'), encoding="utf-8")
                old = build(dst/'usize',cache)
                name, = [n for n,(_,s) in old.items() if '7put_moh17h' in n and s.data_size==1070]
                prior = []
                for addr,off in [(0x44fc220,965),(0x4127750,None),(0x417f870,None)]:
                    row = compare(node,frames,addr,name,*old[name])
                    prior.append(row)
                    if addr==0x417f870:
                        break
                    link = next(f for f in row['relocations'] if f['offset']==off) if off else row['relocations'][-1]
                    require(link['base']==(0x4127750 if off else 0x417f870),'usize edge')
                    name = link['symbol'].removeprefix('.text.')
                require(prior[-1]['source_length']==857,'usize control')
                print('usize collector 857 vs 1254')
                control = stage(dst/'control',True)
                bad = build(dst/'control',cache)
                misses = {sym:[s.data_size,digest(s.data())] for sym,(o,s) in bad.items()
                          if '7put_moh17h' in sym}
                sizes = sorted(r[0] for r in misses.values())
                print('default comparison lengths',sizes)
                require(1185 in sizes and sizes.count(1983)==2 and
                        not {1070,1914}.intersection(sizes),'control')
    require(builds[0]==builds[1],'fresh builds')
    results,body = builds[0]
    inputs = {str(p.relative_to(PROBE)):digest(p.read_bytes()) for p in sorted(PROBE.rglob('*')) if p.is_file()}
    results.update(node115=NODE_SHA,inputs=inputs,driver=source,control_driver=control,negative=misses,usize=prior)
    outputs = {'census.json':(json.dumps(results,sort_keys=True)+'\n').encode(),'bodies.bin':body}
    for name,data in outputs.items():
        if sys.argv[1:]==['--write']:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes()==data,name)
    print('PASS two builds, callers, literals, unwind, placements and controls')


if __name__=='__main__':
    run()

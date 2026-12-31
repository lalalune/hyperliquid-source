"""Static allocator experiment; rejected candidates earn no window credit (#3924)."""
import argparse
import concurrent.futures
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / 'RE-010-node115-dispatch-low-vault-scope/verify.py'
spec = importlib.util.spec_from_file_location('vault', BASE)
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
CASES = [(0x50d6980, 0x7c0, 0x4d90d1d), (0x50d6ab0, 0x1330, 0x4d90ebd)]
FIELDS = [(53, 9, 0x64e5b38), (174, 4, 0x5242f10), (221, 4, 0x51d20f0),
          (277, 4, 0x5242f10), (285, 4, 0x63f0a50), (291, 9, 0x64df4c0)]


def _strict_object_pairs_220_0034(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def extract(elf):
    rel = elf.get_section_by_name('.rela.text')
    syms = elf.get_section(rel['sh_link'])
    fn, = [s for s in syms.iter_symbols() if s.name.startswith('_ZN5scope11asset_scope17h')]
    base, size = fn['st_value'], fn['st_size']
    body = v.read(elf, base, size)
    fields = []
    for r in rel.iter_relocations():
        if not base <= r['r_offset'] < base + size:
            continue
        s = syms.get_symbol(r['r_info_sym'])
        off, kind = r['r_offset']-base, r['r_info_type']
        v.check(kind in (4, 9) and r['r_addend'] == -4, 'compiled relocation kind')
        dst = v.dest(body, base, off, kind)
        resolved = v.got(elf, dst) if kind == 9 else dst
        if s['st_size']:
            v.check(resolved == s['st_value'], 'compiled symbol destination')
        else:
            v.check(s.name == '_Unwind_Resume', 'external callee')
            v.check_plt(elf, dst)
        fields.append(dict(offset=off, kind=kind, width=4, addend=-4, symbol=s.name,
                           destination=dst, resolved=resolved, callee_size=s['st_size'],
                           callee_sha256=v.sha(v.read(elf,resolved,s['st_size'])) if s['st_size'] else None))
    return dict(start=base, size=size, body_hex=body.hex(), body_sha256=v.sha(body),
                fields=sorted(fields,key=lambda r:r['offset']))


def build():
    (v.ROOT/'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=v.ROOT/'work') as tmp:
        env = dict(os.environ, CARGO_HOME=tmp+'/home', CARGO_TARGET_DIR=tmp+'/target')
        results = {}
        for mode, flags in [('jemalloc', []), ('system-control', ['--no-default-features'])]:
            cmd = ['cargo','+1.95.0','rustc','--release','--offline','--locked',*flags,
                   '--','-Clink-arg=-Wl,--emit-relocs']
            subprocess.run(cmd,cwd=HERE,env=env,check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            with open(tmp+'/target/release/scope','rb') as f:
                results[mode] = extract(ELFFile(f))
        return results


def validate_target(body, start, dex):
    v.check(len(body) == 295, 'target extent')
    v.check(body[29:36] == b'\x48\x8d\x82'+dex.to_bytes(4,'little'), 'DEX projection')
    v.check(body[36:43] == bytes.fromhex('488d8a90000000'), 'spot projection')
    for off, kind, dst in FIELDS:
        v.check(v.dest(body,start,off,kind) == dst, 'target call destination')
    v.check(body[195:205] == bytes.fromhex('48b94b598638d6c56d34'), 'division multiplier')
    v.check(body[205:212] == bytes.fromhex('48f7e148c1ea0b'), 'division shift')
    v.check(body[76:81] == bytes.fromhex('66c7037401'), 'spot error')


def validate_compiled(built):
    code = bytes.fromhex(built['body_hex'])
    v.check(v.sha(code) == built['body_sha256'] and len(code) == built['size'], 'compiler body')
    offsets = set()
    for field in built['fields']:
        off, kind = field['offset'], field['kind']
        v.check(kind in (4, 9) and field['width'] == 4 and field['addend'] == -4,
                'compiled relocation kind')
        v.check(0 <= off <= len(code)-4 and off not in offsets, 'compiled relocation bounds')
        offsets.add(off)
        v.check(v.dest(code, built['start'], off, kind) == field['destination'],
                'compiled call destination')
    return code


def analyze(builds):
    blob=v.NODE.read_bytes()
    v.check(v.sha(blob)==v.SHA,'target SHA-256')
    fdes={r['start']:r['end'] for r in v.eh_frame_records(blob)[1]}
    records=[]
    with v.NODE.open('rb') as f:
        elf=ELFFile(f)
        for slot,dst in [(0x64e5b38,0x46aac00),(0x64df4c0,0x1680cab)]:
            v.check(v.got(elf,slot)==dst,'target dynamic relocation')
        for start,dex,call in CASES:
            v.check(start<0x51c1890 and fdes[start]==start+295,'owned FDE')
            body=v.read(elf,start,295)
            validate_target(body,start,dex)
            v.check(v.dest(v.read(elf,call,5),call,1,4)==start,'router caller')
            comparisons={}
            for mode,built in builds.items():
                code=validate_compiled(built)
                if len(code)!=len(body):
                    comparisons[mode]=dict(status='extent-mismatch',source_length=len(code),target_length=len(body))
                else:
                    fields=[dict(offset=o,kind=k,width=4,addend=-4) for o,k,_ in FIELDS]
                    comparisons[mode]=v.compare(code,body,fields)
                    comparisons[mode]['status']='rejected: allocator and helper closure unproven'
            controls=0
            for at in [31,39,76,200,211]+[o for o,_,_ in FIELDS]:
                bad=bytearray(body); bad[at]^=1
                try: validate_target(bad,start,dex)
                except ValueError: controls+=1
                else: raise ValueError('mutation accepted')
            records.append(dict(start=start,end=start+295,dex_offset=dex,caller=call,
                                target_hex=body.hex(),target_sha256=v.sha(body),comparisons=comparisons,
                                rejected_controls=controls))
        helpers=[]
        for addr in [0x46aac00,0x5242f10,0x51d20f0]:
            size=fdes[addr]-addr
            helpers.append(dict(start=addr,size=size,sha256=v.sha(v.read(elf,addr,size))))
    return dict(target_sha256=v.SHA,records=records,builds=builds,target_helpers=helpers,
                registered_windows=0,identity_gate_changed=False)


def main():
    p=argparse.ArgumentParser();p.add_argument('--write',action='store_true');p.add_argument('--rebuild',action='store_true');a=p.parse_args()
    if a.write or a.rebuild:
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            first,second=list(pool.map(lambda _:build(),range(2)))
        v.check(first==second,'two-build mismatch')
        print('Two fresh empty-CARGO_HOME offline builds agree in both allocator modes.')
    else: first=json.loads((HERE/'records.json').read_text(), object_pairs_hook=_strict_object_pairs_220_0034)['builds']
    result=analyze(first)
    inputs=[HERE/x for x in ['main.rs','Cargo.toml','Cargo.lock','verify.py']]
    inputs += [BASE] + list((HERE.parent/'RE-010-node115-dispatch-low-asset-scopes/lib').glob('*.rs'))
    inputs += [HERE.parent/'RE-010-node115-dispatch-low-asset-scopes/lib/Cargo.toml']
    inputs += [HERE.parent/'RE-004-i3908-b19-wire-asset-and-scaled-product/harness/l1/src'/x for x in ['resolve.rs','meta.rs','dexes.rs']]
    result['inputs']={str(x.relative_to(v.ROOT)):v.sha(x.read_bytes()) for x in inputs}
    text=json.dumps(result,indent=2)+'\n'
    if a.write:(HERE/'records.json').write_text(text)
    v.check((HERE/'records.json').read_text()==text,'packet drift')
    print(v.SHA)
    for row in result['records']: print(hex(row['start']),json.dumps(row['comparisons']), 'controls',row['rejected_controls'])
    print('No registered windows; identity remains false.')

if __name__=='__main__':main()

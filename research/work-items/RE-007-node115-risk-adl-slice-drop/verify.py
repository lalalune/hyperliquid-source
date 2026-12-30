#!/usr/bin/env python3
"""Two isolated Rust builds, exact FDE/call-site checks and corruption controls; no node execution."""
import importlib.util
import json
import hashlib
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
CRATE = ROOT / 'src/node115-risk-adl-slice-drop'
START, END, CALLEE, CALLER, SITE = 0x3da3bd0, 0x3da3c0c, 0x3d96a20, 0x446c200, 0x44713b0
ID = 'node115-risk-adl-slice-drop-3da3bd0'
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress as bp

def _strict_object_pairs_218_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    return mod

elf = module('existing_elf', 'research/work-items/RE-007-node115-risk-newtype-de/verify.py')
inv = module('inventory', 'research/work-items/RE-007-node115-risk-function-inventory/verify.py')
sha = lambda b: hashlib.sha256(b).hexdigest()

def check(ok, why):
    if not ok: raise ValueError(why)

def build(crate):
    with tempfile.TemporaryDirectory(prefix='risk-adl-build-') as tmp:
        cmd = ['cargo', '+1.95.0', 'rustc', '--offline', '--locked', '--release', '--lib',
               '--manifest-path', str(crate / 'Cargo.toml'), '--target-dir', tmp,
               '--', '--emit=obj', '-C', 'relocation-model=static']
        print('command:', ' '.join(cmd), flush=True)
        subprocess.run(cmd, check=True)
        funcs = {}
        for p in (Path(tmp) / 'release/deps').glob('*.o'):
            funcs.update(elf.functions(p.read_bytes()))
        return funcs['drop_elements']

def qualify(target, body, rels, callee=CALLEE):
    check(target.fdes[START] == END, 'complete target FDE')
    check(callee in target.fdes, 'callee must be an exact FDE start')
    check(rels == [{'offset':36,'width':4,'kind':4,'addend':-4,'symbol':'entry_drop'}], 'exact source RELA contract')
    check(len(body) == END-START, 'whole source extent')
    raw = target.read(START, END-START)
    check(raw[35] == 0xe8 and START+40+struct.unpack_from('<i',raw,36)[0] == callee, 'exact call destination')
    check(body[:36] == raw[:36] and body[40:] == raw[40:], 'non-relocation bytes')
    return raw

def overlaps(windows, registered):
    found = [w['id'] for w in windows.values() if w['start'] < END and START < w['end']]
    check(found == ([ID] if registered else []), 'overlap: '+str(found))
    print('overlap check:', found)

def main():
    check(subprocess.check_output(['rustc','+1.95.0','--version'],text=True).strip() == elf.RUSTC_VERSION,'compiler pin')
    target = inv.Target()
    print('target', inv.SHA, flush=True)
    windows = inv.registry(); overlaps(windows, ID in windows)
    check(target.fdes[CALLEE] == 0x3d96ad9, 'callee extent')
    check(target.container(SITE) == CALLER, 'caller FDE')
    check(target.read(SITE,1) == b'\xe8' and SITE+5+struct.unpack('<i',target.read(SITE+1,4))[0] == START,'pinned caller')
    callers = inv.reach(target, [START])[START]
    check(callers == {CALLER}, 'all discovered callers')
    print('pinned caller',hex(CALLER),'site',hex(SITE),'callee',hex(CALLEE))
    body, rels = build(CRATE)
    check((body,rels) == build(CRATE),'two clean builds differ')
    raw = qualify(target,body,rels)
    for name,b,r,c in [('wrong callee',body,rels,CALLEE+1),('different FDE callee',body,rels,CALLER),
                       ('opcode',bytes([body[0]^1])+body[1:],rels,CALLEE),
                       ('mask expansion',body,[dict(rels[0],width=5)],CALLEE),
                       ('truncated extent',body[:-1],rels,CALLEE)]:
        try: qualify(target,b,r,c)
        except ValueError as exc: print('rejected',name,':',exc)
        else: raise ValueError('accepted '+name)
    with tempfile.TemporaryDirectory(prefix='risk-adl-negative-') as tmp:
        crate = Path(tmp)/'crate'; shutil.copytree(CRATE,crate,ignore=shutil.ignore_patterns('target'))
        p=crate/'src/lib.rs';p.write_text(p.read_text().replace('[u64;81]','[u64;80]'))
        b,r=build(crate)
        try: qualify(target,b,r)
        except ValueError as exc: print('rejected source element stride:',exc)
        else: raise ValueError('accepted wrong stride')
    record = {'id':ID,'start':START,'end':END,'component':'risk','dependency':'rust-core',
              'source_offset':0,'source_body_sha256':sha(body),'target_body_sha256':sha(raw),
              'relocations':[dict(rels[0],resolved=hex(CALLEE))],
              'caller':{'fde':hex(CALLER),'site':hex(SITE)},
              'comparison':bp.compare(raw,body,rels)}
    doc={'target_sha256':inv.SHA,'compiler':elf.RUSTC_VERSION,'records':[record]}
    if '--write' in sys.argv:
        (HERE/'bodies.bin').write_bytes(body)
        (HERE/'records.json').write_text(json.dumps(doc,indent=2)+'\n')
    else:
        check((HERE/'bodies.bin').read_bytes()==body,'committed body')
        check(json.loads((HERE/'records.json').read_text(), object_pairs_hook=_strict_object_pairs_218_2334)==doc,'committed records')
    print(json.dumps(doc,indent=2))
    print('PASS: two clean builds; six negative controls; one exact-FDE-bound relocation; no first-party credit')

if __name__ == '__main__': main()

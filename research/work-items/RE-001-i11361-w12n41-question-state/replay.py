#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Run from repository root with no arguments. Static target reads only."""
import hashlib, json, os, random, struct, subprocess, sys, tempfile
from pathlib import Path
sys.dont_write_bytecode=True
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, __version__ as capstone_version
from model import interpret, BASE
P=Path(__file__).resolve().parent
ROOT=next(p for p in P.parents if (p/'artifacts/node/115/hl-node').is_file())
E=json.loads((P/'evidence.json').read_text())

def require(ok, message):
    if not ok: raise AssertionError(message)

def validate(raw, evidence):
    require(hashlib.sha256(raw).hexdigest()==evidence['target_sha256'],'target digest')
    import io
    elf=ELFFile(io.BytesIO(raw))
    def at(a,n):
        for s in elf.iter_sections():
            if s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']:
                return s.data()[a-s['sh_addr']:a-s['sh_addr']+n]
        raise AssertionError('unmapped VA')
    for r in evidence['ranges']:
        b=at(int(r['va'],16),r['size'])
        require(b.hex()==r['hex'] and hashlib.sha256(b).hexdigest()==r['sha256'],r['name'])
    for a,r in evidence['fdes'].items():
        h=int(r['header_va'],16); f=int(r['fde_va'],16); pre=at(f,16)
        require(at(h,8).hex()==r['header_hex'],'FDE index record')
        require(pre.hex()==r['fde_prefix_hex'],'FDE record')
        require(f+8+struct.unpack_from('<i',pre,8)[0]==int(a,16),'FDE start')
        require(struct.unpack_from('<I',pre,12)[0]==r['size'],'FDE range')
    for r in evidence['ranges']:
        if r['name'].startswith('edge_'):
            target=int(r['name'].split('_')[2],16); b=bytes.fromhex(r['hex'])
            require(b[0] in (0xe8,0xe9) and int(r['va'],16)+5+struct.unpack_from('<i',b,1)[0]==target,'call chain')
    slot=next(r for r in evidence['ranges'] if r['name']=='response_jump_slot_48')
    require(0x642598+struct.unpack('<i',bytes.fromhex(slot['hex']))[0]==0x2f00e91,'response dispatch')
    byname={r['name']:r for r in evidence['ranges']}
    get=lambda n: bytes.fromhex(byname[n]['hex'])
    require(get('request_name')==b'settledOutcome','request name')
    reloc=struct.unpack('<QQq',get('request_name_relocation'))
    require(reloc==(0x643ace0,8,int(byname['request_name']['va'],16)),'request name relocation')
    require(struct.unpack('<QQ',get('request_name_record'))==(0,14),'request name record')
    require(0x600060+struct.unpack('<i',get('request_jump_slot_48'))[0]==0x2975ca3,'request dispatch')
    return at

raw=(ROOT/'artifacts/node/115/hl-node').read_bytes(); at=validate(raw,E)
code=at(BASE,468); literals={0x644474:at(0x644474,13)}
cs=Cs(CS_ARCH_X86,CS_MODE_64)
all_pcs={i.address for i in cs.disasm(code,BASE)}
rng=random.Random(11541)
values=[0,1,9,10,99,100,999,1000,9999,10000,2**32-1,2**32,2**63-1,2**63,2**64-1]+[rng.getrandbits(64) for _ in range(16)]
cases=[(t,n,max(cap,len(prefix)),prefix) for t in (0,1) for n in values for cap in (0,1,2,3,7,8,9,10,11,12,13,14,31,64) for prefix in (b'',b'pre:')]
expected=[]; visited=set(); reserves=set()
for case in cases:
    output,pcs,grows=interpret(code,literals,*case)
    expected.append(output.decode()); visited |= pcs; reserves.update(grows)
require(visited==all_pcs, f'unvisited instructions: {sorted(all_pcs-visited)}')
require(len(reserves)==7,'reserve branch coverage')
inputs=''.join(f'{t} {n} {cap} {prefix.decode() or "-"}\n' for t,n,cap,prefix in cases)
source=(P/'question.rs').read_text()
with tempfile.TemporaryDirectory(prefix='.replay-',dir=P) as work:
    work=Path(work)
    def build_run(text):
        rs=work/'question.rs'; rs.write_text(text)
        exe=work/'question'
        subprocess.run(['rustc','--edition=2021','-C','opt-level=3',str(rs),'-o',str(exe)],check=True,capture_output=True)
        return subprocess.run([str(exe)],input=inputs,text=True,capture_output=True,check=True).stdout.splitlines()
    actual=build_run(source)
    require(actual==expected,'Rust versus interpreted target')
    invalid=subprocess.run([str(work/'question')],input='2 0 0 -\n4294967295 0 0 -\n',text=True,capture_output=True,check=True).stdout
    require(invalid=='INVALID\nINVALID\n','adapter rejects invalid enum tags')
    subprocess.run(['rustc','--edition=2021','--test',str(P/'question.rs'),'-o',str(work/'tests')],check=True)
    subprocess.run([str(work/'tests')],check=True)
    mutations=[('variant', 'b"active".as_slice()', 'b"settled".as_slice()'),('payload','value.to_string()', 'value.wrapping_add(1).to_string()'),('close',"out.push(b'}')","out.push(b']')"),('append','out.extend_from_slice(key);','out.clear(); out.extend_from_slice(key);')]
    for name,old,new in mutations:
        require(old in source,'mutant source anchor')
        require(build_run(source.replace(old,new,1))!=expected,f'undetected Rust mutant {name}')
        print('rejected Rust mutant:',name, flush=True)
    obj=work/'question.o'
    subprocess.run(['rustc','--edition=2021','-C','opt-level=3','--crate-type=lib','--emit=obj',str(P/'question.rs'),'-o',str(obj)],check=True,capture_output=True)
    with obj.open('rb') as f:
        elf=ELFFile(f); sym=next(s for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name=='append_json')
        body=elf.get_section(sym['st_shndx']).data()[sym['st_value']:sym['st_value']+sym['st_size']]
    print('complete source extent:',len(body),'target extent:',len(code),'raw equal:',body==code, flush=True)
    print('source body sha256:',hashlib.sha256(body).hexdigest(), flush=True)
# Semantic mutations bypass digest validation deliberately: the comparator must detect altered operations.
for name,offset,old,new in [('tag',9,1,0),('payload-offset',0xcb,8,0),('closing-brace',0xe4,0x7d,0x5d)]:
    require(code[offset]==old,f'mutation anchor {name}: {code[offset]:x}')
    mutant=bytearray(code); mutant[offset]=new; detected=False
    for case,want in zip(cases,expected):
        try: got=interpret(bytes(mutant),literals,*case)[0].decode()
        except (AssertionError,KeyError,UnicodeError): detected=True; break
        if got!=want: detected=True; break
    require(detected,f'undetected instruction mutant {name}'); print('rejected instruction mutant:',name, flush=True)
altered_literals={0x644474:b'Active'+literals[0x644474][6:]}
require(interpret(code,altered_literals,0,0,0,b'')[0]!=b'{"active":0}', 'literal mutation')
print('rejected semantic literal mutation: active capitalization', flush=True)
# Independent metadata corruption controls.
for name in ('digest','range','fde','literal'):
    import copy
    bad=copy.deepcopy(E)
    if name=='digest': bad['target_sha256']='0'*64
    elif name=='range': bad['ranges'][0]['size']-=1
    elif name=='fde': bad['fdes'][hex(BASE)]['size']-=1
    else: bad['ranges'][1]['hex']='00'+bad['ranges'][1]['hex'][2:]
    try: validate(raw,bad)
    except AssertionError: print('rejected evidence mutation:',name, flush=True)
    else: raise AssertionError('accepted corrupted evidence')
print('target:',E['target_sha256'], flush=True)
print('tools:',sys.version.split()[0], 'capstone',capstone_version,subprocess.check_output(['rustc','--version'],text=True).strip(), flush=True)
print('comparisons:',len(cases),'instructions visited:',len(visited),'of',len(all_pcs),'reserve sites:',len(reserves), flush=True)
print('PASS: static reads and reconstructed Rust execution only; no captured target execution', flush=True)

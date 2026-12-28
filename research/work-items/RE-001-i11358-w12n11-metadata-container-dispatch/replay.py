#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Static #115 contract checks; executes independently authored Rust only."""
import hashlib, io, json, os, shutil, struct, subprocess
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, __version__ as capstone_version
from elftools.elf.elffile import ELFFile
P = Path(__file__).resolve().parent
ROOT = next(p for p in P.parents if (p/'artifacts/node/115/hl-node').is_file())
E = json.loads((P/'evidence.json').read_text(encoding="utf-8"))
B = (ROOT/'artifacts/node/115/hl-node').read_bytes()
assert hashlib.sha256(B).hexdigest() == E['target_sha256'] == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
elf = ELFFile(io.BytesIO(B))
def raw(va,n):
    for s in elf.iter_sections():
        if s['sh_type'] != 'SHT_NOBITS' and s['sh_addr'] <= va and va+n <= s['sh_addr']+s['sh_size']:
            off = s['sh_offset']+va-s['sh_addr']; return off,B[off:off+n]
    raise AssertionError(hex(va))
for r in E['windows']+E['frame_records']:
    off,body=raw(r['va'],r['length'])
    assert off==r['offset'] and body.hex()==r['hex'], hex(r['va'])
fde,cie = E['frame_records']
f=bytes.fromhex(fde['hex']); c=bytes.fromhex(cie['hex'])
# Exact reviewed CIE uses zPLR and pcrel sdata4 FDE encoding (final augmentation 1b).
assert c.hex()=='1c00000000000000017a504c5200017810079b11244b051b1b0c070890010000'
assert fde['va']+4-struct.unpack_from('<I',f,4)[0] == cie['va']
assert fde['va']+8+struct.unpack_from('<i',f,8)[0] == 0x4d51ec0
assert struct.unpack_from('<I',f,12)[0] == 245
slots = {r['r_offset']:(r['r_info_type'],r['r_addend']) for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
for r in E['relocations']: assert slots[r['slot']] == (r['type'],r['target'])
md=Cs(CS_ARCH_X86,CS_MODE_64)
start=0x4d51ec0
body=raw(start,245)[1]
def instructions(data):return [[i.address,i.mnemonic,i.op_str,i.bytes.hex()] for i in md.disasm(data,start)]
def check_body(data):
    rows=instructions(data)
    assert rows == E['instructions'], 'instruction contract changed'
    assert sum(len(bytes.fromhex(r[3])) for r in rows)==245
check_body(body)
# Controls deliberately bypass full-ELF digest so the local body comparator is exercised.
for i in range(len(body)):
    bad=bytearray(body);bad[i]^=1
    try:check_body(bad)
    except AssertionError:pass
    else:raise AssertionError(('accepted target corruption',i))
rows={r[0]:r[1:3] for r in E['instructions']}
for a,expected in {
 0x4d51ed1:['movabs','r15, 0x8000000000000004'],
 0x4d51ee8:['mov','eax, 5'],0x4d51eed:['cmovs','rax, rcx'],
 0x4d51ef1:['cmp','rax, 4'],0x4d51ef7:['cmp','rax, 5'],
 0x4d51f31:['call','0x4e26cc0'],0x4d51f3f:['call','0x4e253d0'],
 0x4d51f47:['setns','al'],0x4d51f4a:['cmp','r12, r15'],
 0x4d51f57:['call','0x4df4ca0'],0x4d51f7a:['call','0x4d516e0'],
 0x4d51f83:['mov','qword ptr [r14], 7'],
 0x4d51fa2:['call','0x4df4ca0'],0x4d51faa:['call','0x63f0a50'],
}.items():assert rows[a]==expected,(hex(a),rows[a])
# Whole normal CFG: every conditional stays in the body; only one normal return.
ins={i.address:i for i in md.disasm(body,start)}
visited=set(); todo=[start]
while todo:
    a=todo.pop()
    if a in visited:continue
    visited.add(a);i=ins[a]
    if i.mnemonic=='ret':continue
    if i.mnemonic.startswith('j'):
        target=int(i.op_str,16);assert target in ins;todo.append(target)
        if i.mnemonic=='jmp':continue
    todo.append(a+i.size)
assert [a for a in visited if ins[a].mnemonic=='ret']==[0x4d51f6a]
assert 0x4d51f8c not in visited # landing pad is distinct from normal entry
S=P/'scratch';S.mkdir(exist_ok=True)
def run(cmd,ok=True):
    r=subprocess.run([str(x) for x in cmd],text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    if ok and r.returncode:raise AssertionError(r.stdout)
    return r
rustc=['rustc','--edition=2024','-C','opt-level=2','-D','warnings']
r=run(rustc+['--test',P/'tests.rs','-o',S/'tests']); tests=run([S/'tests'])
run(rustc+[P/'compare.rs','-o',S/'compare'])
array_tag=int(rows[0x4d51ed1][1].split(', ')[1],16)
tags=sorted(set([0,1,4,5,7,255,1<<32,(1<<63)-1,1<<63,(1<<64)-1,array_tag]+[array_tag^(1<<i) for i in range(64)]+[array_tag+i for i in range(-4,5)]))
expected=[]
for tag in tags:
    # Static truth table from test/cmovs/cmp at ee5..efb and saved-tag cleanup.
    selector = (tag ^ (1<<63)) if tag & (1<<63) else 5
    if selector == 4: row=('array',29,29,29)
    elif selector == 5: row=('object,release' if tag & (1<<63) else 'object',23,23,23)
    else: row=('invalid,release',7,0xfedcba9876543210,99)
    expected.append(f'{tag:016x}\t'+ '\t'.join(map(str,row)))
actual=run([S/'compare']+[f'{tag:x}' for tag in tags]).stdout.splitlines()
assert actual==expected, 'compiled Rust disagrees with instruction-derived boundary table'
(S/'comparison.tsv').write_text('tag\tevents\toutput0\toutput1\toutput22\n'+'\n'.join(actual)+'\n', encoding="utf-8")
source=(P/'dispatch.rs').read_text(encoding="utf-8")
mutants=[
 ('array_tag','0000_0000_0004','0000_0000_0003'),
 ('object_sign','else if (tag as i64) >= 0','else if (tag as i64) > 0'),
 ('negative_object',' || tag == ARRAY + 1',''),
 ('error_tag','out[0] = 7','out[0] = 1'),
 ('error_payload','out[1] = error','out[1] = 0'),
 ('no_release','if self.needed','if false && self.needed'),
 ('double_release_array','needed: (tag as i64) < 0 && tag != ARRAY','needed: (tag as i64) < 0'),
 ('payload_offset','&mut guard.input[1..]','&mut guard.input[..]'),
 ('recheck_mutated_tag','if self.needed','if self.needed && (self.input[0] as i64) < 0'),
]
logs=[]
for name,old,new in mutants:
    assert old in source
    d=S/name;d.mkdir(exist_ok=True)
    (d/'dispatch.rs').write_text(source.replace(old,new,1), encoding="utf-8");shutil.copyfile(P/'tests.rs',d/'tests.rs')
    # warnings are not mutation rejection evidence; require a successful build and failing tests.
    run(['rustc','--edition=2024','-C','opt-level=2','--test',d/'tests.rs','-o',d/'tests'])
    result=run([d/'tests'],ok=False);assert result.returncode==101,(name,result.stdout)
    logs.append(name+': rejected by Rust assertions (101)\n'+result.stdout)
(S/'mutations.txt').write_text('\n'.join(logs), encoding="utf-8")
print('artifact and focused FDE/CIE/call windows: PASS')
print(f'normal CFG: {len(visited)} instructions; full FDE: {len(ins)} instructions')
print(f'local byte-corruption controls: {len(body)} rejected; source mutants: {len(mutants)} rejected')
print(f'compiled Rust / instruction-derived table: {len(tags)} rows equal; no normalization')
print('Capstone '+capstone_version)
print(tests.stdout)

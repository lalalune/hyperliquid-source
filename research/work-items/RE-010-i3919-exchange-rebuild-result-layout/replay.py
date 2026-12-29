#!/usr/bin/env python3
"""Offline static layout proof and fresh owned-Rust checks; never run target code."""
import hashlib, io, json, pathlib, subprocess, sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
ROOT = pathlib.Path(__file__).resolve().parents[3]
P = pathlib.Path(__file__).resolve().parent
W = ROOT / 'work/worker20-result-layout'
W.mkdir(parents=True, exist_ok=True)
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import eh_frame_records
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
assert hashlib.sha256(data).hexdigest() == SHA
elf = ELFFile(io.BytesIO(data)); text = elf.get_section_by_name('.text')
base = text['sh_addr']; body = text.data()
cs = Cs(CS_ARCH_X86, CS_MODE_64)
rows = [line.split('\t') for line in (P / 'observations.tsv').read_text(encoding="utf-8").splitlines()]
for addr, raw, asm in rows:
    addr = int(addr, 16); raw = bytes.fromhex(raw)
    assert body[addr-base:addr-base+len(raw)] == raw
    ins = list(cs.disasm(raw, addr))
    assert len(ins) == 1 and (ins[0].mnemonic+' '+ins[0].op_str).rstrip() == asm
# Independent semantic anchors: record date/remaining time, summary fields,
# empty discriminant, caller skip, and collector stride/embedded vector.
facts = {
0x420583b:'mov dword ptr [rax + rcx*8 + 0x3c], edx',
0x4205847:'mov qword ptr [rax + rcx*8 + 0x40], rdx',
0x4205c4a:'xor edx, edx',
0x4205c56:'mov edx, 1',
0x4205c87:'mov qword ptr [rax + 0x18], r15',
0x4205c8b:'mov qword ptr [rax + 0x20], rdx',
0x4205c98:'mov qword ptr [rax + 0x30], rcx',
0x391419a:'call 0x4205370',
0x39141a7:'cmp r15, 2',
0x3914245:'imul rcx, r13, 0x68',
0x391425c:'mov qword ptr [rax + rcx + 0x18], r12',
0x3914273:'mov qword ptr [rax + rcx + 0x38], r15',
}
lookup = {int(a,16): bytes.fromhex(b) for a,b,_ in rows}
def check_fact(a, raw):
    ins = next(cs.disasm(raw, a))
    assert (ins.mnemonic+' '+ins.op_str).rstrip() == facts[a]
for a in facts: check_fact(a, lookup[a])
# Mutate instruction operands, bypassing outer digest/retained-byte checks.
for a in [0x420583b,0x4205847,0x4205c56,0x4205c8b,0x39141a7,0x3914245]:
    bad = bytearray(lookup[a]); bad[-1] ^= 4
    try: check_fact(a, bad)
    except AssertionError: pass
    else: raise AssertionError('semantic corruption accepted')
_, fdes = eh_frame_records(data)
bounds = [f for f in fdes if f['start'] in (0x4205370,0x3914040)]
assert len(bounds)==2
assert next(f for f in bounds if f['start']==0x4205370)['end']==0x4205dde
for a in lookup: assert any(f['start']<=a<f['end'] for f in bounds)
# The retained call is PC-relative and resolves directly; no data relocation
# overrides any instruction in the selected producer/caller slices.
for section in elf.iter_sections():
    if isinstance(section, RelocationSection):
        for r in section.iter_relocations():
            assert not any(a<=r['r_offset']<a+len(b) for a,b in lookup.items())
def run(args, ok=True):
    r=subprocess.run([str(a) for a in args],cwd=ROOT,text=True,capture_output=True)
    if ok and r.returncode: raise RuntimeError(r.stdout+r.stderr)
    return r
version=run(['rustc','--version']).stdout.strip(); assert '1.95.0' in version
source=ROOT/'src/node115-funding-settlement-user'
objects=[]
for n in range(2):
    out=W/str(n); out.mkdir(exist_ok=True)
    lib=out/'libnode115_funding_settlement_user.rlib'
    run(['rustc','--edition=2021','--crate-name=node115_funding_settlement_user','--crate-type=rlib','-O',source/'lib.rs','-o',lib])
    native=out/'libfunding_result_layout.rlib'
    run(['rustc','--edition=2021','--crate-name=funding_result_layout','--crate-type=rlib','-O',P/'recovery.rs','--extern',f'node115_funding_settlement_user={lib}','-o',native])
    dep=['--extern',f'funding_result_layout={native}','--extern',f'node115_funding_settlement_user={lib}','-L',out]
    run(['rustc','--edition=2021','-O',P/'check.rs',*dep,'-o',out/'check'])
    print(run([out/'check']).stdout.strip())
    obj=out/'probe.o'
    run(['rustc','--edition=2021','--crate-type=lib','--emit=obj','-O',P/'probe.rs',*dep,'-o',obj])
    e=ELFFile(io.BytesIO(obj.read_bytes())); sym=e.get_section_by_name('.symtab').get_symbol_by_name('funding_result_view')[0]
    section=e.get_section(sym['st_shndx']); raw=section.data()[sym['st_value']:sym['st_value']+sym['st_size']]
    rel=[]
    for sec in e.iter_sections():
        if isinstance(sec,RelocationSection) and sec['sh_info']==sym['st_shndx']:
            rel += [dict(r.entry) for r in sec.iter_relocations()]
    assert not rel, rel
    assert not any(i.mnemonic=='call' for i in cs.disasm(raw,0))
    objects.append(raw)
assert objects[0]==objects[1]
(W/'compiler.hex').write_text(objects[0].hex()+'\n', encoding="utf-8")
# Source corruptions must fail owned tests, not just source/digest comparison.
for label,old,new in [
 ('tag','Some(largest) => (1,','Some(largest) => (2,'),
 ('user','largest.user),','[0; 20]),'),
 ('offset','pub capacity: usize,\n    pub records: *const Record,','pub records: *const Record,\n    pub capacity: usize,')]:
    out=W/label; out.mkdir(exist_ok=True)
    native=(P/'recovery.rs').read_text(encoding="utf-8"); assert old in native
    (out/'lib.rs').write_text(native.replace(old,new,1), encoding="utf-8")
    lib=out/'libfunding_result_layout.rlib'
    run(['rustc','--edition=2021','--crate-name=funding_result_layout','--crate-type=rlib','-O',out/'lib.rs','--extern',f'node115_funding_settlement_user={W/"0/libnode115_funding_settlement_user.rlib"}','-o',lib])
    run(['rustc','--edition=2021','-O',P/'check.rs','--extern',f'funding_result_layout={lib}','--extern',f'node115_funding_settlement_user={W/"0/libnode115_funding_settlement_user.rlib"}','-L',W/'0','-o',out/'check'])
    r=run([out/'check'],False); assert r.returncode!=0 and 'assertion' in r.stderr
    (out/'negative.log').write_text(r.stderr, encoding="utf-8")
# The borrow must keep the original owner alive.
borrow=W/'borrow.rs'
borrow.write_text('extern crate funding_result_layout; use funding_result_layout::*; fn main(){let s=Settlement{records:Vec::new(),total_payment:0,largest:None}; let v=s.native_view(); drop(s); println!("{}",v.length);}', encoding="utf-8")
r=run(['rustc','--edition=2021',borrow,'--extern',f'funding_result_layout={W/"0/libfunding_result_layout.rlib"}','-L',W/'0','-o',W/'borrow'],False)
assert r.returncode and 'E0505' in r.stderr
report={'target_sha256':SHA,'compiler':version,'fde':bounds,'retained_instructions':len(rows),'semantic_anchors':len(facts),'target_mutations_rejected':6,'source_mutations_rejected':3,'owner_lifetime_control':'E0505','compiler_bytes':len(objects[0]),'compiler_sha256':hashlib.sha256(objects[0]).hexdigest(),'two_builds_equal':True,'compiler_calls':0,'compiler_relocations':[],'target_byte_identity':'not claimed; new borrowing adapter has no standalone target FDE','masks':[]}
(W/'report.json').write_text(json.dumps(report,indent=2)+'\n', encoding="utf-8")
for name in ['report.json','compiler.hex']:
    if (P/name).exists(): assert (P/name).read_bytes()==(W/name).read_bytes(),name
print(json.dumps(report,sort_keys=True))

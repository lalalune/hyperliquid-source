#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Static target checks and native execution of only newly compiled Rust tests."""
import hashlib, io, json, struct, subprocess, tempfile, sys
from pathlib import Path
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
P=Path(__file__).resolve().parent
R=json.loads((P/'records.json').read_text(encoding="utf-8"))
def need(ok, message):
    if not ok: raise ValueError(message)
def sha(b): return hashlib.sha256(b).hexdigest()
def command(args, success=True):
    p=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    if success: need(p.returncode==0,p.stdout)
    return p
b=Path('artifacts/node/115/hl-node').read_bytes()
need(sha(b)==R['target_sha256'],'wrong #115 artifact')
e=ELFFile(io.BytesIO(b))
def read(a,n):
    ss=[s for s in e.iter_sections() if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']]
    need(len(ss)==1,'address mapping')
    s=ss[0]; off=s['sh_offset']+a-s['sh_addr']; return b[off:off+n]
cs=Cs(CS_ARCH_X86,CS_MODE_64)
for f in R['functions']:
    raw=read(f['start'],f['end']-f['start'])
    need(sha(raw)==f['sha256'],'body identity')
    for k in ['fde','cie']:
        v=bytes.fromhex(f[k+'_hex']); need(read(f[k],len(v))==v,'unwind identity')
    v=bytes.fromhex(f['fde_hex'])
    need(f['fde']+8+struct.unpack_from('<i',v,8)[0]==f['start'],'FDE start')
    need(struct.unpack_from('<I',v,12)[0]==f['end']-f['start'],'FDE range')
    got=[[i.address,i.bytes.hex(),i.mnemonic,i.op_str] for i in cs.disasm(raw,f['start'])]
    need(got==f['instructions'],'disassembly drift')
    need(sum(len(bytes.fromhex(i[1])) for i in got)==len(raw),'incomplete body')
    if f['start']==0x276a2d0:
        addresses={i[0] for i in got}
        for a,h,m,op in got:
            if m.startswith('j'):need(int(op,16) in addresses,'unclosed branch')
for x in R['literals']:need(read(x['address'],len(x['text']))==x['text'].encode(),'field key')
for x in R['callers']:
    need(sha(read(x['caller_start'],x['caller_end']-x['caller_start']))==x['caller_sha256'],'caller body')
    ins=list(cs.disasm(read(x['caller_start'],x['caller_end']-x['caller_start']),x['caller_start']))
    need(any(i.address==x['address'] and i.mnemonic=='call' and int(i.op_str,16)==0x276a2d0 for i in ins),'caller edge')
# Operand checks separate from saved bodies and digest guards. They bind the
# structure, exact-one predicate, all input lanes and main helper destinations.
obligations={
 0x276a2fe:('mov','edx, 0xd'),0x276a334:('mov','edx, 0xd'),
 0x276a3c5:('mov','edx, 2'),0x276a3e7:('mov','edx, 2'),
 0x276a349:('mov','r12, qword ptr [r15 + 0x10]'),
 0x276a400:('mov','r12, qword ptr [r15 + 0x18]'),
 0x276a46d:('mov','rdx, qword ptr [r15 + 0x20]'),
 0x276a48d:('mov','r12, qword ptr [r15 + 0x28]'),
 0x276a4f6:('cmp','dword ptr [r15], 1'),
 0x276a4fc:('mov','rdx, qword ptr [r15 + 8]'),
 0x276a594:('mov','rdx, qword ptr [r15 + 0x30]'),
 0x276a5b4:('lea','r8, [r15 + 0x60]'),0x276a5dc:('lea','r8, [r15 + 0x6c]'),
 0x276a604:('mov','r8, qword ptr [r15 + 0x38]'),0x276a62c:('mov','r8, qword ptr [r15 + 0x40]'),
 0x276a654:('mov','r8, qword ptr [r15 + 0x48]'),0x276a67c:('mov','rdx, qword ptr [r15 + 0x50]'),
 0x276a698:('mov','r8d, dword ptr [r15 + 0x78]'),0x276a6bc:('mov','r8, qword ptr [r15 + 0x58]'),
 0x276a303:('call','0x25e7670'),0x276a339:('call','0x25e7940'),
 0x276a5cc:('call','0x282f170'),0x276a5f4:('call','0x282f170'),
 0x276a61c:('call','0x282f940'),0x276a644:('call','0x282f940'),0x276a66c:('call','0x282f940'),
 0x276a688:('call','0x282efd0'),0x276a6b0:('call','0x282f2d0'),0x276a6d4:('call','0x282fb40'),
}
def check_instruction(a,raw,want):
    z=list(cs.disasm(raw,a));need(len(z)==1 and (z[0].mnemonic,z[0].op_str)==want,'semantic operand drift')
controls=0
for a,want in obligations.items():
    i=next(cs.disasm(read(a,15),a));raw=bytes(i.bytes);check_instruction(a,raw,want)
    # Change the operand's final byte, bypassing full-image/body guards.
    bad=bytearray(raw);bad[-1]^=1
    try:check_instruction(a,bytes(bad),want)
    except ValueError:controls+=1
    else:raise ValueError('native mutation survived')
print(f'Target digest, {len(R["functions"])} complete FDEs, literals, caller and closed main CFG pass; {controls} operand mutations rejected.')
print(command(['rustc','+1.95.0','--version']).stdout.strip())
source=(P/'candidate.rs').read_text(encoding="utf-8")
common=['rustc','+1.95.0','--edition=2021','-C','opt-level=3','-C','overflow-checks=yes']
with tempfile.TemporaryDirectory(prefix='.context-writer-', dir=P) as td:
    t=Path(td)
    print(command(common+['--test',str(P/'candidate.rs'),'-o',str(t/'tests')]).stdout,end='')
    print(command([str(t/'tests')]).stdout,end='')
    for name,old,new in [('arity','Event::Map(13)','Event::Map(12)'),('option','c.tx_tag == 1','c.tx_tag != 0'),('hardfork_round','"round", c.hardfork_round','"round", c.round'),('time_lane','Event::Time(c.prev_time)','Event::Time(c.time)')]:
        implementation, tests = source.split('#[cfg(test)]',1)
        need(implementation.count(old)==1,'mutation anchor')
        q=t/(name+'.rs');q.write_text(implementation.replace(old,new)+'#[cfg(test)]'+tests, encoding="utf-8")
        command(common+['--test',str(q),'-o',str(t/name)])
        test=command([str(t/name)],False);need(test.returncode!=0,'source mutation survived')
        print(name+': compiled mutant rejected by tests')
    command(common+['--crate-type=lib','--crate-name=context_probe','--emit=obj',str(P/'candidate.rs'),'-o',str(t/'candidate.o')])
    obj=ELFFile(io.BytesIO((t/'candidate.o').read_bytes()))
    sym=next(s for s in obj.get_section_by_name('.symtab').iter_symbols() if s.name=='context_candidate')
    section=obj.get_section(sym['st_shndx']);code=section.data()[sym['st_value']:sym['st_value']+sym['st_size']]
    original=read(0x276a2d0,0x469)
    comparison={'target_start':'0x276a2d0','target_end':'0x276a739','target_length':len(original),'target_sha256':sha(original),'candidate_length':len(code),'candidate_sha256':sha(code),'candidate_hex':code.hex(),'raw_equal':code==original,'normalization':'none','status':'unmatched; helper callbacks and Result ABI differ'}
    if '--record' in sys.argv:(P/'comparison.json').write_text(json.dumps(comparison,indent=2)+'\n', encoding="utf-8")
    else:need(comparison==json.loads((P/'comparison.json').read_text(encoding="utf-8")),'fresh compiler comparison drift')
    print(f'Full FUNC comparison: candidate {len(code)} bytes, target {len(original)} bytes; raw equal={code==original}; no masks.')
print('PASS: static evidence and helper-contract candidate; no target execution or equivalence claim.')

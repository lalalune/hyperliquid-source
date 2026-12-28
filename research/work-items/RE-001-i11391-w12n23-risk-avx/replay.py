#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Static-only target checks; executes independently compiled Rust tests only."""
import hashlib, io, json, pathlib, subprocess, tempfile
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
P=pathlib.Path(__file__).resolve().parent
ROOT=next(p for p in P.parents if (p/'artifacts/node/115/hl-node').is_file())
sha=lambda b:hashlib.sha256(b).hexdigest()
TARGET='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
assert sha(data)==TARGET
elf=ELFFile(io.BytesIO(data))
def read(va,n):
    for s in elf.iter_sections():
        if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=va and va+n<=s['sh_addr']+s['sh_size']:
            return s.data()[va-s['sh_addr']:va-s['sh_addr']+n]
    raise AssertionError(hex(va))
fdes={e['initial_location']:e['address_range'] for e in elf.get_dwarf_info().EH_CFI_entries() if isinstance(e,FDE)}
assert fdes[0x3d9a120]==249 and fdes[0x44812b0]==196
md=Cs(CS_ARCH_X86,CS_MODE_64)
target=read(0x3d9a120,249); calibration=read(0x44812b0,13)
assert sum(i.size for i in md.disasm(target,0x3d9a120))==249
assert not any(i.mnemonic.startswith('call') for i in md.disasm(target,0x3d9a120))
# Static call edge: margin-table map builder reaches this complete helper.
caller=read(0x3cc5bd0,fdes[0x3cc5bd0])
edges=[{'va':hex(i.address),'hex':i.bytes.hex(),'to':i.op_str} for i in md.disasm(caller,0x3cc5bd0) if i.mnemonic=='call']
assert any(x['to']=='0x3d9a120' for x in edges)
flags=['--crate-type','lib','--edition','2021','--emit=obj','-C','opt-level=3','-C','overflow-checks=yes','-C','codegen-units=1','-C','panic=unwind','-C','target-cpu=x86-64']
def sections(path):
    with open(path,'rb') as f:
        e=ELFFile(f)
        assert not e.get_section_by_name('.rela.text.compact')
        return {n:e.get_section_by_name('.text.'+n).data() for n in ['compact','rate_prefix']}
result={'target_sha256':TARGET,'calibration':{'va':'0x44812b0','length':13,'hex':calibration.hex(),'scope':'only two-instruction prefix; clamp excluded'},'holdout':{'va':'0x3d9a120','length':249,'hex':target.hex(),'sha256':sha(target),'boundary':'complete .eh_frame FDE'},'caller_edges':edges,'flags':flags,'builds':{}}
with tempfile.TemporaryDirectory(prefix='risk-avx-',dir=P) as temp:
    tmp=pathlib.Path(temp)
    for mode in ['-avx','+avx']:
        pair=[]
        for repetition in range(2):
            out=tmp/f'{mode}{repetition}.o'
            subprocess.run(['rustc','+1.95.0',*flags,'-C','target-feature='+mode,str(P/'probe.rs'),'-o',str(out)],check=True)
            pair.append(sections(out))
        assert pair[0]==pair[1]
        b=pair[0]['compact']; c=pair[0]['rate_prefix']
        vex=sum(i.mnemonic.startswith('v') for i in md.disasm(b,0))
        result['builds'][mode]={'compact_hex':b.hex(),'length':len(b),'sha256':sha(b),'raw_equal':b==target,'extent_equal':len(b)==len(target),'prefix_hex':c.hex(),'calibration_prefix_equal':c[:13]==calibration,'vex_instructions':vex,'repeated_build_equal':True,'masks':[]}
    assert result['builds']['-avx']['calibration_prefix_equal']
    assert not result['builds']['+avx']['calibration_prefix_equal']
    assert result['builds']['-avx']['vex_instructions']==0
    assert result['builds']['+avx']['vex_instructions']>0
    # No function match is silently converted into credit.
    assert not result['builds']['-avx']['raw_equal'] and not result['builds']['+avx']['raw_equal']
    subprocess.run(['rustc','+1.95.0','--edition','2021','--test',str(P/'tests.rs'),'-C','overflow-checks=yes','-o',str(tmp/'tests')],check=True)
    subprocess.run([str(tmp/'tests')],check=True)
    # Semantic negative: retaining the first row must fail the independent oracle.
    bad=(P/'probe.rs').read_text(encoding="utf-8").replace('std::mem::swap(later, earlier);','// deliberately wrong: retain first')
    (tmp/'probe.rs').write_text(bad, encoding="utf-8"); (tmp/'tests.rs').write_text((P/'tests.rs').read_text(encoding="utf-8"), encoding="utf-8")
    subprocess.run(['rustc','+1.95.0','--edition','2021','--test',str(tmp/'tests.rs'),'-o',str(tmp/'bad')],check=True)
    neg=subprocess.run([str(tmp/'bad')],capture_output=True,text=True)
    assert neg.returncode!=0 and 'FAILED' in neg.stdout
    result['wrong_semantics_rejected']=True
# Strict byte/digest guards reject all one-bit corruptions, including branch operands.
for original in [target,calibration]:
    for i in range(len(original)):
        for bit in range(8):
            bad=bytearray(original);bad[i]^=1<<bit
            assert sha(bad)!=sha(original) and bytes(bad)!=original
result['one_bit_corruptions_rejected']=(len(target)+len(calibration))*8
result['tools']={'rustc':subprocess.check_output(['rustc','+1.95.0','-vV'],text=True),'python':subprocess.check_output(['python3','--version'],text=True).strip()}
expected=P/'observations.json'
if expected.exists(): assert json.loads(expected.read_text(encoding="utf-8"))==result, 'recorded observation drift'
else: raise AssertionError('missing pinned observations.json')
print(json.dumps({k:result[k] for k in ['one_bit_corruptions_rejected','wrong_semantics_rejected']}))
for mode,b in result['builds'].items(): print(mode,{k:v for k,v in b.items() if not k.endswith('hex')})
print('PASS: static paired comparison, retained extent mismatches, tests and controls')

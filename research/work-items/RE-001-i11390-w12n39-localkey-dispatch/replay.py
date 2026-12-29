#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""No-argument offline replay. Never executes the captured artifact."""
import hashlib, io, json, pathlib, struct, subprocess, tempfile
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

P = pathlib.Path(__file__).resolve().parent
ROOT = next(x for x in P.parents if (x/'artifacts/node/115/hl-node').is_file())
DIGEST='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START=0x4f0a400
SLOTS=[0x64e6cc0,0x64e6ca0,0x64e6ca8,0x64df730,0x64e09a8,0x64df848,0x64df4c0]
sha=lambda b:hashlib.sha256(b).hexdigest()

def capture():
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    assert sha(data)==DIGEST, 'artifact digest'
    elf=ELFFile(io.BytesIO(data))
    def read(va,n):
        for s in elf.iter_sections():
            if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=va and va+n<=s['sh_addr']+s['sh_size']:
                return s.data()[va-s['sh_addr']:va-s['sh_addr']+n]
        raise ValueError(hex(va))
    rel={r['r_offset']:r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
    slots={hex(a):{'type':rel[a]['r_info_type'],'addend':hex(rel[a]['r_addend'])} for a in SLOTS}
    addresses={START,0x5661470,0x4f34df0,0x5bbfe20}|{rel[a]['r_addend'] for a in SLOTS}
    frames={}
    for x in elf.get_dwarf_info().EH_CFI_entries():
        if x.__class__.__name__=='FDE' and x['initial_location'] in addresses:
            a=x['initial_location']; n=x['address_range']; b=read(a,n)
            frames[hex(a)]={'length':n,'fde_offset':x.offset,'cie_offset':x.cie.offset,'sha256':sha(b),'hex':b.hex()}
    assert len(frames)==len(addresses)
    assert frames[hex(START)]['length']==334
    loc=0x649f858;r=rel[loc];assert r['r_info_type']==8
    raw=read(loc,24);n,line,col=struct.unpack('<QII',raw[8:])
    location={'va':hex(loc),'raw_hex':raw.hex(),'file_relocation':hex(r['r_addend']),'file':read(r['r_addend'],n).decode(),'line':line,'column':col}
    assert location['file'].endswith('/library/std/src/thread/local.rs') and (line,col)==(479,25)
    md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
    b=bytes.fromhex(frames[hex(START)]['hex']);ins=list(md.disasm(b,START));assert sum(i.size for i in ins)==len(b)
    decoded=[{'va':hex(i.address),'hex':i.bytes.hex(),'text':i.mnemonic+' '+i.op_str} for i in ins]
    return {'artifact_sha256':DIGEST,'coordinate':'ELF virtual address','frames':frames,'slots':slots,'location':location,'instructions':decoded}

def check(actual, expected):
    assert actual==expected, 'focused static records differ'

def command(args, ok=True):
    r=subprocess.run([str(x) for x in args],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    if ok: assert r.returncode==0, r.stdout
    return r

def build(tmp):
    obj=tmp/'candidate.o'
    args=['rustc','+1.95.0','--edition=2021','--crate-name','w12n39','--crate-type','lib','--emit=obj','-C','opt-level=3','-C','overflow-checks=yes','-C','panic=unwind','--remap-path-prefix',str(P)+'=/packet',P/'candidate.rs','-o',obj]
    command(args)
    elf=ELFFile(io.BytesIO(obj.read_bytes()));sym=next(s for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name=='candidate')
    sec=elf.get_section(sym['st_shndx']);b=sec.data()[sym['st_value']:sym['st_value']+sym['st_size']]
    rel=[]
    for s in elf.iter_sections():
        if s['sh_type']=='SHT_RELA' and s['sh_info']==sym['st_shndx']:
            syms=elf.get_section(s['sh_link'])
            for r in s.iter_relocations():
                rel.append({'offset':r['r_offset'],'type':r['r_info_type'],'addend':r['r_addend'],'symbol':syms.get_symbol(r['r_info_sym']).name})
    original=bytes.fromhex(json.loads((P/'records.json').read_text(encoding="utf-8"))['frames'][hex(START)]['hex'])
    return {'target_length':len(original),'candidate_length':len(b),'target_sha256':sha(original),'candidate_sha256':sha(b),'raw_equal':b==original,'normalization':None,'mode':'extent-mismatch' if len(b)!=len(original) else 'raw-unequal','candidate_hex':b.hex(),'relocations':rel}

def main():
    expected=json.loads((P/'records.json').read_text(encoding="utf-8"));actual=capture();check(actual,expected)
    for field in ['body','extent','callee','location','digest']:
        bad=json.loads(json.dumps(actual))
        if field=='body':bad['frames'][hex(START)]['hex']='00'+bad['frames'][hex(START)]['hex'][2:]
        if field=='extent':bad['frames'][hex(START)]['length']-=1
        if field=='callee':bad['slots'][hex(SLOTS[0])]['addend']='0x5bc0b41'
        if field=='location':bad['location']['line']+=1
        if field=='digest':bad['artifact_sha256']='0'*64
        try:check(bad,expected)
        except AssertionError:pass
        else:raise AssertionError('accepted corruption '+field)
    for row in json.loads((P/'callee-records.json').read_text(encoding="utf-8")):
        body=bytes.fromhex(row['focused_source_hex'])
        assert sha(body)==row['focused_source_sha256']==row['source']['body_sha256']
        assert row['source_span_equals_target'] and body.hex()==actual['frames'][hex(row['start'])]['hex']
    print('Authenticated #115; FDE extents, complete instructions, location and callee slots replayed; five record corruption controls rejected.')
    with tempfile.TemporaryDirectory(prefix='.replay-',dir=P) as td:
        tmp=pathlib.Path(td)
        result=build(tmp);check(result,json.loads((P/'comparison.json').read_text(encoding="utf-8")))
        command(['rustc','+1.95.0','--edition=2021','--test',P/'candidate.rs','-o',tmp/'tests'])
        print(command([tmp/'tests']).stdout)
        mutant=tmp/'mutant.rs';mutant.write_text((P/'candidate.rs').read_text(encoding="utf-8").replace('queue_xor >= 2','queue_xor >= 1'), encoding="utf-8")
        command(['rustc','+1.95.0','--edition=2021','--test',mutant,'-o',tmp/'mutant-tests'])
        rejected=command([tmp/'mutant-tests'],ok=False)
        assert rejected.returncode!=0 and 'tests::wake_boundaries ... FAILED' in rejected.stdout
        print('Wake-threshold source mutation rejected by boundary tests.')
        print(json.dumps({k:v for k,v in result.items() if k not in ('candidate_hex','relocations')},sort_keys=True))
    print('PASS: bounded reconstruction replay; no target execution and no equivalence claim.')

if __name__=='__main__':main()

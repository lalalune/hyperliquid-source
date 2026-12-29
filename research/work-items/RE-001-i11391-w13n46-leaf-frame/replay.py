#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Static target comparison; executes only freshly compiled independent Rust tests."""
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import tempfile
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent

def sha(b):
    return hashlib.sha256(b).hexdigest()

def run(args):
    return subprocess.check_output([str(a) for a in args], text=True, stderr=subprocess.STDOUT)

def equal(a, b):
    return len(a) == len(b) and a == b

def body(path, name):
    elf = ELFFile(io.BytesIO(path.read_bytes()))
    symbols = elf.get_section_by_name('.symtab').get_symbol_by_name(name)
    assert len(symbols) == 1
    s = symbols[0]
    assert s['st_info']['type'] == 'STT_FUNC'
    section = elf.get_section(s['st_shndx'])
    start = s['st_value'] - section['sh_addr']
    data = section.data()[start:start+s['st_size']]
    assert len(data) == s['st_size']
    for rel in elf.iter_sections():
        if rel['sh_type'] in ('SHT_RELA', 'SHT_REL') and rel['sh_info'] == s['st_shndx']:
            assert not list(rel.iter_relocations()), 'unexpected function relocation'
    return data


def main():
    manifest = HERE / 'MANIFEST.sha256'
    if manifest.exists():
        for line in manifest.read_text(encoding="utf-8").splitlines():
            digest, name = line.split('  ', 1)
            assert sha((HERE / name).read_bytes()) == digest, name
    evidence = json.loads((HERE/'target.json').read_text(encoding="utf-8"))
    root = next(p for p in HERE.parents if (p/'artifacts/node/115/hl-node').is_file())
    target = (root/'artifacts/node/115/hl-node').read_bytes()
    assert sha(target) == evidence['target_sha256'] == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
    elf = ELFFile(io.BytesIO(target))
    def at(va, size):
        sections = [s for s in elf.iter_sections() if s['sh_type'] != 'SHT_NOBITS' and s['sh_addr'] <= va and va+size <= s['sh_addr']+s['sh_size']]
        assert len(sections) == 1
        sec = sections[0]; offset = sec['sh_offset']+va-sec['sh_addr']
        return offset, target[offset:offset+size]
    report = {'target_sha256': sha(target), 'rustc': run(['rustc','+1.95.0','-vV']),
              'objdump': run(['objdump','--version']).splitlines()[0], 'records': [], 'builds': {}}
    assert '59807616e1fa2540724bfbac14d7976d7e4a3860' in report['rustc']
    for r in evidence['records']:
        offset, data = at(r['start'], r['end']-r['start'])
        assert offset == r['offset'] and data.hex() == r['hex'] and sha(data) == r['sha256']
        for key in ['fde','cie']:
            raw = bytes.fromhex(r[key+'_hex'])
            assert at(r[key],len(raw))[1] == raw
            assert struct.unpack_from('<I',raw)[0]+4 == len(raw)
        raw = bytes.fromhex(r['fde_hex'])
        assert r['fde']+4-struct.unpack_from('<I',raw,4)[0] == r['cie']
        assert r['fde']+8+struct.unpack_from('<i',raw,8)[0] == r['start']
        assert struct.unpack_from('<i',raw,12)[0] == r['end']-r['start']
        # Full bytes, exact extent, and semantic constant corruption must all fail.
        for altered in [data[:-1],data+b'\x90',bytes([data[0]^1])+data[1:],data[:-1]+b'\x90']:
            assert not equal(data,altered)
        report['records'].append({'name':r['name'],'target_hex':data.hex(),'full_extent':len(data),'corruption_controls':4})
    code=elf.get_section_by_name('.text'); raw=code.data(); pos=0; calls=[]
    while True:
        pos=raw.find(b'\xe8',pos)
        if pos<0 or pos+5>len(raw): break
        dest=code['sh_addr']+pos+5+struct.unpack_from('<i',raw,pos+1)[0]
        if dest in [r['start'] for r in evidence['records']]: calls.append(pos)
        pos+=1
    assert not calls, 'new possible direct call requires instruction qualification'
    for r in evidence['records']:
        assert r['direct_calls'] == []
        found=[]
        for sec in elf.iter_sections():
            if sec['sh_type']=='SHT_RELA':
                for rel in sec.iter_relocations():
                    if rel['r_addend']==r['start']:
                        found.append({'section':sec.name,'offset':hex(rel['r_offset']),'type':rel['r_info_type'],'addend':hex(rel['r_addend'])})
        assert found == r['relocation_references']
    with tempfile.TemporaryDirectory(prefix='.replay-',dir=HERE) as td:
        temp=Path(td)
        for mode in ['no','yes']:
            out=temp/(mode+'.o')
            args=['rustc','+1.95.0','--crate-type','lib','--edition','2024','-C','opt-level=3','-C','codegen-units=1','-C','panic=unwind','-C','force-frame-pointers='+mode,'--emit=obj',HERE/'probe.rs','-o',out]
            run(args)
            results={}
            for r in evidence['records']:
                data=body(out,r['name']);original=bytes.fromhex(r['hex'])
                results[r['name']]={'hex':data.hex(),'size':len(data),'sha256':sha(data),'raw_equal':equal(data,original)}
            assert results['empty_words']['raw_equal'] == (mode=='no')
            assert not results['tagged_payload']['raw_equal']
            if mode=='yes':
                assert all(v['hex'].startswith('554889e5') for v in results.values())
            report['builds'][mode]={'results':results,'disassembly':run(['objdump','-d','-Mintel',out]).replace(str(out),'<object>')}
            test=temp/(mode+'-tests')
            run(['rustc','+1.95.0','--test','--edition','2024','-C','opt-level=3','-C','force-frame-pointers='+mode,HERE/'probe.rs','-o',test])
            result=run([test,'--test-threads=1']);assert '2 passed; 0 failed' in result
            report['builds'][mode]['tests']=result
        mutant=temp/'mutant.rs'
        mutant.write_text((HERE/'probe.rs').read_text(encoding="utf-8").split('#[cfg(test)]')[0].replace('[0, 0, 8, 0, 0]', '[0, 0, 9, 0, 0]'), encoding="utf-8")
        mutated=temp/'mutant.o'
        run(['rustc','+1.95.0','--crate-type','lib','--edition','2024','-C','opt-level=3','-C','force-frame-pointers=no','--emit=obj',mutant,'-o',mutated])
        data=body(mutated,'empty_words')
        assert not equal(data,bytes.fromhex(evidence['records'][0]['hex']))
        report['semantic_constant_mutation_rejected_hex']=data.hex()
        # Retain and replay the earlier borrowed-input ABI candidate, also unequal.
        ref=temp/'reference.rs'
        ref.write_text((HERE/'probe.rs').read_text(encoding="utf-8").split('#[cfg(test)]')[0].replace('payload: [u8; 32])','payload: &[u8; 32])').replace('0x8000000000000013, payload }','0x8000000000000013, payload: *payload }'), encoding="utf-8")
        out=temp/'reference.o'
        run(['rustc','+1.95.0','--crate-type','lib','--edition','2024','-C','opt-level=3','-C','force-frame-pointers=no','--emit=obj',ref,'-o',out])
        data=body(out,'tagged_payload')
        assert data.hex() == report['builds']['no']['results']['tagged_payload']['hex']
        report['borrowed_input_negative_control_hex']=data.hex()
    print(json.dumps(report,indent=2))

if __name__ == '__main__':
    main()

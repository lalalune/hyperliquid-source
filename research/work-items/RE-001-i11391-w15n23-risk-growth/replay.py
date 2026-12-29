#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline static comparison; executes only newly compiled packet tests."""
import hashlib, io, json, pathlib, subprocess, tempfile
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from elftools.dwarf.callframe import FDE
import capstone
P=pathlib.Path(__file__).resolve().parent
ROOT=P.parents[2]
DIGEST='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TARGETS={'calibration':(0x59630a0,100),'holdout':(0x5963260,100)}
FLAGS=['--edition=2021','--crate-name=risk_growth','--crate-type=lib','--emit=obj','-Copt-level=3','-Coverflow-checks=yes','-Ccodegen-units=1','-Cpanic=unwind']
MD=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);MD.detail=True

def run(args):
    r=subprocess.run(args,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    if r.returncode: raise AssertionError((args,r.returncode,r.stdout,r.stderr))
    return r.stdout

def sha(b):return hashlib.sha256(b).hexdigest()
def elf(b):return ELFFile(io.BytesIO(b))
def readva(e,a,n):
    for s in e.iter_sections():
        if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']:
            return s.data()[a-s['sh_addr']:a-s['sh_addr']+n]
    raise AssertionError(hex(a))
def dis(b,a=0):return [f'{i.address:#x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}' for i in MD.disasm(b,a)]
def record(b,a=0):return {'size':len(b),'sha256':sha(b),'hex':b.hex(),'disassembly':dis(b,a)}
def functions(path):
    e=elf(path.read_bytes()); table=e.get_section_by_name('.symtab'); out={}
    for sym in table.iter_symbols():
        if sym['st_info']['type']!='STT_FUNC' or not sym['st_size']:continue
        section=e.get_section(sym['st_shndx']); offset=sym['st_value']-section['sh_addr']; body=section.data()[offset:offset+sym['st_size']]
        rs=[]
        for relsec in e.iter_sections():
            if not isinstance(relsec,RelocationSection) or relsec['sh_info']!=sym['st_shndx']:continue
            symtab=e.get_section(relsec['sh_link'])
            for r in relsec.iter_relocations():
                if offset<=r['r_offset']<offset+sym['st_size']:
                    target=symtab.get_symbol(r['r_info_sym']); name=target.name
                    if not name and isinstance(target['st_shndx'],int):name=e.get_section(target['st_shndx']).name
                    rs.append({'offset':r['r_offset']-offset,'type':r['r_info_type'],'addend':r['r_addend'],'symbol':name})
        out[sym.name]={**record(body),'relocations':rs}
    return out

def grow_for(fs,wrapper):
    links=[r['symbol'] for r in fs[wrapper]['relocations'] if 'grow_one' in r['symbol']]
    assert len(links)==1
    return fs[links[0]]

def masked_equal(target,source):
    if len(target)!=100 or len(source)!=100:return False
    keep=[i for i in range(100) if not(54<=i<58 or 96<=i<100)]
    return all(target[i]==source[i] for i in keep)

def collect():
    target_bytes=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(target_bytes)==DIGEST
    e=elf(target_bytes)
    wanted={a for a,n in TARGETS.values()}|{0x5963650}
    fdes={}
    for f in e.get_dwarf_info().EH_CFI_entries():
        if isinstance(f,FDE) and f['initial_location'] in wanted:
            fdes[hex(f['initial_location'])]=int(f['address_range'])
    assert fdes=={'0x59630a0':100,'0x5963260':100,'0x5963650':233},fdes
    target={key:record(readva(e,a,n),a) for key,(a,n) in TARGETS.items()}
    # Target direct callees and GOT slots are checked independently of normalization.
    def valid_calls(b,a):
        return (len(b)==100 and b[53]==0xe8 and b[94:96]==b'\xff\x15'
            and a+58+int.from_bytes(b[54:58],'little',signed=True)==0x5963650
            and a+100+int.from_bytes(b[96:100],'little',signed=True)==0x64df498)
    for key,(a,n) in TARGETS.items():
        b=bytes.fromhex(target[key]['hex']);assert valid_calls(b,a)
        for offset in [*range(54,58),*range(96,100)]:
            for bit in range(8):
                bad=bytearray(b);bad[offset]^=1<<bit
                assert not valid_calls(bad,a), 'retargeted call accepted'
    relative={r['r_offset']:r['r_addend'] for s in e.iter_sections() if isinstance(s,RelocationSection) for r in s.iter_relocations() if r['r_info_type']==8}
    assert relative[0x64e5a28]==0x59630a0
    edges={}
    for a in [0x5a180c1,0x5a18481]:
        b=readva(e,a,6);assert b[:2]==b'\xff\x15' and a+6+int.from_bytes(b[2:],'little',signed=True)==0x64e5a28
        edges[hex(a)]=record(b,a)
    edges['growth_pointer']={'slot':'0x64e5a28','addend':hex(relative[0x64e5a28])}
    edges['error_pointer']={'slot':'0x64df498','addend':hex(relative[0x64df498])}
    result={'target_digest':DIGEST,'fde_ranges':fdes,'target':target,'target_finish_grow':record(readva(e,0x5963650,233),0x5963650),'edges':edges,'flags':FLAGS,'builds':{}}
    with tempfile.TemporaryDirectory(prefix='.replay-',dir=P) as temp:
        d=pathlib.Path(temp)
        for threshold in [0,100]:
            builds=[]
            for repeat in [0,1]:
                obj=d/f'probe-{threshold}-{repeat}.o'
                args=['rustc','+1.95.0',*FLAGS,f'-Cllvm-args=-inlinecold-threshold={threshold}',f'--remap-path-prefix={P}=/packet',str(P/'probe.rs'),'-o',str(obj)]
                run(args);builds.append(functions(obj))
            assert builds[0]==builds[1], 'repeat drift in raw function bytes or relocation records'
            fs=builds[0]; comparisons={}
            for key,wrapper in [('calibration','append_row'),('holdout','holdout')]:
                source=grow_for(fs,wrapper);src=bytes.fromhex(source['hex']);t=bytes.fromhex(target[key]['hex'])
                if threshold==100:
                    rs=source['relocations'];assert [(r['offset'],r['type'],r['addend']) for r in rs]==[(54,4,-4),(96,9,-4)]
                    assert 'finish_grow' in rs[0]['symbol'] and 'handle_error' in rs[1]['symbol']
                    assert masked_equal(t,src)
                    # Every non-relocation bit must discriminate; extent mismatches also fail.
                    rejected=0
                    for i in range(100):
                        if 54<=i<58 or 96<=i<100:continue
                        for bit in range(8):
                            bad=bytearray(src);bad[i]^=1<<bit
                            assert not masked_equal(t,bad);rejected+=1
                    assert not masked_equal(t,src[:-1]) and not masked_equal(t,src+b'\0')
                    assert not masked_equal(t,bytes.fromhex(grow_for(fs,'calibration')['hex']))
                    comparisons[key]={'raw_equal':t==src,'relocation_operand_normalized_equal':True,'non_relocation_bit_mutations_rejected':rejected,'source':source}
                else:
                    assert len(src)==48 and not masked_equal(t,src)
                    comparisons[key]={'raw_equal':t==src,'relocation_operand_normalized_equal':False,'source':source}
            result['builds'][str(threshold)]={'functions':fs,'comparisons':comparisons}
        # Test each flag regime; only new independent code executes.
        tests=[]
        for threshold in [0,100]:
            exe=d/f'tests-{threshold}'
            run(['rustc','+1.95.0','--edition=2021','--test','-Copt-level=3','-Coverflow-checks=yes',f'-Cllvm-args=-inlinecold-threshold={threshold}',str(P/'tests.rs'),'-o',str(exe)])
            tests.append(run([str(exe)]))
        bad=d/'bad';bad.mkdir()
        source=(P/'probe.rs').read_text(encoding="utf-8");assert source.count('rows.push(row);')==2
        (bad/'probe.rs').write_text(source.replace('rows.push(row);','rows.push([0;87]);',1), encoding="utf-8")
        (bad/'tests.rs').write_text((P/'tests.rs').read_text(encoding="utf-8"), encoding="utf-8")
        exe=bad/'tests'
        run(['rustc','+1.95.0','--edition=2021','--test','-Copt-level=3',str(bad/'tests.rs'),'-o',str(exe)])
        r=subprocess.run([str(exe)],text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        assert r.returncode==101 and 'growth_and_contents ... FAILED' in r.stdout
        result['test_controls']={'passing_tests_per_regime':2,'wrong_payload_exit':r.returncode}
    return result

if __name__=='__main__':
    expected=json.loads((P/'observations.json').read_text(encoding="utf-8"))
    actual=collect()
    assert actual==expected,'Evidence, raw function bytes, relocation records or controls drifted'
    for regime,b in actual['builds'].items():
        for key,c in b['comparisons'].items():
            print(f"threshold={regime} {key}: size={c['source']['size']} raw_equal={c['raw_equal']} operand_normalized_equal={c['relocation_operand_normalized_equal']}")
    print('PASS: authenticated target, complete FDEs, risk caller edges, two builds per regime, exact stored function bytes/relocations, corruption and boundary controls')

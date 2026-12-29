#!/usr/bin/env python3
"""Static #115 contract checks, two fresh Rust objects, and own-code tests. MIT."""
import hashlib, importlib.util, io, json, os, struct, subprocess, sys, tempfile
from pathlib import Path
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
old=load('ownership',ROOT/'research/work-items/RE-007-i3916-risk-ownership-worker-dispatch/check.py')
r=old.reader
sha=lambda b:hashlib.sha256(b).hexdigest()
START=0x29f9d30
# Independently transcribed assertions for the newly recovered budget and reduction blocks.
CONTRACT={
0x29f9d63:('shr','r15, 1'),0x29f9d66:('cmp','r15, r8'),0x29f9d69:('jae','0x29f9db4'),
0x29f9d6b:('mov','qword ptr [rsp + 0x10], 0'),0x29f9d74:('mov','qword ptr [rsp + 0x18], 8'),
0x29f9d7d:('mov','qword ptr [rsp + 0x20], 0'),0x29f9d8b:('lea','rcx, [r14 + r13*8]'),
0x29f9db4:('test','dl, dl'),0x29f9db6:('je','0x29f9dd2'),0x29f9dbb:('xor','edi, edi'),
0x29f9dbd:('call','0x5bbd780'),0x29f9dc2:('mov','rax, qword ptr [rax]'),
0x29f9dc5:('test','rax, rax'),0x29f9dc8:('je','0x29f9ddc'),0x29f9dca:('add','rax, 0x110'),
0x29f9dd2:('test','rcx, rcx'),0x29f9dd5:('je','0x29f9d6b'),0x29f9dd7:('shr','rcx, 1'),
0x29f9de2:('mov','rax, qword ptr [rax]'),0x29f9de5:('mov','rax, qword ptr [rax + 0x208]'),
0x29f9dec:('mov','rcx, rbp'),0x29f9def:('shr','rcx, 1'),0x29f9df2:('cmp','rcx, rax'),
0x29f9df5:('cmovbe','rcx, rax'),0x29f9e03:('sub','r13, r15'),0x29f9e06:('jb','0x29f9f7f'),
0x29f9ebc:('mov','r14, qword ptr [rsp + 0x78]'),0x29f9ec1:('mov','rsi, qword ptr [rsp + 0x80]'),
0x29f9ec9:('mov','rdi, qword ptr [rsp + 0x90]'),0x29f9ed1:('mov','rax, qword ptr [rsp + 0x98]'),
0x29f9ed9:('mov','rdx, qword ptr [rsp + 0xa0]'),0x29f9ee1:('test','rsi, rsi'),0x29f9ee4:('je','0x29f9f00'),
0x29f9ee6:('mov','rcx, qword ptr [rsp + 0x88]'),0x29f9eee:('test','rdi, rdi'),0x29f9ef1:('je','0x29f9f5f'),
0x29f9ef3:('mov','qword ptr [rsi + 0x18], rdi'),0x29f9ef7:('mov','qword ptr [rdi + 0x20], rsi'),
0x29f9efb:('add','rcx, rdx'),0x29f9f00:('mov','qword ptr [rbx], rdi'),0x29f9f03:('mov','qword ptr [rbx + 8], rax'),
0x29f9f07:('mov','qword ptr [rbx + 0x10], rdx'),0x29f9f0b:('test','r14, r14'),0x29f9f0e:('je','0x29f9f6d'),
0x29f9f20:('mov','esi, 0x28'),0x29f9f25:('mov','rdi, r14'),0x29f9f28:('xor','edx, edx'),
0x29f9f2a:('call','rbx'),0x29f9f2c:('mov','r14, r15'),0x29f9f2f:('test','r15, r15'),0x29f9f32:('je','0x29f9f6d'),
0x29f9f34:('mov','r15, qword ptr [r14 + 0x18]'),0x29f9f38:('test','r15, r15'),0x29f9f3b:('je','0x29f9f45'),
0x29f9f3d:('mov','qword ptr [r15 + 0x20], 0'),0x29f9f45:('mov','rax, qword ptr [r14]'),
0x29f9f48:('test','rax, rax'),0x29f9f4b:('je','0x29f9f20'),0x29f9f4d:('mov','rdi, qword ptr [r14 + 8]'),
0x29f9f51:('shl','rax, 3'),0x29f9f55:('lea','rsi, [rax + rax*2]'),0x29f9f59:('xor','edx, edx'),
0x29f9f5b:('call','rbx'),0x29f9f5f:('mov','rax, rsi'),0x29f9f62:('mov','qword ptr [rbx], r14'),
0x29f9f65:('mov','qword ptr [rbx + 8], rax'),0x29f9f69:('mov','qword ptr [rbx + 0x10], rcx')}
def check(ins):
    for a,(mn,op) in CONTRACT.items(): old.require(ins,a,mn,op)
    for args in old.ROUTES.values(): assert old.closure(ins,*args)==old.EXPECTED
    for a,dest in [(0x29f9d9f,0x24e5d00),(0x29f9daa,0x229ba90),(0x29f9eb7,0x2951bf0),(0x29f9fee,0x295a450),(0x29fa04e,0x295cf20)]: old.require(ins,a,'call',hex(dest))
def build(source,directory):
    obj=directory/'helper.o'
    subprocess.run(['rustc','+1.95.0','--edition=2021','--crate-type=lib','--emit=obj','-C','opt-level=3','-C','overflow-checks=yes','-C','panic=unwind',str(source),'-o',str(obj)],check=True)
    e=ELFFile(io.BytesIO(obj.read_bytes()));sym=next(s for s in e.get_section_by_name('.symtab').iter_symbols() if s.name=='mark_split_reduce')
    sec=e.get_section(sym['st_shndx']);body=sec.data()[sym['st_value']:sym['st_value']+sym['st_size']]
    assert len(body)==sym['st_size']
    rel=[]
    for s in e.iter_sections():
        if s['sh_type']=='SHT_RELA' and s['sh_info']==sym['st_shndx']:
            syms=e.get_section(s['sh_link'])
            for x in s.iter_relocations(): rel.append(dict(offset=x['r_offset'],type=x['r_info_type'],symbol=syms.get_symbol(x['r_info_sym']).name,addend=x['r_addend']))
    return body,rel

def main():
    t=r.Target();assert t.fde_extent(START)==808
    b=t.read(START,808);ins=old.decode(b,START);check(ins)
    branches=[]
    for i in ins.values():
        if i.mnemonic.startswith('j') and i.operands[0].type==X86_OP_IMM:
            assert i.operands[0].imm in ins;branches.append([hex(i.address),hex(i.operands[0].imm)])
    # Instruction-level mutations: changed condition, count offset, store/link, vector/node sizes.
    mutations=[(0x29f9df5,1),(0x29f9de5,3),(0x29f9e06,1),(0x29f9ef3,3),(0x29f9ef7,3),(0x29f9f20,1),(0x29f9f51,3),(0x29f9f3d,3)]
    for a,off in mutations:
        altered=bytearray(ins[a].bytes);altered[off]^=1
        bad=dict(ins)
        try: bad.update(old.decode(bytes(altered),a));check(bad)
        except (AssertionError,KeyError): pass
        else: raise AssertionError('surviving mutation '+hex(a))
    for a in [START+1,START+808]:
        try:t.fde_extent(a)
        except ValueError:pass
        else:raise AssertionError('false boundary accepted')
    # Both parent-join calls prove the selected direct edge; do not scan raw bytes for e8.
    caller=old.decode(t.read(0x2951bf0,t.fde_extent(0x2951bf0)),0x2951bf0)
    for a in [0x2951da8,0x2951f82]:old.require(caller,a,'call',hex(START))
    relsec=t.secs['.rela.dyn'];got={}
    for p in range(relsec['offset'],relsec['offset']+relsec['size'],24):
        off,info,add=struct.unpack_from('<QQq',t.blob,p)
        if off in [0x64e4e70,0x64df4a0,0x64df6b8]:assert info==8;got[hex(off)]=hex(add)
    assert got=={'0x64e4e70':'0x5bbc210','0x64df4a0':'0x635de30','0x64df6b8':'0x1680e80'}
    version=subprocess.check_output(['rustc','+1.95.0','--version'],text=True).strip();assert version==r.RUSTC_VERSION
    work=ROOT/'work/round8-23';work.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as a,tempfile.TemporaryDirectory(dir=work) as z:
        paths=[Path(a),Path(z)]
        for d in paths:
            (d/'helper.rs').write_bytes((HERE/'helper.rs').read_bytes())
            (d/'tests.rs').write_bytes((HERE/'tests.rs').read_bytes())
        body,rel=build(paths[0]/'helper.rs',paths[0]);body2,rel2=build(paths[1]/'helper.rs',paths[1]);assert body==body2 and rel==rel2
        subprocess.run(['rustc','+1.95.0','--edition=2021','--test',str(paths[1]/'helper.rs'),'-o',str(paths[1]/'tests')],check=True)
        subprocess.run([str(paths[1]/'tests'),'--test-threads=1'],check=True)
    mutant_results=[]
    for before,after in [('.max(','.min('),('left.len.wrapping_add(right.len)','left.len.saturating_add(right.len)'),('(*left.tail).next = right.head','(*left.tail).prev = right.head')]:
        with tempfile.TemporaryDirectory(dir=work) as d:
            d=Path(d);source=(HERE/'helper.rs').read_text(encoding="utf-8");assert before in source
            (d/'helper.rs').write_text(source.replace(before,after), encoding="utf-8");(d/'tests.rs').write_bytes((HERE/'tests.rs').read_bytes())
            subprocess.run(['rustc','+1.95.0','--edition=2021','--test',str(d/'helper.rs'),'-o',str(d/'tests')],check=True)
            proc=subprocess.run([str(d/'tests'),'--test-threads=1'],capture_output=True,text=True)
            assert proc.returncode!=0,'source mutation survived'
            mutant_results.append({'change':before+' -> '+after,'exit':proc.returncode,'failed_tests':[line for line in proc.stdout.splitlines() if line.endswith('... FAILED')]})
    report=dict(source_mutations=mutant_results,target_sha256=r.TARGET_SHA256,target_start=hex(START),target_end=hex(START+808),target_length=808,target_body_sha256=sha(b),source_length=len(body),source_body_sha256=sha(body),comparison='extent-mismatch' if len(body)!=len(b) else 'same-extent-unmatched',raw_equal=body==b,normalization_masks=[],source_relocations=rel,two_fresh_builds_equal=True,rustc=version,target_instructions=len(ins),target_direct_branches=branches,contract_assertions=len(CONTRACT),closure_routes=4,negative_controls=10,caller_edges=['0x2951da8','0x2951f82'],got=got,reader_sha256=sha(Path(r.__file__).read_bytes()),ownership_reader_sha256=sha(Path(old.__file__).read_bytes()))
    excerpt='va\tbytes\tmnemonic\toperands\n'+'\n'.join(f'{a:#x}\t{ins[a].bytes.hex()}\t{ins[a].mnemonic}\t{ins[a].op_str}'.rstrip() for a in CONTRACT)+'\n'
    if '--write' in sys.argv:
        (HERE/'comparison.json').write_text(json.dumps(report,indent=2)+'\n', encoding="utf-8");(HERE/'observations.tsv').write_text(excerpt, encoding="utf-8")
    else:
        assert report==json.loads((HERE/'comparison.json').read_text(encoding="utf-8"));assert excerpt==(HERE/'observations.tsv').read_text(encoding="utf-8")
    print(json.dumps(report,indent=2))
    print('PASS: complete target FDE checked; six own-Rust tests; two fresh builds; ten controls. No target execution or byte identity.')
if __name__=='__main__':main()

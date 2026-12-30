#!/usr/bin/env python3
"""Static instruction/provenance checks; no target execution or emulation. MIT."""
import importlib.util
import json
from pathlib import Path
import platform
import sys
import capstone
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
READER = ROOT / 'research/work-items/RE-007-node115-risk-mark-collect/verify.py'
spec = importlib.util.spec_from_file_location('mark_reader', READER)
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)
MD = Cs(CS_ARCH_X86, CS_MODE_64)
MD.detail = True
EXTENTS = {0x24e5d00:647, 0x29f9d30:808, 0x2951bf0:1618,
           0x295a450:525, 0x295cf20:518, 0x2a15d80:554, 0x2a17750:432}


def decode(blob, start):
    ins = list(MD.disasm(blob, start))
    assert sum(i.size for i in ins) == len(blob), 'incomplete decode'
    return {i.address:i for i in ins}


def imm(ins):
    assert ins.operands[0].type == X86_OP_IMM
    return ins.operands[0].imm


def rip(ins):
    op = ins.operands[-1]
    assert op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP
    return ins.address + ins.size + op.mem.disp


def require(ins, va, mnemonic, operands):
    i = ins[va]
    assert (i.mnemonic, i.op_str) == (mnemonic, operands), hex(va)


def closure(ins, segments, initial_rsi):
    """Straight-line def/use provenance only. No predicates or instructions executed."""
    reg = dict(rsp='stack', r14='ids', r15='half', r13='remaining',
               r12='capture', rsi=initial_rsi)
    stores = {}
    def address(i, op):
        m = op.mem
        assert m.segment == 0
        s = reg[i.reg_name(m.base)]
        if m.index:
            s += '+' + str(m.scale) + '*' + reg[i.reg_name(m.index)]
        if m.disp:
            s += '+' + hex(m.disp)
        return s
    for lo, hi in segments:
        pc = lo
        while pc < hi:
            i = ins[pc]
            assert pc + i.size <= hi
            if i.mnemonic == 'mov':
                dst, src = i.operands
                value = reg[i.reg_name(src.reg)]
                if dst.type == X86_OP_MEM:
                    stores[address(i,dst)] = value
                else:
                    reg[i.reg_name(dst.reg)] = value
            elif i.mnemonic == 'lea':
                reg[i.reg_name(i.operands[0].reg)] = address(i,i.operands[1])
            else:
                raise AssertionError('unexpected construction instruction '+hex(pc))
            pc += i.size
        assert pc == hi
    return [stores['stack+'+hex(k)] for k in range(0x10,0x68,8)]


EXPECTED = ['stack','stack+0x8','stack+0x68','ids+8*half','remaining',
            'capture','stack+0x8','stack+0x68','ids','half','capture']
ROUTES = {
    'initial-worker': ([(0x29f9e21,0x29f9e3d),(0x29f9e83,0x29f9eab)],'ids+8*half'),
    'worker-after-global-same-registry': ([(0x29f9e63,0x29f9eab)],'registry'),
    'cold': ([(0x29f9f98,0x29f9fe0)],'registry'),
    'cross': ([(0x29f9ff8,0x29fa040)],'registry'),
}


def copy_provenance(ins, segments, source_reg, source_offset, output_offset):
    """Def/use over MOV-only slices; each source qword carries a unique label."""
    regs={'rsp':('stack',0), source_reg:('input',0), 'rbx':('input',0)}
    output={}
    def addr(i,op):
        m=op.mem
        assert not m.index and not m.segment
        base,off=regs[i.reg_name(m.base)]
        return base,off+m.disp
    for lo,hi in segments:
        pc=lo
        while pc<hi:
            i=ins[pc]; dst,src=i.operands
            assert i.mnemonic in ('mov','movups','movaps','movdqu','movdqa','lea')
            if i.mnemonic=='lea':
                regs[i.reg_name(dst.reg)]=addr(i,src)
            else:
                if src.type==X86_OP_MEM:
                    base,off=addr(i,src)
                    assert base=='input' and src.size in (8,16)
                    value=[off+k-source_offset for k in range(0,src.size,8)]
                else:
                    value=regs[i.reg_name(src.reg)]
                if dst.type==X86_OP_MEM:
                    base,off=addr(i,dst)
                    assert base=='stack'
                    for k,label in enumerate(value): output[off+8*k]=label
                else:
                    regs[i.reg_name(dst.reg)]=value
            pc+=i.size
        assert pc==hi
    labels=[output[output_offset+k] for k in range(0,88,8)]
    assert labels==list(range(0,88,8)), 'closure copy permutation/truncation'
    return labels


def check_copies(ins):
    return {
        'cold-wrapper-to-job+8':copy_provenance(ins,[(0x295a484,0x295a4b9)],'rdx',0,0x10),
        'cross-wrapper-to-job+0':copy_provenance(ins,[(0x295cf6c,0x295cfa0)],'rcx',0,0),
        'cold-callback-to-join':copy_provenance(ins,[(0x2a1775e,0x2a17777),(0x2a177a1,0x2a177da)],'rdi',8,0x60),
        'cross-callback-to-join':copy_provenance(ins,[(0x2a15d8f,0x2a15da7),(0x2a15dcf,0x2a15e08)],'rdi',0,0x60),
    }


def ownership(ins):
    # Dispatch conditions including the second TLS read after global registry lookup.
    for va, mn, op in [
        (0x29f9d41,'mov','r14, r9'),
        (0x29f9d44,'mov','r15, rsi'),
        (0x29f9d4a,'mov','r12, qword ptr [rsp + 0xe8]'),
        (0x29f9d52,'mov','r13, qword ptr [rsp + 0xe0]'),
        (0x29f9d5a,'mov','qword ptr [rsp], rsi'),
        (0x29f9d63,'shr','r15, 1'),
        (0x29f9df9,'mov','qword ptr [rsp + 0x68], rcx'),
        (0x29f9dfe,'mov','qword ptr [rsp + 8], r15'),
        (0x29f9e03,'sub','r13, r15'),
        (0x29f9e10,'mov','rbp, 0xfffffffffffffb78'),
        (0x29f9e17,'mov','rdx, qword ptr fs:[rbp]'),
        (0x29f9e1c,'test','rdx, rdx'), (0x29f9e1f,'je','0x29f9e3f'),
        (0x29f9e45,'mov','rsi, qword ptr [rax]'),
        (0x29f9e48,'mov','rdx, qword ptr fs:[rbp]'),
        (0x29f9e4d,'test','rdx, rdx'), (0x29f9e50,'je','0x29f9f98'),
        (0x29f9e56,'cmp','qword ptr [rdx + 0x110], rsi'),
        (0x29f9e5d,'jne','0x29f9ff8'),
        (0x29f9eb5,'xor','ecx, ecx'),
        (0x29f9fe0,'sub','rsi, -0x80'),
        (0x29fa040,'sub','rsi, -0x80'),
        (0x2a177e4,'mov','ecx, 1'), (0x2a15e12,'mov','ecx, 1'),
    ]:
        require(ins,va,mn,op)
    edges = {
        0x29f9d9f:0x24e5d00, 0x29f9daa:0x229ba90,
        0x29f9eb7:0x2951bf0, 0x29f9fee:0x295a450, 0x29fa04e:0x295cf20,
        0x295a4e5:0x5bbfe20, 0x295cfc0:0x5bbfe20,
        0x2a177e9:0x2951bf0, 0x2a15e17:0x2951bf0,
        0x2951da8:0x29f9d30, 0x2951f82:0x29f9d30,
        0x2a17842:0x2a0ea10,
    }
    for site,dst in edges.items():
        assert ins[site].mnemonic == 'call' and imm(ins[site]) == dst
    # These are address-taken callbacks, not missing direct callers.
    assert rip(ins[0x295a4d6]) == 0x2a17750
    assert rip(ins[0x295cfb3]) == 0x2a15d80
    require(ins,0x295a4dd,'lea','rdx, [rsp + 8]')
    require(ins,0x295cfba,'mov','rdx, rsp')
    require(ins,0x295a4d6,'lea','rsi, [rip + 0xbd273]')
    require(ins,0x295cfb3,'lea','rsi, [rip + 0xb8dc6]')
    # Callback copy geometry: 88-byte closure is carried at job+8 (cold), job+0 (cross).
    for va,mn,op in [
        (0x295a484,'mov','rcx, qword ptr [rdx + 0x50]'),
        (0x295a488,'mov','qword ptr [rsp + 0x60], rcx'),
        (0x295a48d,'movups','xmm0, xmmword ptr [rdx + 0x40]'),
        (0x295a491,'movups','xmmword ptr [rsp + 0x50], xmm0'),
        (0x295cf8e,'movups','xmm0, xmmword ptr [rcx + 0x40]'),
        (0x295cf92,'movaps','xmmword ptr [rsp + 0x40], xmm0'),
        (0x295cf97,'mov','rax, qword ptr [rcx + 0x50]'),
        (0x295cf9b,'mov','qword ptr [rsp + 0x50], rax'),
        (0x2a177da,'lea','rdi, [rsp + 0x30]'),
        (0x2a177df,'lea','rsi, [rsp + 0x60]'),
        (0x2a15e08,'lea','rdi, [rsp + 0x30]'),
        (0x2a15e0d,'lea','rsi, [rsp + 0x60]'),
    ]:
        require(ins,va,mn,op)
    return edges


def main():
    t = reader.Target()
    ins = {}; ranges=[]
    for va,size in EXTENTS.items():
        assert t.fde_extent(va) == size
        body=t.read(va,size)
        decoded=decode(body,va); ins.update(decoded)
        # Validate all direct branch targets against instruction boundaries within each FDE.
        for i in decoded.values():
            if i.mnemonic.startswith('j') and i.operands[0].type == X86_OP_IMM:
                assert imm(i) in decoded, ('external branch',hex(i.address))
        ranges.append(dict(start=hex(va),end=hex(va+size),length=size,
                           sha256=reader.sha(body),instructions=len(decoded)))
    edges=ownership(ins)
    copies=check_copies(ins)
    routes={name:closure(ins,*args) for name,args in ROUTES.items()}
    assert all(value == EXPECTED for value in routes.values())
    assert rip(ins[0x29f9e3f]) == 0x64e4e70
    # RELATIVE relocation rather than an unrelocated GOT word.
    import struct
    sec=t.secs['.rela.dyn']
    reloc=[struct.unpack_from('<QQq',t.blob,p) for p in range(sec['offset'],sec['offset']+sec['size'],24)]
    got=[r for r in reloc if r[0]==0x64e4e70]
    assert len(got)==1 and got[0][1]==8
    controls=[]
    for bad in (0x29f9d31,0x29fa058):
        try: t.fde_extent(bad)
        except ValueError: controls.append('reject non-FDE start '+hex(bad))
        else: raise AssertionError('accepted interior/end address')
    # Decode-only mutations are isolated in memory; the target and committed bytes are untouched.
    mutations=[('cold callback +1',0x295a4d6,3),('cross callback +1',0x295cfb3,3),
               ('join call +1',0x29f9eb7,1),('cold flag 1 to 0',0x2a177e4,1)]
    for name,va,off in mutations:
        changed=bytearray(ins[va].bytes); changed[off]^=1
        mutated=dict(ins); mutated.update(decode(bytes(changed),va))
        try: ownership(mutated)
        except AssertionError: controls.append(name)
        else: raise AssertionError('surviving control '+name)
    va=0x29f9fc2  # change cold capture destination from closure+0x28 to +0x30
    changed=bytearray(ins[va].bytes); changed[-1]=0x40
    mutated=dict(ins); mutated.update(decode(bytes(changed),va))
    try:
        assert closure(mutated,*ROUTES['cold']) == EXPECTED
    except (AssertionError,KeyError): controls.append('cold capture offset changed')
    else: raise AssertionError('capture mutation survived')
    va=0x295a4a5
    changed=bytearray(ins[va].bytes); changed[-1]=0x30
    mutated=dict(ins); mutated.update(decode(bytes(changed),va))
    try: check_copies(mutated)
    except (AssertionError,KeyError): controls.append('cold job vector store overlaps preceding pair')
    else: raise AssertionError('copy mutation survived')
    try: decode(t.read(0x29f9d30,EXTENTS[0x29f9d30]-1),0x29f9d30)
    except AssertionError: controls.append('truncated FDE decode rejected')
    else: raise AssertionError('truncation accepted')
    selected=[]
    for i in ins.values():
        if (0x29f9e10 <= i.address < 0x29f9e83 or
            0x295a484 <= i.address <= 0x295a4e5 or
            0x295cf6c <= i.address <= 0x295cfc0 or
            0x2a1775e <= i.address <= 0x2a177e9 or
            0x2a15d8f <= i.address <= 0x2a15e17 or
            i.address in edges or i.address in [0x2a177e4,0x2a15e12]):
            selected.append(f'{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic}\t{i.op_str}')
    result=dict(target_sha256=reader.TARGET_SHA256, tools=dict(python=platform.python_version(),capstone=capstone.__version__),
                reader_sha256=reader.sha(READER.read_bytes()),
                public_registry_sha256=reader.sha((ROOT/'src/net-utils/vendor/rayon-core-1.12.1/src/registry.rs').read_bytes()),ranges=ranges,
                direct_edges={hex(k):hex(v) for k,v in edges.items()},
                callback_edges={'0x295a4d6':'0x2a17750','0x295cfb3':'0x2a15d80'},
                global_registry_relocation=[hex(x) for x in got[0]],
                closure_word_provenance=routes, closure_copy_qword_offsets=copies, controls=controls,
                claim='static ownership and closure construction; no execution, byte identity, or complete scheduler proof')
    if '--write' in sys.argv:
        (HERE/'observations.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
        (HERE/'instructions.tsv').write_text('va\tbytes\tmnemonic\toperands\n'+'\n'.join(selected)+'\n', encoding="utf-8")
    else:
        saved=json.loads((HERE/'observations.json').read_text(encoding="utf-8"))
        # Tool versions are recorded, but newer decoders must still reproduce every observation.
        result['tools']=saved['tools']
        assert result==saved, 'observations changed'
        assert (HERE/'instructions.tsv').read_text(encoding="utf-8") == 'va\tbytes\tmnemonic\toperands\n'+'\n'.join(selected)+'\n'
    print(f'PASS node #115 {len(ranges)} FDEs, {len(edges)} direct edges, 2 address-taken callbacks, '
          f'{len(routes)} identical 88-byte closure constructions, {len(copies)} complete closure copies, {len(controls)} negative/boundary controls')
    print('Global registry GOT relocation:',result['global_registry_relocation'])
    print('No target execution; no normalization; original extent mismatches remain open.')

if __name__=='__main__': main()

#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Static, fail-closed revalidation of one retired copy; no target execution."""
import hashlib
import io
import json
from pathlib import Path
import struct
import sys
import capstone
from capstone import x86
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import fde_extents
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
A, B = 0x5b683d0, 0x3d37710

def require(ok, why):
    if not ok:
        raise ValueError(why)

def digest(b):
    return hashlib.sha256(b).hexdigest()

def main():
    raw = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    require(digest(raw) == SHA, 'target digest')
    elf = ELFFile(io.BytesIO(raw))
    sections = list(elf.iter_sections())
    def read(va, n):
        require(n >= 0, 'negative size')
        for s in sections:
            if s['sh_addr'] <= va < s['sh_addr'] + s['sh_size']:
                require(s['sh_type'] != 'SHT_NOBITS' and va+n <= s['sh_addr']+s['sh_size'], 'section boundary')
                off = s['sh_offset'] + va-s['sh_addr']
                out = raw[off:off+n]
                require(len(out) == n, 'short read')
                return out
        raise ValueError('unmapped read')
    frames = {f['start']:f['end'] for f in fde_extents(raw)[1] if f['section']=='.text'}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    def decode(va):
        body = read(va, frames[va]-va)
        ins = list(md.disasm(body, va))
        require(sum(i.size for i in ins)==len(body), 'incomplete decode')
        return body, ins
    def refs(va):
        body, ins = decode(va)
        masked = bytearray(body)
        refs, branches = [], []
        for i in ins:
            for op in i.operands:
                if op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP:
                    require(i.disp_size==4, 'unexpected RIP field')
                    o = i.address-va+i.disp_offset
                    refs.append((o,'data',i.address+i.size+op.mem.disp))
                    masked[o:o+4]=bytes(4)
                elif op.type == x86.X86_OP_IMM and (i.group(capstone.CS_GRP_JUMP) or i.group(capstone.CS_GRP_CALL)):
                    if va <= op.imm < frames[va]:
                        require(op.imm in {j.address for j in ins}, 'branch into instruction')
                        branches.append((i.address-va,op.imm-va))
                    else:
                        require(i.imm_size==4, 'unexpected external branch field')
                        o=i.address-va+i.imm_offset
                        refs.append((o,'code',op.imm));masked[o:o+4]=bytes(4)
            if i.group(capstone.CS_GRP_CALL) or i.group(capstone.CS_GRP_JUMP):
                require(i.operands[0].type==x86.X86_OP_IMM, 'unresolved indirect control flow')
        return body, bytes(masked), refs, branches, ins
    aa, bb = refs(A), refs(B)
    require(frames[A]-A == frames[B]-B == 280, 'root FDE extents')
    require(aa[1]==bb[1] and aa[3]==bb[3], 'normalized root or local branches differ')
    require([(o,k) for o,k,_ in aa[2]]==[(33,'data'),(55,'code'),(264,'code')], 'complete destination set')
    require([(o,k) for o,k,_ in bb[2]]==[(o,k) for o,k,_ in aa[2]], 'reference destination set')
    # Derive the slice length from the actual argument-setup instructions, not adjacency marks.
    for va, decoded in [(A,aa),(B,bb)]:
        lea = next(i for i in decoded[4] if i.address-va == 0x1e)
        require(lea.mnemonic == 'lea' and lea.operands[0].reg == x86.X86_REG_RAX, 'literal address register')
        setup=[(i.address-va,i.mnemonic,i.op_str) for i in decoded[4] if 0x25<=i.address-va<0x36]
        require(setup==[(0x25,'mov','edx, 0x1d'),(0x2a,'mov','r15, rdi'),
                       (0x2d,'mov','rdi, rsi'),(0x30,'mov','r12, rsi'),(0x33,'mov','rsi, rax')], 'slice argument flow')
    x,y=aa[2][0][2],bb[2][0][2]
    require((x,y)==(0x93e9b1,0x7baa7f), 'literal destinations')
    literal=read(x,29)
    require(literal==read(y,29)==b'token_to_pending_evm_contract', 'complete literal equality')
    # There must be no relocation overlay in either literal or either root body.
    for sec in sections:
        if sec['sh_type'] in ('SHT_RELA','SHT_REL'):
            for rel in sec.iter_relocations():
                p=rel['r_offset']
                require(not any(lo<=p<hi for lo,hi in [(x,x+29),(y,y+29),(A,frames[A]),(B,frames[B])]), 'unexpected relocation')
    destinations=[{'offset':33,'kind':'slice','target':hex(x),'reference':hex(y),'length':29,'equal':True,'hex':literal.hex()}]
    for (o,k,a),(_,_,b) in zip(aa[2][1:],bb[2][1:]):
        ba,ia=decode(a);bc,ic=decode(b)
        require(len(ba)!=len(bc), 'expected callee extent mismatch')
        destinations.append({'offset':o,'kind':k,'target':hex(a),'reference':hex(b),
             'target_end':hex(frames[a]),'reference_end':hex(frames[b]),
             'target_length':len(ba),'reference_length':len(bc),
             'target_sha256':digest(ba),'reference_sha256':digest(bc),'exact_copy':False})
    # Compare against the existing independently compiled source body, without editing it.
    source=ROOT/'research/work-items/RE-004-i3908-assets-rmp-serializers-wave4/bodies.bin'
    compiled=source.read_bytes()[849:849+280]
    require(digest(compiled)=='edce6b9c2c8eee71e6514134c37a01cceedb65622e4a3df1b647c39cf82de53b','compiled input')
    cm=bytearray(compiled)
    for o,_,_ in aa[2]:cm[o:o+4]=bytes(4)
    require(bytes(cm)==aa[1], 'compiled source outside operand fields')
    controls=[]
    # Every byte of the slice matters, including its final byte.
    for p in range(29):
        mutated=bytearray(literal);mutated[p]^=1
        require(bytes(mutated)!=read(y,29),'literal corruption escaped')
    controls.append('all 29 individual literal-byte corruptions rejected')
    require(read(x,28)==read(y,28), 'prefix control')
    tail=bytearray(read(x,64));tail[29]^=1
    require(bytes(tail[:29])==literal, 'adjacent byte incorrectly included')
    controls.append('adjacent byte +29 does not affect exact 29-byte slice')
    require(read(x,64)!=read(y,64), 'old overread reproduction')
    first=next(i for i,(a,b) in enumerate(zip(read(x,64),read(y,64))) if a!=b)
    require(first>=29,'old mismatch is inside literal')
    controls.append('64-byte old comparison differs only beyond slice')
    for bad in [-1,1<<63]:
        try:read(x,bad)
        except ValueError:pass
        else:raise AssertionError('bad extent accepted')
    controls.append('negative and section-crossing read lengths rejected')
    for p in [0,279]:
        mutated=bytearray(aa[1]);mutated[p]^=1
        require(bytes(mutated)!=bb[1], 'body corruption escaped')
    controls.append('first and last body-byte corruptions rejected')
    require(destinations[1]['exact_copy'] is False and destinations[2]['exact_copy'] is False, 'callee rejection control')
    controls.append('unequal callee extents prevent promotion despite equal literal')
    result={'target_sha256':SHA,'target':hex(A),'reference':hex(B),'root_length':280,
        'target_body_sha256':digest(aa[0]),'reference_body_sha256':digest(bb[0]),
        'masked_equal':True,'mask_offsets':[33,55,264],'mask_width':4,
        'compiled_source_raw_equal':compiled==aa[0], 'destinations':destinations,
        'local_branches':aa[3], 'old_64_byte_first_difference':first,
        'old_64_byte_target_hex':read(x,64).hex(),'old_64_byte_reference_hex':read(y,64).hex(),
        'controls':controls,'verdict':'not admissible as exact copy; literal objection corrected; both callees unequal'}
    print(json.dumps(result,indent=2))
    expected=HERE/'observations.json'
    if expected.exists():require(json.loads(expected.read_text(encoding="utf-8"))==json.loads(json.dumps(result)), 'saved observations drift')

if __name__=='__main__':main()

#!/usr/bin/env python3
"""Static ELF/CFG evidence; never loads or executes captured code. MIT."""
import hashlib, io, itertools, json, pathlib, random, re, subprocess, sys
import capstone
from elftools.elf.elffile import ELFFile
P = pathlib.Path(__file__).resolve().parent
ROOT = P.parents[2]
TARGET = ROOT / 'artifacts/node/115/hl-node'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
RANGES = [(0x24e5f90,0x24e61af),(0x29f97e0,0x29f9b67),
          (0x2a8ccc0,0x2a8d335),(0x2bdf8f0,0x2beafa1)]
# Reviewed contracts, not automatically inferred labels.
ANCHORS = {
0x24e5fd0:('lea','r15, [rbp + 0x48]'),
0x24e5fdc:('mov','rcx, qword ptr [rbp + 0x54]'),
0x24e5fe3:('movabs','rdx, 0xcccccccccccccccd'),
0x24e5fed:('mul','rdx'),0x24e5ff3:('shr','rdx, 2'),
0x24e5ff7:('and','rdx, 0xfffffffffffffff8'),
0x24e5ffb:('lea','rdx, [rdx + rdx*4]'),0x24e5fff:('sub','rcx, rdx'),
0x24e6002:('cmp','rcx, qword ptr [rax]'),
0x24e6005:('jne','0x24e60c0'),
0x24e6029:('xor','esi, esi'),0x24e603f:('mov','esi, 1'),
0x24e6054:('mov','esi, 2'),0x24e6069:('mov','esi, 3'),
0x24e607e:('mov','esi, 4'),
0x24e6090:('add','r13, 0x3c58'),0x24e60ad:('call','0x4716880'),
0x24e60b5:('je','0x24e613f'),
0x24e60fe:('mov','dword ptr [rax + rcx*4 + 0x10], edx'),
0x24e6107:('movups','xmmword ptr [rax + rcx*4], xmm0'),
0x24e611c:('add','rbp, 0x60'),
0x29f9845:('shl','rax, 5'),0x29f988e:('call','0x24e5f90'),
0x2a8ccd9:('mov','qword ptr [rsp + 0xe8], rdx'),
0x2a8cce1:('mov','qword ptr [rsp + 0xf0], rcx'),
0x2a8ccff:('lea','rax, [rsp + 0xe8]'),
0x2a8cd07:('mov','qword ptr [rsp + 0x10], rax'),
0x2a8cd71:('call','0x29f97e0'),
0x2be3e9c:('lea','r14, [rbx + 0x3af0]'),
0x2be3ea3:('lea','r13, [rbx + 0x968]'),
0x2be3ef8:('mov','edx, 0xa'),0x2be3f00:('xor','ecx, ecx'),
0x2be3f85:('mov','edx, 0xa'),0x2be3f8d:('xor','ecx, ecx'),
0x2be3fef:('cmp','bl, al'),0x2be3ff1:('je','0x2be4243'),
0x2be4010:('mov','rax, qword ptr [r15 + 0x4230]'),
0x2be4017:('mov','qword ptr [rsp + 0x300], rax'),
0x2be401f:('inc','rax'),0x2be4022:('mov','rcx, 0xffffffffffffffff'),
0x2be4029:('cmovne','rcx, rax'),
0x2be402d:('movabs','rdx, 0xcccccccccccccccd'),
0x2be403a:('mul','rdx'),0x2be403d:('shr','rdx, 2'),
0x2be4041:('and','rdx, 0xfffffffffffffff8'),
0x2be4045:('lea','rax, [rdx + rdx*4]'),0x2be4049:('sub','rcx, rax'),
0x2be404c:('mov','qword ptr [r15 + 0x4230], rcx'),
0x2be4058:('lea','rdx, [rsp + 0x300]'),
0x2be4060:('mov','rsi, r13'),0x2be4063:('mov','rcx, r15'),
0x2be4066:('call','0x2a8ccc0'),
0x2be4139:('lea','rsi, [rsp + 0x60]'),
0x2be4146:('mov','rdi, r14'),
}
CALLS = [0x24e602e,0x24e6047,0x24e605c,0x24e6071,0x24e6086]
BRANCHES = [0x24e6036,0x24e604f,0x24e6064,0x24e6079,0x24e608e]
for a in CALLS: ANCHORS[a]=('call','0x2c32960')
for a in BRANCHES: ANCHORS[a]=('jne','0x24e60c0')
SLOTS = {0x2be3ecd:(0x64e7900,0x3be8660),
0x2be3f02:(0x64e1270,0x162a160),0x2be3f8f:(0x64e1270,0x162a160),
0x2be3f59:(0x64e0f58,0x1567ad0),0x2be3fe9:(0x64e0f58,0x1567ad0),
0x2be4149:(0x64e7908,0x3be7fc0)}

def facts(ins):
    for a, want in ANCHORS.items():
        got=ins.get(a)
        assert got is not None and (got.mnemonic,got.op_str)==want, (hex(a),want, None if got is None else (got.mnemonic,got.op_str))

def main():
    raw=TARGET.read_bytes(); assert hashlib.sha256(raw).hexdigest()==DIGEST
    elf=ELFFile(io.BytesIO(raw)); sections=list(elf.iter_sections())
    def body(a,b):
        matches=[s for s in sections if s['sh_addr']<=a and b<=s['sh_addr']+s['sh_size'] and s['sh_type']!='SHT_NOBITS']
        assert len(matches)==1
        s=matches[0]; offset=a-s['sh_addr']+s['sh_offset']
        return raw[offset:offset+b-a],offset
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
    ins={}; windows=[]
    for a,b in RANGES:
        data,off=body(a,b); decoded=list(md.disasm(data,a))
        assert sum(i.size for i in decoded)==len(data)
        ins.update({i.address:i for i in decoded})
        windows.append(dict(start=hex(a),end=hex(b),file_offset=hex(off),sha256=hashlib.sha256(data).hexdigest(),instructions=len(decoded)))
    facts(ins)
    # Independent binutils FDE decoding, no unwind-start size assumptions.
    frames=subprocess.check_output(['readelf','--debug-dump=frames',str(TARGET)],text=True)
    fdes={(int(a,16),int(b,16)) for a,b in re.findall(r'FDE .*?pc=([0-9a-f]+)\.\.([0-9a-f]+)',frames)}
    assert set(RANGES)<=fdes
    rel={r['r_offset']:r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
    for a,(slot,target) in SLOTS.items():
        i=ins[a]; assert i.mnemonic=='call'
        assert i.address+i.size+i.operands[0].mem.disp==slot
        r=rel[slot];assert r['r_info_type']==8 and r['r_info_sym']==0 and r['r_addend']==target
    # Branch-level static truth table, conditional on six opaque helper results.
    # No captured instructions or helper implementations are executed/emulated.
    paths=[]
    for same,*results in itertools.product([False,True],repeat=7):
        decision=[(0x24e6005,not same)] + [(a,bool(v)) for a,v in zip(BRANCHES,results[:5])] + [(0x24e60b5,not results[5])]
        predicates=dict(decision)
        pc=0x24e5fd0
        visited=[]
        while pc not in (0x24e60c0,0x24e613f):
            assert pc not in visited
            visited.append(pc)
            i=ins[pc]
            if i.mnemonic.startswith('j'):
                assert pc in predicates, ('unreviewed branch',hex(pc))
                pc=int(i.op_str,16) if predicates[pc] else pc+i.size
            else:
                pc+=i.size
        terminal=pc
        expected_calls=0 if not same else next((i+1 for i,v in enumerate(results) if v),6)
        assert sum(a in visited for a in CALLS+[0x24e60ad])==expected_calls
        keep=terminal==0x24e60c0
        assert keep == (not same or any(results))
        paths.append([same,*results,keep])
    # Native reciprocal formula, compared to independent integer remainder.
    mask=(1<<64)-1
    def rem(x): return x-((((x*0xcccccccccccccccd)>>64)>>2)&~7)*5
    rng=random.Random(3914)
    values=list(range(4001))+[mask-i for i in range(81)]+[1<<i for i in range(64)]+[rng.getrandbits(64) for _ in range(4096)]
    for x in values:
        assert rem(x)==x%40
        assert rem(min(x+1,mask))==min(x+1,mask)%40
    # Real byte mutations: bypass digest and recheck semantic anchors.
    rejected=0
    for a in ANCHORS:
        orig=ins[a]; changed=bytearray(orig.bytes);changed[-1]^=1
        decoded=list(md.disasm(bytes(changed),a)); bad=dict(ins)
        bad[a]=decoded[0] if decoded else None
        try: facts(bad)
        except AssertionError: rejected+=1
        else: raise AssertionError(('undetected control',hex(a)))
    # Adjacent-address and truncated-body controls.
    assert all((a+1,b) not in fdes and (a,b-1) not in fdes for a,b in RANGES)
    records=dict(target_sha256=DIGEST,windows=windows,slots={hex(a):[hex(x) for x in pair] for a,pair in SLOTS.items()},
                 anchors={hex(a):list(v) for a,v in sorted(ANCHORS.items())},
                 truth_table_rows=len(paths),remainder_vectors=len(values),corruption_controls=rejected,boundary_controls=8,
                 truth_table_sha256=hashlib.sha256(json.dumps(paths).encode()).hexdigest())
    if '--write' in sys.argv:
        (P/'records.json').write_text(json.dumps(records,indent=2)+'\n', encoding="utf-8")
        excerpt=[]
        for a,b in [(0x24e5fd0,0x24e613f),(0x2be3e9c,0x2be406b),(0x2be4139,0x2be414f)]:
            excerpt += [f'{i.address:#x} {i.bytes.hex():24} {i.mnemonic} {i.op_str}' for i in ins.values() if a<=i.address<b]
        (P/'observations.asm').write_text('\n'.join(excerpt)+'\n', encoding="utf-8")
    else: assert records==json.loads((P/'records.json').read_text(encoding="utf-8"))
    print(json.dumps(dict(target_sha256=DIGEST,capstone=capstone.__version__,fde_ranges=len(RANGES),truth_table_rows=len(paths),remainder_vectors=len(values),corruption_controls=rejected,boundary_controls=8,result='PASS'),sort_keys=True))
if __name__=='__main__': main()

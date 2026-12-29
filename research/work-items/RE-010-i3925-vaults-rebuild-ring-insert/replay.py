#!/usr/bin/env python3
"""Static ELF checks and independent arithmetic checks; no captured execution."""
import copy, hashlib, importlib.util, json, platform, sys
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
PIN = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
def require(ok, label):
    if not ok: raise ValueError(label)
def sha(b): return hashlib.sha256(b).hexdigest()
FACTS = {
0x3f17165: ('mov', 'qword ptr [rsp + 0x18], 0'),
0x3f17177: ('call', '0x4546c80'),
0x4546c88: ('mov', 'r8, qword ptr [rdi + 0x18]'),
0x4546c8f: ('ja', '0x4546d65'),
0x4546ca4: ('jne', '0x4546cb6'),
0x4546cb6: ('sub', 'r8, rbx'),
0x4546cbd: ('cmp', 'r8, rbx'),
0x4546cc0: ('jae', '0x4546d09'),
0x4546cf1: ('call', '0x4571a10'),
0x4546d09: ('lea', 'rax, [rdx - 1]'),
0x4546d13: ('cmovae', 'rcx, rax'),
0x4546d17: ('mov', 'qword ptr [r15 + 0x10], rcx'),
0x4546d1f: ('mov', 'r8, rbx'),
0x4546d22: ('call', '0x4571a10'),
0x4546d3a: ('shl', 'rbx, 5'),
0x4546d42: ('inc', 'qword ptr [r15 + 0x18]'),
0x4546d46: ('movups', 'xmm0, xmmword ptr [r14]'),
0x4546d4a: ('movups', 'xmm1, xmmword ptr [r14 + 0x10]'),
0x4546d4f: ('movups', 'xmmword ptr [rbx + 0x10], xmm1'),
0x4546d53: ('movups', 'xmmword ptr [rbx], xmm0'),
0x4571a21: ('je', '0x4571ad0'),
0x4571a2a: ('je', '0x4571ad0'),
0x4571a4c: ('jbe', '0x4571adf'),
0x4571a55: ('jae', '0x4571b38'),
0x4571a62: ('jbe', '0x4571bc3'),
0x4571aec: ('jbe', '0x4571b9b'),
0x4571af5: ('jae', '0x4571bff'),
0x4571b3b: ('jbe', '0x4571c35'),
0x4571ba2: ('shl', 'r8, 5'),
}
def check(rows):
    for at, expected in FACTS.items(): require(rows.get(at)==expected, 'semantic fact '+hex(at))

def segments(c,s,t,n):
    """Authored segment equations for the native helper's seven copy paths.
    Tuples are destination/source/count in rows, not native instructions.
    """
    if s==t or n==0: return 'empty', []
    distance=(t-s)%c; sr=c-s; dr=c-t
    if n>sr:
        if distance>=n:
            if n>dr:
                gap=dr-sr
                return 'both-forward', [(t,s,sr),(t+sr,0,gap),(0,gap,n-dr)]
            return 'source-forward', [(t,s,sr),(t+sr,0,n-sr)]
        if n<=dr: return 'source-backward', [(t+sr,0,n-sr),(t,s,sr)]
        gap=sr-dr
        return 'both-backward', [(gap,0,n-sr),(0,c-gap,gap),(t,s,dr)]
    if n<=dr: return 'contiguous', [(t,s,n)]
    if distance>=n: return 'destination-forward', [(t,s,dr),(0,s+dr,n-dr)]
    return 'destination-backward', [(0,s+dr,n-dr),(t,s,dr)]

def arithmetic():
    counts={}; cases=0
    for cap in range(1,33):
      for head in range(cap):
       for length in range(cap):
        for index in range(length+1):
         if length-index < index:
          source=(head+index)%cap; dest=(source+1)%cap; count=length-index; new_head=head
         else:
          source=head; dest=(head-1)%cap; count=index; new_head=dest
         branch, moves=segments(cap,source,dest,count)
         counts[branch]=counts.get(branch,0)+1
         before=list(range(cap)); observed=before.copy()
         for dst,src,n in moves:
          require(0<=src<=cap and 0<=dst<=cap and 0<=n and src+n<=cap and dst+n<=cap,'segment bounds')
          observed[dst:dst+n]=observed[src:src+n]
         expected=before.copy()
         for i in range(count): expected[(dest+i)%cap]=before[(source+i)%cap]
         require(observed==expected,'segment overlap semantics')
         observed[(new_head+index)%cap]=-1
         logical=[before[(head+i)%cap] for i in range(length)]
         logical.insert(index,-1)
         require([observed[(new_head+i)%cap] for i in range(length+1)]==logical,'insertion order')
         cases+=1
    return {'cases':cases,'copy_path_counts':counts}

def main():
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes(); require(sha(data)==PIN,'target digest')
    helper_path=ROOT/'research/work-items/RE-001-node115-registry-row-labels/verify.py'
    spec=importlib.util.spec_from_file_location('elf_support',helper_path); helper=importlib.util.module_from_spec(spec); spec.loader.exec_module(helper)
    image=helper.Image(data); reloc=image.relocs(); _,fdes=helper.eh_frame_records(data,image.sections)
    decoder=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64); decoder.detail=True
    windows=[]; facts={}; edges=[]
    for start,end in [(0x3f170d0,0x3f171d0),(0x4546c80,0x4546d7e),(0x4571a10,0x4571c83)]:
        require(any(f['start']==start and f['end']==end for f in fdes),'actual FDE extent')
        body=image.get(start,end-start); ins=list(decoder.disasm(body,start))
        require(sum(i.size for i in ins)==len(body),'complete decode')
        boundaries={i.address for i in ins}
        for i in ins:
            facts[i.address]=(i.mnemonic,i.op_str)
            if i.group(capstone.CS_GRP_JUMP) or i.group(capstone.CS_GRP_CALL):
                op=i.operands[0]
                if op.type==X86_OP_IMM:
                    target=op.imm
                    if i.group(capstone.CS_GRP_JUMP): require(target in boundaries,'internal CFG boundary')
                    edges.append([hex(i.address),i.mnemonic,hex(target)])
                elif op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
                    slot=i.address+i.size+op.mem.disp
                    require(slot in reloc,'call relocation')
                    edges.append([hex(i.address),i.mnemonic,hex(slot),list(reloc[slot])])
                else: edges.append([hex(i.address),i.mnemonic,i.op_str])
        windows.append({'start':hex(start),'end':hex(end),'size':len(body),'sha256':sha(body),
                        'rows':[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in ins]})
    check(facts)
    # Ensure every RIP data load in the copy helper loads the same memmove slot.
    for i in decoder.disasm(image.get(0x4571a10,0x273),0x4571a10):
        for op in i.operands:
            if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
                require(i.address+i.size+op.mem.disp==0x64df568,'copy helper sole external slot')
    info,addend,*_=reloc[0x64df568]; require(info & 0xffffffff==6 and addend==0,'GLOB_DAT import')
    import struct
    secs={s['name']:s for s in image.sections}
    sym=secs['.dynsym']['address']+(info>>32)*24
    name=struct.unpack('<I',image.get(sym,4))[0]
    require(image.get(secs['.dynstr']['address']+name,8)==b'memmove\0','memmove binding')
    controls=0
    for at in FACTS:
        changed=facts.copy(); changed[at]=('invalid','')
        try: check(changed)
        except ValueError: controls+=1
        else: raise ValueError('missed semantic corruption')
    result={'target_sha256':PIN,'python':platform.python_version(),'capstone':capstone.__version__,
            'windows':windows,'control_flow_edges':edges,'memmove_slot':'0x64df568',
            'growth_relocation':list(reloc[0x64eabf8]),'panic_relocation':list(reloc[0x64df6b8]),
            'semantic_facts':len(FACTS),'rejected_controls':controls,'arithmetic':arithmetic(),
            'elf_support_sha256':sha(helper_path.read_bytes())}
    encoded=json.dumps(result,indent=2)+'\n'
    if '--write' in sys.argv: (HERE/'observations.json').write_text(encoded, encoding="utf-8")
    else: require((HERE/'observations.json').read_text(encoding="utf-8")==encoded,'retained evidence equality')
    print(json.dumps({k:v for k,v in result.items() if k not in ['windows','control_flow_edges']},indent=2))
if __name__=='__main__': main()

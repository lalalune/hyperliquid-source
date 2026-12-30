#!/usr/bin/env python3
"""MIT. Static operand/dataflow checks; never execute captured instructions."""
import argparse, hashlib, io, json, platform, struct, sys
from pathlib import Path
import capstone
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_REG, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import eh_frame_records
TARGET='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SOURCE='232768be2cec20fa11a7129aac2e69752e66e61b5ea5702333655bbfdb563905'
BASE=0x5ab2680

def sha(b): return hashlib.sha256(b).hexdigest()
def decode(b,base):
    md=Cs(CS_ARCH_X86,CS_MODE_64); md.detail=True
    ins=list(md.disasm(b,base))
    assert sum(i.size for i in ins)==len(b)
    return ins

def copy_flows(ins,extra_targets=()):
    targets=set(extra_targets)
    for i in ins:
        if i.mnemonic.startswith('j') and i.operands[0].type==X86_OP_IMM:
            targets.add(i.operands[0].imm)
    out=[]
    for n,i in enumerate(ins):
        if i.mnemonic!='call' or i.operands[0].type!=X86_OP_REG: continue
        reg=i.op_str
        assert reg in ('r14','r15'),reg
        aliases={reg,reg+'d',reg+'w',reg+'b'}
        for k in range(n-1,-1,-1):
            prev=ins[k]
            if aliases.intersection(prev.reg_name(r) for r in prev.regs_access()[1]): break
        else: raise AssertionError('no reaching definition')
        load=ins[k]
        assert load.mnemonic=='mov' and load.op_str.startswith(reg+', qword ptr [rip ')
        assert load.operands[1].mem.base==X86_REG_RIP
        # Straight-line span with no normal branch into its interior. Calls
        # preserve r14/r15 under SysV ABI; no unwind edge is followed.
        assert not any(x.mnemonic.startswith('j') or x.mnemonic=='ret' for x in ins[k:n])
        assert not any(load.address<t<=i.address for t in targets)
        slot=load.address+load.size+load.operands[1].mem.disp
        edx=next(x for x in reversed(ins[k:n]) if x.mnemonic=='mov' and x.op_str.startswith('edx, '))
        assert edx.operands[1].type==X86_OP_IMM
        out.append(dict(call=i.address,load=load.address,register=reg,slot=slot,
                        size=edx.operands[1].imm,load_bytes=load.bytes.hex(),call_bytes=i.bytes.hex(),
                        span_sha256=sha(b''.join(x.bytes for x in ins[k:n+1]))))
    assert len(out)==6
    assert len({r['slot'] for r in out})==1
    assert [r['size'] for r in out]==[0xe8,0xe8,0xf0,0x270,0xf0,0x160]
    return out

# Branch-only abstract interpretation starting AFTER the result load.
# Calls are opaque, preserve r14; only timer-poll AL is supplied. No memory,
# socket, helper body or captured instruction is executed.
def route(ins,start,stops,timer,tag):
    by={i.address:i for i in ins}; pc=start; flags=None; steps=[]; guards=[]
    for _ in range(180):
        if pc in stops: return dict(outcome=stops[pc],guards=guards,path=steps)
        i=by[pc]; steps.append(pc); nxt=pc+i.size
        if i.mnemonic=='cmp' and i.op_str.startswith(('r14,','r14d,')):
            v=tag if i.op_str.startswith('r14,') else tag&0xffffffff
            rhs=i.operands[1].imm; flags=(v==rhs,v<rhs)
            guards.append(dict(address=pc,width=i.operands[0].size*8,value=v,rhs=rhs))
        elif i.mnemonic=='test' and i.op_str=='al, al': flags=(timer==0,False)
        elif i.mnemonic=='jmp':
            assert i.operands[0].type==X86_OP_IMM
            nxt=i.operands[0].imm
        elif i.mnemonic.startswith('j'):
            assert flags is not None,(hex(pc),'unknown flags')
            z,c=flags
            take={'je':z,'jne':not z,'jae':not c}[i.mnemonic]
            if take:nxt=i.operands[0].imm
        elif i.mnemonic=='call': flags=None
        else:
            writes={i.reg_name(r) for r in i.regs_access()[1]}
            assert not writes.intersection({'r14','r14d','r14w','r14b'}),(hex(pc),'tag overwritten')
            if 'rflags' in writes: flags=None
        pc=nxt
    raise AssertionError('route did not terminate')

def collect():
    blob=(ROOT/'artifacts/node/115/hl-node').read_bytes(); assert sha(blob)==TARGET
    elf=ELFFile(io.BytesIO(blob))
    def read(va,n):
        for s in elf.iter_sections():
            if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=va and va+n<=s['sh_addr']+s['sh_size']:
                return s.data()[va-s['sh_addr']:va-s['sh_addr']+n]
        raise AssertionError(hex(va))
    _,fde=eh_frame_records(blob)
    assert [(f['start'],f['end']) for f in fde if f['start']==BASE]==[(BASE,0x5ab2e59)]
    native=read(BASE,2009)
    source=bytes.fromhex((ROOT/'research/work-items/RE-012-node115-connect-poll/rebuilt.hex').read_text(encoding="utf-8"))
    assert len(source)==2066 and sha(source)==SOURCE
    a,b=decode(native,BASE),decode(source,0)
    tables=[]
    for va in (0x939f44,0x939f54,0x939f64):
        raw=read(va,16); dest=[va+x for x in struct.unpack('<4i',raw)]
        assert all(t in {i.address for i in a} for t in dest)
        tables.append(dict(address=va,bytes=raw.hex(),targets=dest))
    fa=copy_flows(a,[v for t in tables for v in t['targets']]); fb=copy_flows(b)
    assert fa[0]['slot']==0x64df508
    joins=[]
    for ins,flows in ((a,fa),(b,fb)):
        slot=flows[0]['slot']
        joins.append([i.address for i in ins if i.mnemonic=='call' and i.operands[0].type==X86_OP_MEM
                      and i.operands[0].mem.base==X86_REG_RIP
                      and i.address+i.size+i.operands[0].mem.disp==slot])
    assert len(joins[0])==len(joins[1])==7,(len(joins[0]),len(joins[1]))
    reloc=[]
    for s in elf.iter_sections():
        if s['sh_type']!='SHT_RELA':continue
        for r in s.iter_relocations():
            if r['r_offset']==fa[0]['slot']:
                sym=elf.get_section(s['sh_link']).get_symbol(r['r_info_sym'])
                reloc.append(dict(section=s.name,type=r['r_info_type'],symbol=sym.name,addend=r['r_addend']))
    assert len(reloc)==1 and reloc[0]['symbol']=='memcpy' and reloc[0]['type']==6,reloc
    stops_a={0x5ab2ab8:'pending',0x5ab2bff:'replace',0x5ab2c49:'keep'}
    stops_b={0x432:'pending',0x5f7:'replace',0x58e:'keep'}
    rows=[]
    tags=(0,1,2,3,4,0x7fffffff,0xffffffff,0x100000000,0x100000002,0x100000003)
    for tag in tags:
        for timer in (0,1):
            ra=route(a,0x5ab2a92,stops_a,timer,tag)
            rb=route(b,0x40c,stops_b,timer,tag)
            if tag<4:
                expected='replace' if tag<2 else ('pending' if tag==3 and timer else 'keep')
                assert ra['outcome']==rb['outcome']==expected
            rows.append(dict(tag=tag,timer_al=timer,native=ra,source=rb))
    timeout=next(r for r in rows if r['tag']==3 and r['timer_al']==0)
    assert [g['rhs'] for g in timeout['native']['guards']]==[3,3,2]
    assert [g['rhs'] for g in timeout['source']['guards']]==[3,3]
    assert 0x5ab2bf9 in timeout['native']['path'] and 0x588 not in timeout['source']['path']
    assert next(r for r in rows if r['tag']==4)['native']['outcome']=='keep'
    assert next(r for r in rows if r['tag']==4)['source']['outcome']=='replace'
    # Mutations exercise branch semantics, not just frozen hashes.
    changed=bytearray(native);changed[0x5ab2bfd-BASE]=0x74
    assert route(decode(changed,BASE),0x5ab2a92,stops_a,0,3)['outcome']=='replace'
    changed=bytearray(source);changed[0x4e9:0x4ed]=struct.pack('<i',0x588-0x4ed)
    assert route(decode(changed,0),0x40c,stops_b,0,3)['outcome']=='replace'
    controls=2
    for code,base,flows in ((native,BASE,fa),(source,0,fb)):
        for addr in {r['load'] for r in flows}:
            changed=bytearray(code);i=next(i for i in decode(code,base) if i.address==addr)
            changed[addr-base+i.disp_offset]^=1
            try:copy_flows(decode(changed,base))
            except AssertionError:pass
            else:raise AssertionError('split copy-slot control accepted')
            controls+=1
    va=0x5ab2d70; vtable=read(va,15)
    assert vtable.hex()=='4183fe02750b498b45004c89efff10'
    excerpts=[]
    for name,ins,ranges in [('native',a,[(0x5ab2a85,0x5ab2a98),(0x5ab2b02,0x5ab2b08),(0x5ab2b51,0x5ab2b5e),(0x5ab2be4,0x5ab2bff),(va,va+15)]),
                            ('source-offset',b,[(0x3ff,0x412),(0x47c,0x482),(0x4cb,0x4ed),(0x588,0x58e)])]:
        excerpts.append(name)
        for lo,hi in ranges:
            excerpts.extend(f'{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}' for i in ins if lo<=i.address<hi)
    for row in rows:
        for side in ('native','source'):
            row[side]['path']=' '.join(hex(v) for v in row[side]['path'])
    return dict(target_sha256=TARGET,native_body_sha256=sha(native),source_body_sha256=SOURCE,
        native_fde=[BASE,BASE+2009],source_extent=2066,native_copy_calls=fa,source_copy_calls=fb,
        direct_copy_slot_calls=joins,target_relocation=reloc,native_state_tables=tables,
        routes=rows,negative_controls=controls,vtable_call=dict(address=va+13,bytes=vtable.hex(),tag=2,
        expression='load64(load64(r13))',argument='rdi = r13',concrete_targets='unresolved'),
        full_identity=False), '\n'.join(excerpts)+'\n'

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--write',action='store_true');args=p.parse_args()
    report,excerpt=collect()
    for name,text in [('records.json',json.dumps(report,indent=2)+'\n'),('observations.txt',excerpt)]:
        if args.write:(HERE/name).write_text(text, encoding="utf-8")
        else:assert (HERE/name).read_text(encoding="utf-8")==text,name+' drift'
    print(json.dumps(dict(copy_register_calls_per_body=6,copy_calls_per_body=13,opaque_calls_remaining=1,
        branch_cases=len(report['routes']),negative_controls=report['negative_controls'],full_identity=False)))
    print('Python',platform.python_version(),'Capstone',capstone.__version__)

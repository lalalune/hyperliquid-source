#!/usr/bin/env python3
"""MIT. Static #115 post-placement ownership across LSDA cleanup edges."""
from pathlib import Path
import hashlib, json, struct, sys
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
from foundation_lsda_call_site import decode_lsda
PIN = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TABLES = {
0x58f87f0: [(0x58f888d,0x58f8898,0x58f8ce2),(0x58f88e9,0x58f88f6,0x58f8cc7),
(0x58f8957,0x58f8c48,0x58f8cf1),(0x58f8c5c,0x58f8c73,0x58f8cc2),
(0x58f8c9b,0x58f8cc0,0x58f8cf1),(0x58f8cc0,0x58f8d2e,0)],
0x58edb20: [(0x58edb4f,0x58edb5c,0x58ee2c7),(0x58edb5c,0x58edcfa,0),
(0x58edcfa,0x58edde9,0x58ee2c7),(0x58edec2,0x58ee155,0x58ee2e8),
(0x58ee265,0x58ee26e,0x58ee2c5),(0x58ee29b,0x58ee2ae,0x58ee2e6),
(0x58ee2b0,0x58ee2c3,0x58ee2c7),(0x58ee2c3,0x58ee311,0)]}
FACTS = {
0x58f882d:'mov rax, qword ptr [rcx + 0x30]',0x58f8831:'mov qword ptr [rsp + 0x38], rax',
0x58f8836:'mov rax, qword ptr [rcx + 0x38]',0x58f883a:'mov qword ptr [rsp + 0x30], rax',
0x58f883f:'mov qword ptr [rsp + 0x40], rcx',
0x58f884d:'lea rax, [rbp*8]',0x58f8855:'mov r14d, 8',0x58f885b:'sub r14, rax',
0x58f88a0:'add r14, 8',0x58f88b2:'lea r12, [rbx + 1]',0x58f88bb:'neg r14',
0x58f88c0:'inc r12',0x58f88c3:'add r14, -8',
0x58f8893:'call 0x58ec190',0x58f88f1:'call 0x58ec190',
0x58f8969:'call 0x58edb20',0x58f8c43:'call 0x58e48e0',0x58f8c6e:'call 0x58edb20',
0x58f8cc2:'mov r13, rax',0x58f8cc5:'jmp 0x58f8d0d',
0x58f8cc7:'mov r13, rax',0x58f8cca:'mov rax, qword ptr [rsp + 0x30]',
0x58f8ccf:'lea rdi, [rax + rbx*8]',0x58f8cd3:'lea rsi, [rax + r12*8]',
0x58f8cd7:'mov rdx, r14',0x58f8ce0:'jmp 0x58f8ce5',
0x58f8ce2:'mov r13, rax',0x58f8ce5:'mov r15, qword ptr [rsp + 0x40]',
0x58f8cea:'mov rbp, qword ptr [rsp + 0x38]',0x58f8cef:'jmp 0x58f8cf4',
0x58f8cf1:'mov r13, rax',0x58f8cf4:'test rbp, rbp',0x58f8cf7:'je 0x58f8d0d',
0x58f8cf9:'shl rbp, 3',0x58f8cfd:'mov rdi, qword ptr [rsp + 0x30]',
0x58f8d02:'mov rsi, rbp',0x58f8d05:'xor edx, edx',
0x58f8d0d:'mov rsi, qword ptr [r15 + 0x58]',0x58f8d11:'test rsi, rsi',
0x58f8d14:'jle 0x58f8d26',0x58f8d16:'mov rdi, qword ptr [r15 + 0x60]',
0x58f8d1a:'shl rsi, 5',0x58f8d1e:'xor edx, edx',
0x58f8d26:'mov rdi, r13',0x58f8d29:'call 0x63f0a50',
0x58edb2e:'mov qword ptr [rsp + 8], rcx',
0x58ede49:'mov qword ptr [rsp + 0x50], rsi',0x58ede5a:'mov qword ptr [rsp + 0x20], rdi',
0x58ee2c5:'jmp 0x58ee2c7',0x58ee2c7:'mov rbx, rax',
0x58ee2ca:'mov rax, qword ptr [rsp + 8]',0x58ee2cf:'mov rsi, qword ptr [rax]',
0x58ee2d2:'test rsi, rsi',0x58ee2d5:'je 0x58ee309',
0x58ee2d7:'mov rax, qword ptr [rsp + 8]',0x58ee2dc:'mov rdi, qword ptr [rax + 8]',
0x58ee2e0:'shl rsi, 3',0x58ee2e4:'jmp 0x58ee301',0x58ee2e6:'jmp 0x58ee2e8',
0x58ee2e8:'mov rbx, rax',0x58ee2eb:'cmp qword ptr [rsp + 0x50], 0',
0x58ee2f1:'je 0x58ee309',0x58ee2f3:'mov rsi, qword ptr [rsp + 0x50]',
0x58ee2f8:'shl rsi, 3',0x58ee2fc:'mov rdi, qword ptr [rsp + 0x20]',
0x58ee301:'xor edx, edx',0x58ee309:'mov rdi, rbx',0x58ee30c:'call 0x63f0a50'}

def require(ok, message):
    if not ok: raise AssertionError(message)

def main():
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(hashlib.sha256(data).hexdigest()==PIN,'artifact digest')
    secs=sections(data)
    def get(va,n):
        ss=[s for s in secs if s['type']!=8 and s['address']<=va and va+n<=s['address']+s['size']]
        require(len(ss)==1,'mapped range')
        s=ss[0]; p=s['offset']+va-s['address']; return data[p:p+n]
    _,fs=eh_frame_records(data,secs)
    dec=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);dec.detail=True
    def fact_check(getter):
        for va,text in FACTS.items():
            rs=list(dec.disasm(getter(va,15),va,count=1))
            require(len(rs)==1 and rs[0].mnemonic+' '+rs[0].op_str==text,f'anchor {va:#x}')
    fact_check(get)
    gcc=next(s for s in secs if s['name']=='.gcc_except_table')
    gb=get(gcc['address'],gcc['size'])
    allrows={}; records=[]; maps={}; controls=[]
    def table_check(d,start):
        require(d['header']['lpstart_encoding']==255 and d['header']['ttype_encoding']==255 and d['header']['call_site_encoding']==1,'cleanup-only header')
        actual=[]
        for c in d['call_sites']:
            require(c['action']==0,'cleanup action')
            lp=int(c['landing_pad'],16)
            actual.append((start+c['start_offset'],start+c['start_offset']+c['byte_length'],start+lp if lp else 0))
        require(actual==TABLES[start],'LSDA ownership routes')
    for start in TABLES:
        f=next(f for f in fs if f['start']==start)
        d=decode_lsda(gb,f['lsda'],gcc['address']);table_check(d,start)
        rs=list(dec.disasm(get(start,f['end']-start),start))
        require(rs[0].address==start and sum(r.size for r in rs)==f['end']-start,'complete decode')
        rows={r.address:r for r in rs};allrows.update(rows)
        for lo,hi,lp in TABLES[start]:
            require(lo in rows and (hi in rows or hi==f['end']) and (lp==0 or lp in rows),'LSDA instruction boundaries')
        calls=[]
        for r in rs:
            if r.mnemonic!='call':continue
            hit=[(lo,hi,lp) for lo,hi,lp in TABLES[start] if lo<=r.address+r.size-1<hi]
            require(len(hit)<=1,'unique return-PC-minus-one route')
            lp=hit[0][2] if hit else None
            maps[r.address]=lp
            calls.append([hex(r.address),r.bytes.hex(),r.op_str,None if lp is None else hex(lp)])
        records.append({'fde':f,'body_sha256':hashlib.sha256(get(start,f['end']-start)).hexdigest(),'lsda':d,'calls':calls})
        # Corrupt each nonzero landing offset independently; bypass all hashes.
        for i,c in enumerate(d['call_sites']):
            if not int(c['landing_pad'],16):continue
            changed=json.loads(json.dumps(d));changed['call_sites'][i]['landing_pad']=hex(int(c['landing_pad'],16)+1)
            try: table_check(changed,start)
            except AssertionError: controls.append(f'landing {start:#x}/{i} rejected')
            else: raise AssertionError('landing mutation survived')
        end=f['lsda']-gcc['address']+d['header']['call_site_table_offset']+d['header']['call_site_table_length']
        try: decode_lsda(gb[:end-1],f['lsda'],gcc['address'])
        except (ValueError,IndexError): controls.append(f'truncated table {start:#x} rejected')
        else: raise AssertionError('truncation survived')
    require({a:maps[a] for a in [0x58f8893,0x58f88f1,0x58f8969,0x58f8c43,0x58f8c6e]}=={
        0x58f8893:0x58f8ce2,0x58f88f1:0x58f8cc7,0x58f8969:0x58f8cf1,0x58f8c43:0x58f8cf1,0x58f8c6e:0x58f8cc2},'call ownership')
    boundaries = {}
    for pc,want in [(0x58f888c,None),(0x58f888d,0x58f8ce2),
                    (0x58f8897,0x58f8ce2),(0x58f8898,None),
                    (0x58f8c47,0x58f8cf1),(0x58f8c48,None),
                    (0x58f8c5b,None),(0x58f8c5c,0x58f8cc2),
                    (0x58f8c72,0x58f8cc2),(0x58f8c73,None),
                    (0x58f8cbf,0x58f8cf1),(0x58f8cc0,0)]:
        hits=[lp for lo,hi,lp in TABLES[0x58f87f0] if lo<=pc<hi]
        got=hits[0] if hits else None
        require(got==want,'half-open call-site boundary')
        boundaries[hex(pc)]=None if got is None else hex(got)
    rel=next(s for s in secs if s['name']=='.rela.dyn')
    reloc={}
    for off in range(rel['offset'],rel['offset']+rel['size'],24):
        va,info,add=struct.unpack_from('<QQq',data,off);reloc[va]=(info,add)
    bindings=[]
    for at in [0x58f8cda,0x58f8d07,0x58f8d20,0x58ee303]:
        r=allrows[at];o=r.operands[0]
        require(r.mnemonic=='call' and o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP,'RIP call')
        slot=r.address+r.size+o.mem.disp;info,add=reloc[slot]
        if at==0x58f8cda:
            require(info&0xffffffff==6 and add==0,'import relocation')
            ds=next(s for s in secs if s['name']=='.dynsym');st=next(s for s in secs if s['name']=='.dynstr')
            no=struct.unpack('<I',get(ds['address']+(info>>32)*24,4))[0]
            require(get(st['address']+no,8)==b'memmove\0','memmove binding');target='memmove'
        else:
            require(slot==0x64df4a0 and (info,add)==(8,0x635de30),'deallocation binding');target=hex(add)
        bindings.append([hex(at),hex(slot),target])
    paths={}
    def walk(at,seq,calls):
        require(len(seq)<70 and at not in seq,'acyclic bounded cleanup')
        r=allrows[at];seq=seq+[at]
        if r.mnemonic=='call':
            calls=calls+[at]
            if r.operands[0].type==X86_OP_IMM and r.operands[0].imm==0x63f0a50:
                return [(seq,calls)]
        if r.mnemonic.startswith('j'):
            require(r.operands[0].type==X86_OP_IMM,'direct cleanup branch')
            nxt=[r.operands[0].imm] if r.mnemonic=='jmp' else [at+r.size,r.operands[0].imm]
        else:nxt=[at+r.size]
        return [p for n in nxt for p in walk(n,seq,calls)]
    for start in [0x58f8ce2,0x58f8cc7,0x58f8cf1,0x58f8cc2,0x58ee2c5,0x58ee2c7,0x58ee2e6,0x58ee2e8]:
        pp=walk(start,[],[])
        require(all(c[-1] in (0x58f8d29,0x58ee30c) for _,c in pp),'resume terminates')
        if start==0x58f8cc2:require(all(0x58f8d07 not in c for _,c in pp),'handoff never locally frees IDs')
        if start==0x58f8cc7:require(all(c[0]==0x58f8cda for _,c in pp),'compaction before cleanup')
        paths[hex(start)]=[{'instructions':[hex(x) for x in seq],'calls':[hex(x) for x in calls]} for seq,calls in pp]
    for va in FACTS:
        r=allrows[va];pos=va+r.size-1
        def overlay(at,n):
            b=bytearray(get(at,n))
            if at<=pos<at+n:b[pos-at]^=1
            return bytes(b)
        try:fact_check(overlay)
        except AssertionError:controls.append(f'anchor {va:#x} rejected')
        else:raise AssertionError('anchor corruption survived')
    windows=[]
    for lo,hi in [(0x58f87fe,0x58f890d),(0x58f8cc2,0x58f8d2e),(0x58ee2c5,0x58ee311)]:
        windows.append({'start':hex(lo),'end':hex(hi),'instructions':[[hex(r.address),r.bytes.hex(),r.mnemonic+' '+r.op_str] for r in allrows.values() if lo<=r.address<hi]})
    result={'target_sha256':PIN,'records':records,'bindings':bindings,'windows':windows,'cleanup_paths':paths,'half_open_boundaries':boundaries,'negative_controls':controls}
    if '--write' in sys.argv:(HERE/'observations.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
    else:require(result==json.loads((HERE/'observations.json').read_text(encoding="utf-8")),'retained observations')
    print(f'PASS: 2 FDEs; 14 LSDA rows; {sum(len(p) for p in paths.values())} cleanup paths; {len(controls)} negative controls; no target execution')
if __name__=='__main__':main()

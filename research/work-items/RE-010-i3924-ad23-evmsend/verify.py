#!/usr/bin/env python3
"""Static #115 RE-010 arm 75 caller, transfer boundary and cleanup comparison."""
import argparse
import collections
import functools
import hashlib
import json
import os
import platform
from pathlib import Path
import shlex
import struct
import subprocess
import sys
import tempfile

import capstone as cs
from capstone import x86_const as x86

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
P = HERE.relative_to(ROOT)
SHARD = ROOT / 'research/byte-windows/action-dispatch-ad23-evmsend.json'
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as unwind
from byte_progress import compare
import fields
import sidecars

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE = '7f21f18d2f99514a8d8d5c84635931ecb883bada'
REV = '59807616e1fa2540724bfbac14d7976d7e4a3860'
HOST = 'x86_64-unknown-linux-gnu'
PATH = f'/rustc/{REV}/library/alloc/src/string.rs'.encode()
ARTIFACT = 'artifacts/node/115/hl-node'
RUST = ['rustc', '+1.95.0']
CARGO = ['cargo', '+1.95.0']
ROOTS = {
    # Start, length, wrapper, guard, inner router, nested call, send-asset / system witnesses.
    'central': (0x2C33880,2857,0x2C04350,0x2399250,0x2BDBAA0,0x2BDBDC8,0x246CE50,0x2C33690),
    'timed': (0x5577ED0,2568,0x54FB060,0x58C17E0,0x55F99B0,0x55F9CC4,0x59DA7B0,0x55772D0),
    'recording': (0x55774C0,2568,0x553B0D0,0x58C1870,0x55FAA80,0x55FAD94,0x59DA5E0,0x55770E0),
}
# Roles are determined independently in the object from its symbols and data.
CALLS = {
    'central': (0x2C36330,0x2C343B0,0x2C9D860,0x644DA98,0x60EB1C,0x644DCB8,0x644DAC8),
    'timed': (0x557CFA0,0x557AC40,0x5638F70,0x64AA818,0x92A6A9,0x64AAD40,0x64AA848),
    'recording': (0x557D3E0,0x55788E0,0x5638F70,0x64AA818,0x92A6A9,0x64AAD40,0x64AA848),
}
GOT = {
    'malloc': (0x64DF480,0x6355830,194),
    'alloc_error': (0x64DF498,0x141E264,21),
    'free': (0x64DF4A0,0x635DE30,165),
    'cleanup_panic': (0x64DF4C0,0x1680CAB,20),
    'fmt_panic': (0x64DF6A0,0x1680C30,82),
    'write': (0x64DF6F0,0x1680500,448),
    'debug': (0x64E0B78,0x5BB78A0,58),
    'lookup': (0x64E50F8,0x46DBBA0,1292),
    'parse': (0x64E7B68,0x44DAF80,580),
}
SYMS = {
    'copy': '11copy_action17h', 'prepare': '7prepare17h', 'commit':'6commit17h',
    'asset_drop':'drop_in_place$LT$send_to_evm..SendAsset', 'resume':'_Unwind_Resume',
    'malloc':'_rjem_malloc', 'free':'_rjem_sdallocx', 'memcpy':'memcpy', 'parse':'15parse_recipient',
    'lookup':'11token_index', 'alloc_error':'12handle_error', 'write':'3fmt5write',
    'debug':'boundary..Address$u20$as$u20$core..fmt..Debug', 'fmt_panic':'13unwrap_failed',
    'cleanup_panic':'16panic_in_cleanup',
}
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def require(test, label):
    if not test:
        raise ValueError(label)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encode(rec):
    return (json.dumps(rec, default=bytes.hex, separators=(',',':'), sort_keys=True)+'\n').encode()


def target():
    manifest = json.loads((ROOT/'provenance/artifacts.json').read_bytes())
    claim, = [f for f in manifest['files'] if f['path'] == ARTIFACT]
    data = (ROOT/ARTIFACT).read_bytes()
    require(claim['sha256'] == SHA == digest(data) and claim['size'] == len(data), 'release/digest')
    require(data[:6] == b'\x7fELF\x02\x01' and struct.unpack_from('<H',data,18)[0] == 62, 'x86 ELF64')
    return unwind.Image(data,unwind.TARGET_NAMES)


def body(img, start, expected=None):
    end = img.fdes[start]['end']
    require(not expected or end-start == expected, f'FDE length {start:#x}')
    raw = img.body(start, end-start)
    require(len(raw) == end-start, 'target overrun')
    return raw


def section(img, name, at, n):
    s = img.secs[name]
    off = img._offset(name, at)
    require(off+n <= s['offset']+s['size'], 'section overrun')
    return img.data[off:off+n]


def decode(raw, base=0):
    ins = {i.address:i for i in MD.disasm(raw,base)}
    require(sum(i.size for i in ins.values()) == len(raw), 'incomplete decode')
    for i in ins.values():
        if i.mnemonic.startswith('j') and reference(i) is None:
            require(i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in ins, 'branch outside body')
    return ins


def reference(i):
    if i.mnemonic == 'call' and i.operands[0].type == cs.CS_OP_IMM:
        return i.operands[0].imm
    if any(o.type==cs.CS_OP_MEM and o.mem.base==x86.X86_REG_RIP for o in i.operands):
        return i.address+i.size+i.disp
    return None


def destinations(mode):
    byrole = dict(zip(('prepare','commit','asset_drop','writer','message','debug_error','location'),CALLS[mode]))
    byrole.update(copy=0x567A040,resume=0x63F0A50,memcpy=0x64DF508,special=0x450F20,template=0x43B857)
    byrole.update({k:v[0] for k,v in GOT.items()})
    return byrole


def links(img,mode):
    start,n,wrapper,guard,router,inside,peer,system = ROOTS[mode]
    roles = destinations(mode)
    routes = []
    for src,dst,specific in [(wrapper,guard,None),(guard,start,None),(router,start,inside),
                             (peer,roles['prepare'],peer+0x77),(peer,roles['commit'],peer+0x165),
                             (system,roles['commit'],system+0x1C3),(peer,roles['memcpy'],peer+0x123)]:
        raw = body(img,src)
        ops = [i for i in MD.disasm(raw,src) if reference(i)==dst]
        require(len(ops)==1 and (not specific or ops[0].address==specific), f'witness {src:#x}->{dst:#x}')
        ins = ops[0]
        require(ins.mnemonic==('mov' if dst == roles['memcpy'] else 'call'),'witness opcode')
        routes.append(dict(caller=hex(src), length=len(raw), sha256=digest(raw),
                           site=hex(ins.address), encoded=ins.bytes.hex(), destination=hex(dst)))
    got = {}
    for role,(slot,va,size) in GOT.items():
        require(img.slots[slot] == hex(va) and section(img,'.got',slot,8)==bytes(8),role)
        got[role] = dict(slot=hex(slot), target=hex(va),length=size,sha256=digest(body(img,va,size)))
    for role,size in [('copy',736),('asset_drop',135),('prepare',1074),('commit',8056 if mode=='central' else 9046)]:
        va=roles[role]
        got[role]=dict(target=hex(va),length=size,sha256=digest(body(img,va,size)))
    # The remaining two externals are named dynamic symbols, not guessed local bodies.
    dyn = list(img._symtab('.dynsym','.dynstr'))
    stub, = MD.disasm(section(img,'.plt',roles['resume'],6),roles['resume'])
    require(stub.mnemonic=='jmp' and reference(stub)==0x64EE178, 'resume PLT')
    for role,name,slot,k,symbol in [('resume','.rela.plt',reference(stub),7,'_Unwind_Resume'),
                                    ('memcpy','.rela.dyn',roles['memcpy'],6,'memcpy')]:
        s = img.secs[name]
        info, = [info for at,info,add in struct.iter_unpack('<QQq',img.data[s['offset']:s['offset']+s['size']])
                 if at==slot and not add]
        require(info & 0xffffffff == k and dyn[info>>32][0]==symbol,'dynamic symbol')
        got[role]=dict(slot=hex(slot),kind=k,symbol=symbol)
    return dict(routes=routes,helpers=got)


def aux(img,mode):
    roles = destinations(mode)
    expect = {
        'special':bytes([0x22])*16, 'template':b'\xc0\x00',
        'message': b'a Display implementation returned an error unexpectedly',
        'location': struct.pack('<QQII',0,75,2916,14),
        'debug_error':struct.pack('<4Q',0,0,1,0), 'writer':struct.pack('<6Q',0,24,8,0,0,0)
    }
    table = {}
    for role,data in expect.items():
        name = '.data.rel.ro' if role in ('writer','location','debug_error') else '.rodata'
        va = roles[role]
        require(section(img,name,va,len(data))==data,f'constant {role}')
        if name=='.data.rel.ro':
            slots = {k:img.slots[va+k] for k in range(0,len(data),8) if va+k in img.slots}
            require(tuple(slots)=={'writer':(0,24,32,40),'debug_error':(24,),'location':(0,)}[role],role)
            if role=='location':
                require(slots[0]=='0x4313e9' and section(img,'.rodata',0x4313e9,len(PATH))==PATH,'location path')
            else:
                for val in slots.values():
                    body(img,int(val,16))
            table[role]=slots
    return expect,table


def relocations(obj,sec,expect,mode):
    roles,rows={},[]
    for off,(kind,idx,add) in sorted(obj.relocations(sec).items()):
        name=obj.symbol(idx)
        require(kind in (2,4,9) and add==-4 and obj.section(sec)[off:off+4]==bytes(4), 'RELA fields')
        extra={}
        if kind==2:
            _,_,seg,pos,_=obj.syms[idx]
            value=obj.section(seg)[pos:]
            role,=[k for k,d in expect.items() if value.startswith(d)]
            extra['constant']=expect[role].hex()
            if role in ('writer','debug_error','location'):
                child=obj.relocations(seg)
                require(tuple(sorted(child))=={'writer':(0,24,32,40),'debug_error':(24,),'location':(0,)}[role],
                        'sidecar positions')
                extra['children']={}
                for offset,(ckind,cidx,cadd) in child.items():
                    require(ckind==1 and cadd==0,'sidecar field')
                    if role=='location':
                        _,_,sn,st,_=obj.syms[cidx]
                        require(obj.section(sn)[st:st+len(PATH)]==PATH,'compiler path')
                    extra['children'][str(offset)]=obj.symbol(cidx)
        else:
            role,=[k for k,v in SYMS.items() if v in name]
            require((kind==4)==(role in ('prepare','commit','asset_drop','resume','copy')), 'relocation kind')
        rows.append(dict(offset=off,width=4,kind=kind,symbol=name,addend=add,role=role,
                         expected=hex(destinations(mode)[role]),**extra))
        roles[off]=role
    return roles,rows


def edges(ops,base,mode,roles=None):
    addresses={v:k for k,v in destinations(mode).items()}
    found,items,fields={},[],set()
    memcpy_regs=set()
    for pc,i in ops.items():
        dst=reference(i)
        if dst is not None:
            field=pc-base+(i.imm_offset if i.operands[-1].type==cs.CS_OP_IMM else i.disp_offset)
            require(pc-base+i.size == field+4,'rel32 location')
            role=addresses[dst] if roles is None else roles[field]
            fields.add(field)
            if role=='memcpy' and i.mnemonic=='mov':
                memcpy_regs.add(i.operands[0].reg)
            if i.mnemonic=='call':
                found[pc]=role
            items.append(dict(at=pc-base,instruction=i.bytes.hex(),role=role,
                              linked=hex(dst) if roles is None else None,field=field))
        elif i.mnemonic=='call':
            op=i.operands[0]
            if op.type==cs.CS_OP_REG:
                require(op.reg in memcpy_regs, 'unresolved register call')
                role='copy_record'
            else:
                require(op.type==cs.CS_OP_MEM and op.mem.base==x86.X86_REG_RAX and op.mem.index==0
                        and op.mem.disp in (0,32), 'vtable opcode')
                role='clone_bytes' if not op.mem.disp else 'release_bytes'
            found[pc]=role
            items.append(dict(at=pc-base,instruction=i.bytes.hex(),role=role))
    require(roles is None or fields==set(roles),'unaccounted compiler relocations')
    return found,items


def helper(obj,img,mode,role,expect):
    spec = SYMS[role]
    _,sec,off,n, = [x for x in obj.functions() if any(spec in name for name in x[0])][0]
    require(off==0 and n==len(obj.section(sec)),'helper STT_FUNC')
    va=destinations(mode)[role]
    native=body(img,va,n)
    src=obj.section(sec)
    roles,rows=relocations(obj,sec,expect,mode)
    _,target_edges=edges(decode(native,va),va,mode)
    _,source_edges=edges(decode(src),0,mode,roles)
    require([(r['at'],r['role']) for r in target_edges]==[(r['at'],r['role']) for r in source_edges],
            'helper operand bindings')
    excluded={o for at in roles for o in range(at,at+4)}
    diff=[i for i in range(n) if src[i]!=native[i]]
    require(set(diff)<=excluded, 'helper mismatch')
    placed=bytearray(src)
    for r in rows:
        at=r['offset']
        struct.pack_into('<i',placed,at,int(r['expected'],16)+r['addend']-(va+at))
    require(bytes(placed)==native,'resolved helper operands')
    if role=='copy':
        for data,base,rel in [(native,va,None),(src,0,roles)]:
            ops=decode(data,base)
            calls,refs=edges(ops,base,mode,rel)
            fields.prove(ops,base,calls,refs,{},outline=True)
    a,b=obj.frame(sec,off),img.frame(va)
    return dict(va=hex(va),length=n,raw_equal=n-len(diff),unmasked_equal=n-len(excluded),
                differing=diff,relocations=rows,compiled=src.hex(),target=native.hex(),
                frame_differences=unwind.differences(a,b),compiled_frame=a,target_frame=b)


def guards(ops,base,mode):
    # Find the actual comparison operands, then check the first branch that
    # consumes the flags. A register move may be scheduled after a comparison.
    tests,branches={},{}
    limit_reg=None
    lengths=0
    disabled=0x4E1C if mode=='recording' else 0x42AC
    for pc,i in ops.items():
        if i.mnemonic=='movabs' and i.operands[-1].imm==0x0CCC_CCCC_CCCC_CCCC:
            limit_reg=i.operands[0].reg
            tests['number_limit']=pc
        if i.mnemonic not in ('cmp','test'):
            continue
        x,y=i.operands
        code=None
        if i.mnemonic=='cmp' and y.type==cs.CS_OP_IMM:
            if y.imm==100:
                code=('token_length','recipient_length')[lengths]
                lengths+=1
            elif y.imm==0 and x.type==cs.CS_OP_MEM and x.mem.disp==disabled and x.size==1:
                code='spot_disabled'
            elif y.imm==1 and x.type==cs.CS_OP_MEM and x.size==4:
                code='prepared' if x.mem.base==x86.X86_REG_RSP else 'has_special'
                require(code=='prepared' or x.mem.disp==128,'special tag')
            elif y.imm==0x1A2 and x.reg==x86.X86_REG_EAX:
                code='parsed'
            elif y.imm==1_000_000 and x.size==8:
                code='gas_limit'
            elif y.imm==1024 and x.size==8:
                code='data_length'
        elif i.mnemonic=='test' and x.reg==x86.X86_REG_AL and y.type==cs.CS_OP_IMM and y.imm==1:
            code='token_known'
        elif i.mnemonic=='cmp' and y.type==cs.CS_OP_MEM and y.mem.disp==136 and y.size==8:
            code='same_token'
        elif i.mnemonic=='cmp' and y.type==cs.CS_OP_REG and y.reg==limit_reg:
            code='numeric'
            limit_reg=None
        if code is None:
            continue
        require(code not in tests,code)
        tests[code]=pc
        pos=pc+i.size
        while ops[pos].mnemonic.startswith('mov'):
            pos+=ops[pos].size
        j=ops[pos]
        required={'token_length':'jbe','recipient_length':'jbe','spot_disabled':'je',
                  'token_known':'je','has_special':'jne','same_token':'jne','parsed':'jne',
                  'numeric':'jae','gas_limit':'jbe','data_length':'jbe','prepared':'jne'}
        require(j.mnemonic==required[code],f'{code} {j.mnemonic}')
        branches[pos]=code
    require(len(tests)==12 and len(branches)==11,'guard count')
    return branches,dict(tests={k:pc-base for k,pc in tests.items()},
                         branches={v:dict(at=k-base,op=ops[k].mnemonic,
                                         taken=ops[k].operands[0].imm-base,
                                         fallthrough=k+ops[k].size-base) for k,v in branches.items()})


def routes(ops,base,mode,calls,frame):
    """Static branch alternatives. Do not run instructions or assume all paths can occur."""
    decisions,conditions=guards(ops,base,mode)
    events={}
    for pc,i in ops.items():
        if i.mnemonic=='mov' and i.operands[-1].type==cs.CS_OP_IMM:
            v=i.operands[-1].imm
            if v in (0x107,0x108,0x154,0x157,0x158,0x15E) and i.operands[0].size==2:
                events[pc]=hex(v)
            if v==0x746F7073:
                events[pc]='spot'
            if v==0x22222222:
                events[pc]='special'
        elif i.mnemonic=='bswap':
            events[pc]='big_endian'
    require(collections.Counter(events.values())==collections.Counter(
        ['0x107','0x108','0x154','0x157','0x158','0x158','0x15e','spot','special','big_endian']),
        'error/constant multiset')
    for pc,role in calls.items():
        if role in ('malloc','memcpy','free'):
            continue
        if role=='copy' or (role=='clone_bytes' and pc<base+0x200):
            role='clone_input'
        events[pc]=role
    stops=('alloc_error','fmt_panic','resume','cleanup_panic')
    @functools.cache
    def paths(pc,unwinding):
        i=ops[pc]
        nxt=pc+i.size
        e=events.get(pc)
        if unwinding and calls.get(pc)=='free':
            e='free'
        head=() if not e else (e,)
        if e in stops:
            return {head}
        if i.mnemonic in ('ret','ud2'):
            return {head+(i.mnemonic,)}
        if i.mnemonic=='jmp':
            return paths(i.operands[0].imm,unwinding)
        if i.mnemonic.startswith('j'):
            tag=decisions.get(pc)
            yes,no=paths(i.operands[0].imm,unwinding),paths(nxt,unwinding)
            if tag is None:
                return yes|no
            return {(tag+'+',)+v for v in yes} | {(tag+'-',)+v for v in no}
        return {head+v for v in paths(nxt,unwinding)}
    normal=paths(base,False)
    jumps,cleanups=[],[]
    for pc,role in calls.items():
        rows=[(lp,action) for at,n,lp,action in frame['sites'] if at<=pc-base and pc+ops[pc].size-base<=at+n]
        require(len(rows)<=1,'overlapping LSDA call records')
        if rows and rows[0][0]:
            lp,act=rows[0]
            seq=sorted(' '.join(s) for s in paths(base+lp,True))
            require(all(s.endswith(('resume','cleanup_panic')) for s in seq),'landing pad termination')
            jumps.append(dict(call=pc-base,role=role,pad=lp,action=act,paths=seq))
            cleanups.append((role,act,tuple(seq)))
    require(frame['personality']=='rust_eh_personality','personality')
    return dict(conditions=conditions,paths=sorted(' '.join(p) for p in normal),landing=jumps), sorted(cleanups)


def record(img,mode,obj):
    start,n,*_=ROOTS[mode]
    expect,table=aux(img,mode)
    (names,sec,pos,sz),=[x for x in obj.functions() if any('11send_to_evm17h' in name for name in x[0])]
    require(pos==0 and sz==len(obj.section(sec))==n, 'STT_FUNC extent')
    raw,original=obj.section(sec),body(img,start,n)
    a,b=obj.frame(sec,pos),img.frame(start)
    require(a['range']==sz and b['range']==n,'unwind extents')
    source,target_body=decode(raw),decode(original,start)
    roles,rel=relocations(obj,sec,expect,mode)
    src,src_edges=edges(source,0,mode,roles)
    tgt,tgt_edges=edges(target_body,start,mode)
    trace_s,clean_s=routes(source,0,mode,src,a)
    trace_t,clean_t=routes(target_body,start,mode,tgt,b)
    require(trace_s['paths']==trace_t['paths'], 'normal branch/event graph')
    require(clean_s==clean_t, 'LSDA cleanup paths')
    # Inspect the rejected headers only before the first release.
    cases=[('token_length',None),('spot_disabled',None),('token_known',None)]
    for special in (None,False,True):
        cases += [(failure,special) for failure in ('recipient_length','parsed','numeric','gas_limit',
                                                     'data_length','prepared','')]
    for ops,base,calls,refs,trace in [(source,0,src,src_edges,trace_s),
                                     (target_body,start,tgt,tgt_edges,trace_t)]:
        trace['field_paths']={}
        for fail,special in cases:
            key=(fail or 'execute')+'_'+{None:'absent',False:'different',True:'same'}[special]
            path=fields.prove(ops,base,calls,refs,trace['conditions'],fail,special)
            trace['field_paths'][key]=path
    helpers={'asset_drop':helper(obj,img,mode,'asset_drop',expect)}
    if mode!='central':
        helpers['copy']=helper(obj,img,mode,'copy',expect)
    row=dict(start=hex(start),file_offset=hex(img._offset('.text',start)),
             references=links(img,mode),table=table,helpers=helpers,
             target=dict(size=n,instructions=len(target_body),sha256=digest(original),raw=original.hex(),
                         edges=tgt_edges,frame=b,**trace_t),
             source=dict(symbols=names,size=sz,instructions=len(source),sha256=digest(raw),raw=raw.hex(),
                         relocations=rel,edges=src_edges,frame=a,**trace_s),
             comparison=dict(frame_differences=unwind.differences(a,b),
                             normal_event_paths=len(trace_s['paths']),cleanup_call_sites=len(clean_s),
                             mode='whole-function'))
    return row


def place(raw, start, relocations):
    linked=bytearray(raw)
    for field in relocations:
        pos=field['offset']
        struct.pack_into('<i',linked,pos,int(field['expected'],16)+field['addend']-(start+pos))
    return bytes(linked)


def assess(row):
    start=int(row['start'],16)
    source=row['source']
    target=row['target']
    raw=bytes.fromhex(source['raw'])
    original=bytes.fromhex(target['raw'])
    rel=source['relocations']
    require(len(original)==len(raw),'whole-body extents')
    score=compare(raw,original,rel)
    placed=place(raw,start,rel)
    score.update(placed_difference_offsets=[i for i,(x,y) in enumerate(zip(placed,original)) if x!=y],
                 placed_sha256=digest(placed),placed_equal=placed==original)
    source_edges=[(e['at'],e.get('field'),e['role']) for e in source['edges']]
    target_edges=[(e['at'],e.get('field'),e['role']) for e in target['edges']]
    score['all_offsets_and_roles']=source_edges==target_edges
    score['frame_cause']=unwind.cause(source['frame'],target['frame'])
    if score['relocation_qualified']:
        require(score['placed_equal'] and score['all_offsets_and_roles'],'relocation binding')
        require(score['frame_cause'] in ('equal','padding'),'unexpected unwind record')
        require(source['frame']['sites']==target['frame']['sites'],'landing tables')
        require(source['field_paths']==target['field_paths'],'instruction-relative provenance')
        require(source['instructions']==target['instructions'],'instruction extent')
        require(source['landing']==target['landing'],'cleanup offsets')
        for k in ('cfa','cie','lsda'):
            value=target['frame'][k]
            altered=dict(target['frame'])
            altered[k]=flip(value,0)
            require(k in unwind.differences(source['frame'],altered),'frame '+k)
        covered={r['offset']+i:r for r in rel for i in range(4)}
        # Each altered target operand must fail its destination check even
        # when the four bytes would be excluded from the ordinary comparison.
        for pos in range(len(raw)):
            test=flip(original,pos)
            result=compare(raw,test,rel)
            if pos in covered:
                field=covered[pos]
                off=field['offset']
                dst=start+off+4+struct.unpack_from('<i',test,off)[0]
                require(result['relocation_qualified'] and dst!=int(field['expected'],16),'shifted operand')
            else:
                require(result['non_relocation_difference_offsets']==[pos],'non-relocation mutation')
        for j,r in enumerate(rel):
            wrong=list(rel)
            wrong[j]=dict(r,expected=hex(int(r['expected'],16)+8))
            require(place(raw,start,wrong)!=original,'changed referent')
        score['checked_controls']=dict(instructions=len(raw)-len(covered),operands=len(covered),
                                      referents=len(rel),frame=3)
    return score


def registry(rows):
    windows=[]
    archive=bytearray()
    for mode,row in rows.items():
        if not row['comparison']['relocation_qualified']:
            continue
        va=int(row['start'],16)
        raw=bytes.fromhex(row['source']['raw'])
        evidence=str(P/'records.json')
        windows.append(dict(id=f'node115-i3924-action-dispatch-send-to-evm-{va:x}',
                label=f'Action dispatch {mode} SendToEvmWithData handler ({va:#x})',
                target='node115',component='action-dispatch',start=va,end=va+len(raw),
                target_body_sha256=row['target']['sha256'],evidence=evidence,
                source_kind='first-party clean-room rebuild',
                boundary_basis='Complete #115 FDE, rustc 1.95.0 STT_FUNC, equivalent CIE, CFA and LSDA',
                source=dict(path=str(P/'rebuilt.hex'),encoding='hex',offset=len(archive),
                            length=len(raw),body_sha256=digest(raw)),
                relocations=dict(path=evidence,pointer=['profiles',mode,'source','relocations'])))
        archive.extend(raw)
    return archive.hex().encode()+b'\n', (json.dumps(dict(schema_version=1,windows=windows),
                                                    separators=(',',':'), sort_keys=True)+'\n').encode()


def flip(data,index,mask=1):
    result=bytearray(data)
    result[index]^=mask
    return bytes(result)


def rejected(check,label):
    try:
        check()
    except (ValueError,KeyError,IndexError):
        return
    raise ValueError('accepted corruption '+label)


def controls(row,mode):
    """Mutations use isolated byte arrays. No changes to the input file."""
    count=collections.Counter()
    for item,base in [(row['target'],ROOTS[mode][0]),(row['source'],0)]:
        raw=bytes.fromhex(item['raw'])
        ins=decode(raw,base)
        roles=None if base else {v['offset']:v['role'] for v in item['relocations']}
        calls,entries=edges(ins,base,mode,roles)

        def verify_path(data):
            changed=decode(data,base)
            c,refs=edges(changed,base,mode,roles)
            t,_=routes(changed,base,mode,c,item['frame'])
            fields.prove(changed,base,c,refs,t['conditions'])

        for guard in item['conditions']['branches'].values():
            j=ins[base+guard['at']]
            # Paired Jcc opcodes have opposite polarity.
            rejected(lambda:verify_path(flip(raw,guard['at']+j.imm_offset-1)),guard['op'])
            count['branches']+=1
        for entry in entries:
            if 'field' in entry and base:
                at=entry['field']
                # A shifted target may still be executable. It may not silently
                # replace an address that was checked for a specific role.
                rejected(lambda:edges(decode(flip(raw,at),base),base,mode),'referent')
                count['linked_fields']+=1
            if entry['role']=='release_bytes':
                i=ins[entry['at']+base]
                rejected(lambda:edges(decode(flip(raw,entry['at']+i.disp_offset,8),base),base,mode,roles),
                         'release slot')
                count['release_slots']+=1
        for name in ('token_length','spot_disabled','recipient_length','numeric','gas_limit',
                     'data_length','parsed','prepared'):
            pc=item['conditions']['tests']['number_limit' if name=='numeric' else name]
            test=ins[base+pc]
            require(test.imm_size>0,'guard constant')
            rejected(lambda:verify_path(flip(raw,pc+test.imm_offset)),name)
            count['limits']+=1
        for i in ins.values():
            if i.mnemonic=='mov' and i.operands[1].type==cs.CS_OP_IMM and i.operands[1].imm in (
                    0x746F7073,0xB8):
                rejected(lambda:verify_path(flip(raw,i.address-base+i.imm_offset)),'payload contents')
                count['transfer_and_spot']+=1
        nonce,=[i for i in ins.values() if i.mnemonic=='mov' and i.op_str.startswith('r9, ')]
        require(nonce.modrm_offset>0,'nonce operand')
        rejected(lambda:verify_path(flip(raw,nonce.address-base+nonce.modrm_offset,8)),'nonce register')
        count['nonce']+=1
        # Changing the preparation landing-pad coverage loses a required
        # release even when all .text bytes are intact.
        _,before=routes(ins,base,mode,calls,item['frame'])
        site=next(x['call'] for x in item['landing'] if x['role']=='prepare')
        temp=dict(item['frame'])
        temp['sites']=[(s,n,0 if s<=site<s+n else p,k) for s,n,p,k in temp['sites']]
        _,after=routes(ins,base,mode,calls,temp)
        require(after!=before,'lost exception coverage was accepted')
        count['lsda']+=1
    return dict(count)


def run(cmd,env=None):
    print('$',shlex.join(list(map(str,cmd))),flush=True)
    subprocess.run(cmd,cwd=ROOT,check=True,env=env)


# The last three controls reproduce earlier misses. Each variant is compiled
# in isolation with the same crate name, toolchain and dependencies.
TRIALS = {
    'early_gas': 'timed',
    'single_scope': 'timed',
    'late_binding': 'recording',
    'direct_recipient': 'central',
}


def alternative(name):
    text=(HERE/'send.rs').read_text()
    def change(before,after):
        nonlocal text
        require(text.count(before)==1,'missing alternative site '+name)
        text=text.replace(before,after)
    if name=='early_gas':
        change('gas > 1_000_000', 'gas > 999_999')
    elif name=='single_scope':
        change('    let submission;\n','')
        change('    submission = std::borrow::Cow::Borrowed(&asset);\n    let asset = &submission;\n','')
    elif name=='late_binding':
        change('    let submission;\n','')
        change('    submission = std::borrow::Cow::Borrowed(&asset);',
               '    let submission = std::borrow::Cow::Borrowed(&asset);')
    elif name=='direct_recipient':
        change('    let recipient = parse_recipient(recipient.checked()?, encoding)?;',
               '''    let recipient = parse_recipient(
        if recipient.0.len() > 100 {
            Err(Error::LongText(&recipient.0))
        } else {
            Ok(recipient.0.as_str())
        }?, encoding)?;''')
    else:
        raise ValueError(name)
    return text


def compare_alternative(img,name,data):
    mode=TRIALS[name]
    start,n,*_=ROOTS[mode]
    original=body(img,start,n)
    obj=unwind.Object(data)
    (symbols,sec,offset,size),=[row for row in obj.functions() if any('11send_to_evm17h' in s for s in row[0])]
    raw=obj.section(sec)
    expect,_=aux(img,mode)
    _,refs=relocations(obj,sec,expect,mode)
    require(offset==0 and size==len(raw),'control extent')
    score=compare(raw,original,refs) if n==size else {'mode':'extent-mismatch','relocation_qualified':False}
    require(not score['relocation_qualified'],'accepted negative build '+name)
    return dict(mode=mode,source_sha256=digest(alternative(name).encode()),symbol=symbols,
                object_sha256=digest(data),length=size,sha256=digest(raw),raw=raw.hex(),
                comparison=score,relocations=refs,frame=obj.frame(sec,offset))


def build():
    """Build dependency libraries once. Compile each handler twice in new directories."""
    rustinfo=subprocess.check_output([*RUST,'-vV'],text=True)
    require(REV in rustinfo and HOST in rustinfo and 'LLVM version: 22.1.2' in rustinfo,'compiler')
    print(rustinfo.strip())
    print(subprocess.check_output([*CARGO,'-V'],text=True).strip())
    print('host',platform.system(),platform.machine(),'Python',platform.python_version(),'Capstone',cs.__version__)
    work=ROOT/'work/evmsend'
    work.mkdir(exist_ok=True,parents=True)
    cache=Path(os.environ.get('CARGO_TARGET_DIR',work/'target')).resolve()
    run([*CARGO,'build','--lib','--release','--offline','--locked','-j1','--manifest-path',P/'Cargo.toml',
         '--target-dir',cache])
    libs=cache/'release/deps'
    rustroot=subprocess.check_output([*RUST,'--print','sysroot'],text=True).strip()
    cmd=[*RUST,'-Copt-level=3','-Ccodegen-units=8','-Coverflow-checks=yes','--edition=2021',
         '--crate-type=bin','--crate-name','send_to_evm','-L','dependency='+str(libs),
         f'--remap-path-prefix={rustroot}/lib/rustlib/src/rust=/rustc/{REV}']
    for lib in ('bytes','tikv_jemallocator','boundary'):
        artifact,=libs.glob('lib'+lib+'-*.rlib')
        cmd+=['--extern',lib+'='+str(artifact)]
    blobs={}
    for label,mode in [(m,m) for m in ROOTS]+list(TRIALS.items()):
        for trial in ((1,2) if label in ROOTS else (0,)):
            with tempfile.TemporaryDirectory(dir=work) as tmp:
                path=P/'send.rs'
                if trial==0:
                    path=Path(tmp)/'send.rs'
                    path.write_text(alternative(label))
                run(cmd+['--out-dir',tmp,'--emit=link,obj','-Csave-temps','-Clto=thin',
                         '--cfg',mode,path])
                obj,=[path for path in Path(tmp).glob('send_to_evm*send_to_evm*.rcgu.o')
                      if any('11send_to_evm17h' in name for aliases,*_ in unwind.Object(path.read_bytes()).functions()
                             for name in aliases)]
                data=obj.read_bytes()
                require(not any(tag in data for tag in (b'/home/',b'/Users/',b'/.cargo/',b'/usr/local/')),
                        'unsanitized object path')
                require(blobs.setdefault(label,data)==data,'different independent object builds')
                print(label,'build',trial,len(data),'bytes',digest(data))
                if trial:
                    companion, = [
                        path for path in Path(tmp).glob('send_to_evm*send_to_evm*.rcgu.o')
                        if any('Write9write_fmt17h' in name
                               for aliases,*_ in unwind.Object(path.read_bytes()).functions()
                               for name in aliases)
                    ]
                    fmt=companion.read_bytes()
                    require(not any(tag in fmt for tag in (b'/home/',b'/Users/',b'/.cargo/',b'/usr/local/')),
                            'unsanitized companion path')
                    require(blobs.setdefault('fmt-'+mode,fmt)==fmt,'different companion object')
                    print(mode,'formatter build',trial,len(fmt),'bytes',digest(fmt))
                if trial==1:
                    # Isolated tests substitute only the helper reply boundaries.
                    run(cmd+['--test','--cfg',mode,P/'send.rs','-o',Path(tmp)/'tests'])
                    run([Path(tmp)/'tests','--test-threads=1'])
    return blobs


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--record',action='store_true',help='regenerate evidence from new builds')
    ap.add_argument('--rebuild',action='store_true',help='rebuild all source probes, run Rust fixtures')
    args=ap.parse_args()
    img=target()
    print('RE-010 #3924 SendToEvmWithData #115',SHA,flush=True)
    if args.record or args.rebuild:
        blobs=build()
    else:
        blobs={k:bytes.fromhex(v) for k,v in json.loads((HERE/'objects.json').read_bytes()).items()}
    require(list(blobs)==[k for m in ROOTS for k in (m,'fmt-'+m)]+list(TRIALS),'profile order')
    rows={}
    for mode in ROOTS:
        blob=blobs[mode]
        obj=unwind.Object(blob)
        row=record(img,mode,obj)
        extra=unwind.Object(blobs['fmt-'+mode])
        row['callbacks']=sidecars.callbacks(img,mode,obj,extra,row['source']['relocations'],
                                           row['table'],destinations(mode))
        print(mode,'placed writer and debug callbacks',len(row['callbacks']['entries']))
        row['object_sha256']=digest(blob)
        row['controls']=controls(row,mode)
        row['comparison'].update(assess(row))
        print(mode,row['comparison']['raw_equal_bytes'],'raw',row['comparison']['equal_non_relocation_bytes'],'outside fields',row['comparison']['placed_equal'],'placed',row['comparison']['frame_cause'],'unwind')
        rows[mode]=row
        t,s=row['target'],row['source']
        print(mode,hex(ROOTS[mode][0]),'target',t['size'],'Rust',s['size'],
              'events',len(t['paths']),'cleanup sites',len(t['landing']),
              'field paths',len(t['field_paths']),'rejected mutations',sum(row['controls'].values()))
        for key,h in row['helpers'].items():
            print(' ',key,h['va'],h['length'],'raw',h['raw_equal'],'outside RELA',h['unmasked_equal'],
                  'unwind differences',h['frame_differences'])
    negative={}
    for label in TRIALS:
        result=compare_alternative(img,label,blobs[label])
        negative[label]=result
        offsets=result['comparison'].get('non_relocation_difference_offsets')
        print(label,'rejected',result['length'],'bytes',
              'extent mismatch' if offsets is None else f'{len(offsets)} non-relocation differences')
    require(negative['early_gas']['comparison']['non_relocation_difference_offsets']==[0x487],
            'gas limit control')
    require(negative['single_scope']['length']==2566,'landing pad control')
    require(negative['late_binding']['comparison']['non_relocation_difference_offsets']==[0x72e,0x735,0x737],
            'result tag control')
    diff=negative['direct_recipient']['comparison']['non_relocation_difference_offsets']
    require(len(diff)==48 and min(diff)==0xaa1,'cleanup ordering control')
    require(all(r['comparison']['relocation_qualified'] for r in rows.values()),'incomplete placement')
    archive,shard=registry(rows)
    for out,data in [(HERE/'rebuilt.hex',archive),(SHARD,shard)]:
        if args.record:
            out.parent.mkdir(parents=True,exist_ok=True)
            out.write_bytes(data)
        require(out.read_bytes()==data,'wrong '+out.name)
        print(digest(data),out.name)
    inputs=['send.rs','cases.rs','boundary.rs','Cargo.lock','Cargo.toml','verify.py','fields.py','sidecars.py']
    results=dict(task='RE-010 #3924 action-dispatch',target=ARTIFACT,sha256=SHA,base=BASE,
                 rustc=REV,inputs={path:digest((HERE/path).read_bytes()) for path in inputs},profiles=rows,negative=negative)
    for path,value in [('records.json',results),('objects.json',blobs)]:
        out=HERE/path
        raw=encode(value)
        if args.record:
            out.write_bytes(raw)
        require(raw==out.read_bytes(),f'changed {path}')
        print(digest(raw),path)
    print(len(json.loads(shard)['windows']),'qualified handlers / 3')


if __name__=='__main__':
    main()

"""Relate the two independently recovered initialization paths to Storage."""
from predict import *


def instruction(rows,k,op,args):
    i=rows[k]
    check((i.mnemonic,i.op_str)==(op,args),'operation at +'+str(k)+' '+op+' '+args)


def sole_portion(i):
    return [i.address,i.mnemonic,i.op_str]


def table_jumps(s,p,rows):
    computed=[k for k,i in rows.items()if i.group(cs.CS_GRP_JUMP)and i.operands[0].type!=cs.CS_OP_IMM]
    if not computed:
        return [],set()
    check(computed==[218,13395,13512],'dispatch group')
    targets=set()
    guards=[]
    for start,load,jump,register in [(200,204,218,'rdx'),(13346,13379,13395,'r9'),(13463,13496,13512,'r9')]:
        i=rows[load]
        check(i.mnemonic=='lea' and i.operands[1].mem.base==cs.x86.X86_REG_RIP,'dispatch base')
        b=i.address+i.size+i.disp
        if jump==218:
            instruction(rows,190,'cmp','r10b, 4')
            instruction(rows,194,'ja',hex(p+591))
            instruction(rows,start,'movzx','edx, r10b')
            start=190
            instruction(rows,211,'movsxd','rdx, dword ptr [rsi + rdx*4]')
            instruction(rows,215,'add','rdx, rsi')
        else:
            instruction(rows,start,'movzx','ecx, byte ptr [rsp + 0x258]')
            instruction(rows,load-2,'dec','ecx')
            instruction(rows,load+7,'movsxd','r9, dword ptr [r8 + rcx*4]')
            instruction(rows,load+11,'add','r9, r8')
        instruction(rows,jump,'jmp',register)
        # Overapproximate the 8-bit domain. The decremented dispatch is
        # conditioned on a valid nonzero tag. No Rust enum exhaustiveness
        # inference is taken from adjacent table words.
        targets.update(b+d for (d,)in iter_unpack('<i',s.get('.rodata',b,4*(5 if jump==218 else 255))))
        guards.append([start,jump,b])
    return guards,targets


def ingress(s,t,plan,cell_slot):
    callbacks=[plan['records'][hex(p)]['evidence']for p in PEERS]
    adapters=[d['outer']for d in callbacks]
    tables=[d['adapter_table']for d in callbacks]
    shims=[d['shim']for d in callbacks]
    cell=s.dyn[cell_slot]
    prior=PEERS+tuple(adapters+tables+shims)+ (cell,cell_slot)
    raw=signed_words(s,prior)
    good=[(dest,owner,k)for dest,addr,tail,owner,k,accepted in raw if accepted]
    by_target=defaultdict(list)
    for q,p,k in good:
        by_target[q].append((p,k))
    for c,r in zip(PEERS,callbacks,strict=True):
        check(by_target[c]==[(r['shim'],12)] and not by_target[r['shim']] and
              by_target[r['adapter_table']]==[(r['outer'],44)],'direct table uses')
        check([a for a,v in s.dyn.items()if v==c]==[r['adapter_table']+32] and
              [a for a,v in s.dyn.items()if v==r['shim']]==[r['adapter_table']+24],'address taken')
    check(not by_target[cell]and [a for a,v in s.dyn.items()if v==cell]==[cell_slot],'one cell slot')
    check([len(by_target[q])for q in adapters]==[14,1],'direct uses')
    results=[]
    groups={}
    for q in adapters:
        for p,k in by_target[q]:
            if p not in groups:
                rows={i.address-p:i for i in disasm(s,p)}
                guards,cross=table_jumps(s,p,rows)
                pads={p+site[2]for site in t.frame(p)['sites']or [] if site[2]}
                transfers={i.operands[0].imm for i in rows.values()if
                           (i.group(cs.CS_GRP_JUMP)or i.group(cs.CS_GRP_CALL))and
                           i.operands[0].type==cs.CS_OP_IMM}
                jumps=cross|pads|transfers
                check(not any(mini<target-p<=end for mini,end,_ in guards for target in jumps),
                      'bypassed table guard')
                groups[p]=(rows,jumps,guards)
            rows,jumps,guards=groups[p]
            instruction(rows,k-1,'call',hex(q))
            # The single intervening instruction saves EDX for after the call.
            field=k-5 if k-5 in s.refs(p) else k-7
            if field==k-7:
                instruction(rows,k-3,'mov','ebp, edx')
            reg=rows[field-3]
            check(s.refs(p)[field]==cell_slot and reg.bytes[:3]==b'\x48\x8b\x3d' and
                  reg.address+reg.size+reg.disp==cell_slot,'RDI reload')
            check(not any(reg.address<dest<=p+k-1 for dest in jumps),'bypassed cell load')
            results.append(dict(caller=p,callee=q,field=k,slot_field=field,
                                dispatches=guards,predecessors=[sole_portion(i)for j,i in rows.items()
                                                               if field-3<=j<=k-1]))
    return dict(calls=results,caller_count=len(groups),raw=raw,slot_uses=len(by_target[cell_slot]),
                slot_users=len(set(p for p,k in by_target[cell_slot])))


def route(s,t,plan):
    refs={p:s.refs(p)for p in (DEC,LEGACY,AUX)}
    field=one([refs[p][k]for p,offsets in [(DEC,[129,717]),(LEGACY,[276,353]),(AUX,[36,403])]
               for k in offsets],'same slot')
    value=s.dyn[field]
    image=s.get('.data',value,16)
    link=json.loads((HERE/'link.json').read_bytes())
    check(image==pack('<QII',0,3,0)==bytes.fromhex(link['initial']) and
          all(value+i not in s.dyn for i in range(16)),'linked default value')
    info=[plan['records'][hex(p)]['evidence']for p in PEERS]
    linked={}
    for p,section,state,branch,cold,call,jmp,ready,reg in [
            (LEGACY,info[0]['outer'],280,286,350,357,362,288,'r14'),
            (AUX,info[1]['outer'],40,46,395,407,412,52,'r15'),
            (DEC,refs[DEC][722],133,139,714,721,726,145,'r15')]:
        rr={i.address-p:i for i in disasm(s,p)}
        instruction(rr,state,'mov',f'eax, dword ptr [{reg} + 8]')
        instruction(rr,state+4,'test','eax, eax')
        instruction(rr,branch,'jne',hex(p+cold))
        instruction(rr,call,'call',hex(section))
        instruction(rr,jmp,'jmp',hex(p+ready))
        instruction(rr,ready,'mov',f'rax, qword ptr [{reg}]')
        instruction(rr,ready+3,'lock inc','qword ptr [rax]')
        check(rr[state-7].op_str.startswith(reg+', ') and rr[call-7].op_str.startswith('rdi, '),'cell loads')
        site,=[r for r in t.frame(p)['sites']if r[0]<=call and call+5<=sum(r[:2])]
        check(site[2]!=0,'caller exception path')
        linked[hex(p)]=dict(gate=[sole_portion(rr[k])for k in
                            [state-7,state,state+4,branch,call-7,call,jmp,ready,ready+3]],exception=site)
    # Observe the common force state machine without treating +24 as the called slot.
    once=one([s.dyn[r['once_slot']] for r in info],'common force')
    body={i.address-once:i for i in disasm(s,once)}
    checks={17:('mov','qword ptr [rbp - 0x50], rcx'),21:('mov','qword ptr [rbp - 0x48], rdx'),
            25:('mov','rbx, rdi'),34:('test','esi, esi'),64:('or','edx, 1'),
            67:('lock cmpxchg','dword ptr [rbx], edx'),71:('je',hex(once+216)),
            79:('and','ecx, 3'),84:('and','edx, 4'),87:('lea','esi, [rcx - 2]'),
            90:('cmp','esi, 2'),93:('jb',hex(once+64)),222:('mov','dword ptr [rbp - 0x40], 0'),
            236:('mov','rdi, qword ptr [rbp - 0x48]'),240:('mov','rax, qword ptr [rbp - 0x50]'),
            244:('call','qword ptr [rax + 0x20]'),247:('mov','eax, dword ptr [rbp - 0x40]'),
            250:('xchg','dword ptr [rbx], eax'),495:('mov','eax, 2'),500:('xchg','dword ptr [rbx], eax')}
    for k,(op,args)in checks.items():
        instruction(body,k,op,args)
    check((232,15,492,0)in t.frame(once)['sites'],'once landing')
    adapters={}
    for record in info:
        q=record['outer']
        rr={i.address-q:i for i in disasm(s,q)}
        for k,op,arg in [(0,'mov','eax, dword ptr [rdi + 8]'),(7,'ret',''),
                         (12,'lea','rax, [rsp + 0x18]'),(17,'mov','qword ptr [rax], rdi'),
                         (20,'add','rdi, 8'),(33,'lea','rdx, [rsp + 0x10]'),
                         (38,'mov','qword ptr [rdx], rax'),(55,'push','1'),(57,'pop','rsi')]:
            instruction(rr,k,op,arg)
        adapters[hex(q)]=[sole_portion(i)for i in rr.values()]
    return dict(decoder=DEC,cell=value,initial=image.hex(),state=value+8,got=field,examples=linked,
                force=once,force_calls=[sole_portion(body[k])for k in checks],adapters=adapters,
                survey=ingress(s,t,plan,field))


def corroborate(s,t,plan):
    # A second, disjoint set of edges from the hash initializers to the
    # panic sites. Not required by predict.py and absent on the other copy.
    queries=('static_table','cleanup','inner','unwrap','panic_location','diagnostic')
    peer=[plan['records'][hex(p)]['evidence']for p in PEERS]
    words=signed_words(s,[r[k]for r in peer for k in queries])
    by=defaultdict(list)
    for target,_,_,owner,k,ok in words:
        if ok:
            by[target].append((owner,k))
    rows={}
    for p,r in zip(PEERS,peer,strict=True):
        refs={k:by[r[k]]for k in queries}
        check(refs['cleanup']==[] and (r['static_slots'][0],22)in refs['static_table'],'static self reference')
        check([(q,k+7)for q,k in refs['diagnostic']]==refs['panic_location'],'paired diagnostics')
        if p==PEERS[0]:
            check(refs['inner']==[(0x5acd160,k)for k in (3563,3583,3603,3626,3646)] and
                  sum(q==0x5acd160 for q,k in refs['panic_location'])==5,'clone evidence')
        else:
            check(not refs['inner'] and (0x5be6a80,67) in refs['static_table'],'second external use')
        rows[hex(p)]=refs
    return dict(uses=rows,raw=words)


def publication(s,t,plan):
    results={}
    for p in PEERS:
        entry=plan['records'][hex(p)]
        e=entry['evidence']
        rows={i.address-p:i for i in s.md.disasm(bytes.fromhex(entry['body']['body']),p)}
        for k,op,args in [
                (10,'mov','rax, qword ptr [rdi]'),(13,'mov','rbx, qword ptr [rax]'),
                (16,'mov','qword ptr [rax], 0'),(23,'test','rbx, rbx'),(26,'je',hex(p+372)),
                (55,'mov','qword ptr [rsp + 0x10], 1'),(64,'mov','qword ptr [rsp + 0x18], 0'),
                (73,'mov','dword ptr [rsp + 0xc4], 3'),(108,'mov','byte ptr [rsp + 0x20], 1'),
                (122,'jne',hex(p+385)),(200,'mov','qword ptr [rsp + 0x20], 1'),
                (209,'mov','qword ptr [rsp + 0x28], 1'),(261,'mov','edi, 0x80'),
                (272,'test','rax, rax'),(275,'je',hex(p+413)),(355,'movups','xmmword ptr [rax], xmm0'),
                (358,'mov','qword ptr [rbx], rax'),(371,'ret',''),(403,'call',hex(e['inner'])),
                (408,'jmp',hex(p+128)),(470,'call','qword ptr [rax + 0x20]'),
                (516,'call',hex(e['cleanup']))]:
            instruction(rows,k,op,args)
        # Confirm the nested Once passes the hash cell and receives the two
        # setter functions whose bytes and unwind records are checked separately.
        inner=e['inner']
        rr={i.address-inner:i for i in disasm(s,inner)}
        instruction(rr,24,'add','rdi, 0x20')
        instruction(rr,59,'push','1')
        instruction(rr,61,'pop','rsi')
        for method in (e['setter'],e['copy']):
            rr={i.address-method:i for i in disasm(s,method)}
            instruction(rr,26,'mov','byte ptr [rcx], 0')
            instruction(rr,31,'movups','xmm0, xmmword ptr [rcx + 1]')
            instruction(rr,35,'movups','xmm1, xmmword ptr [rcx + 0x11]')
            instruction(rr,39,'movups','xmmword ptr [rax + 0x10], xmm1')
            instruction(rr,43,'movups','xmmword ptr [rax], xmm0')
        results[hex(p)]=[sole_portion(x) for x in rows.values()]
    return results

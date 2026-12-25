"""Prove receiver offsets, exceptional paths and the inline-result invariant."""
from inspect_links import *


def decode(e,p):
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
    md.detail=True
    n=e.fdes[p]['end']-p
    table={x.address-p:x for x in md.disasm(e.body(p,n),p)}
    require(sum(x.size for x in table.values())==n,'truncated code')
    return table


NORETURN={(5,0x63f0a50),(6,0x64df4c0)}


def cfg(e,p,ins,exclude_returns=True):
    edges=defaultdict(set)
    special=[]
    for k,i in ins.items():
        f=k+i.size
        if i.group(cs.CS_GRP_JUMP):
            if (i.mnemonic=='jmp' and bytes(i.bytes[:2])==b'\xff\x25' and
                    word_at(e,p,k+2)==0x64df4a0):
                continue  # verified indirect free tail
            require(i.operands[0].type==cs.CS_OP_IMM,'unresolved branch')
            x=i.operands[0].imm-p
            require(x in ins,'external jump')
            edges[k].add(x)
            if i.mnemonic=='jmp':continue
        if i.mnemonic in ('ud2','ret','int3'):continue
        if (exclude_returns and i.mnemonic=='call'and i.size>=5 and
                (i.size,word_at(e,p,f-4))in NORETURN):
            continue
        if f in ins:edges[k].add(f)
        if i.mnemonic=='call':
            for a,n,pad,action in e.frame(p)['sites'] or []:
                if a<=k and f<=a+n and pad:
                    require(pad in ins,'landing pad')
                    edges[k].add(pad)
                    special.append([k,pad,action])
    return edges,special


def reach(edges,start,stop=None):
    todo=[start]
    visited=set()
    while todo:
        p=todo.pop()
        if p in visited or p==stop:continue
        visited.add(p)
        todo.extend(edges[p])
    return visited


def check_paths(e,p,rows,endpoint,cut):
    ins=decode(e,p)
    edges,exc=cfg(e,p,ins)
    for k,op,args in rows:
        i=ins[k]
        require(i.mnemonic==op and (args is None or i.op_str==args),'instruction '+hex(p)+'+'+str(k))
    require(endpoint in reach(edges,0),'unreachable endpoint')
    for k in cut:
        require(endpoint not in reach(edges,0,k),'bypass +'+str(k))
    return dict(start=p,endpoint=endpoint,dominators=cut,landing_edges=exc,
                checked=[[k,ins[k].mnemonic,ins[k].op_str]for k,_,_ in rows])


def reject_writes(e,p,ins,lo,hi):
    # Explicit writes via RSP after memcpy and before the result drop. The
    # proof excludes arbitrary aliases and contract-violating callees.
    writes=[]
    edges,_=cfg(e,p,ins)
    for k in reach(edges,lo):
        if k==hi or hi not in reach(edges,k):continue
        i=ins[k]
        for arg in i.operands:
            if arg.type==cs.CS_OP_MEM and arg.access&cs.CS_AC_WRITE:
                require(arg.mem.base==cs.x86.X86_REG_RSP and not arg.mem.index,'other memory writes')
                offset=arg.mem.disp
                writes.append([k,offset,arg.size])
                require(offset+arg.size<=0x118 or offset>=0x130,'overwritten inline result')
    return sorted(writes)


def inline_path(e,primary,groups,memcpy):
    proofs=[]
    callback=primary['nodes']['right']
    entries=[
        (130,'mov','byte ptr [rsp + 0x68], 0'),(265,'lea',None),
        (272,'mov','qword ptr [rax + rsi], rbp'),(276,'lea','r13, [rsp + 0x10]'),
        (281,'mov','qword ptr [rax + rsi + 8], r13'),
        (549,'mov','rcx, r13'),(552,'xor','rcx, rdx'),(555,'mov','rsi, rax'),
        (558,'xor','rsi, rbp'),(561,'or','rsi, rcx'),(564,'je',hex(J+657)),
        (657,'lea','rdi, [rsp + 0xc0]'),(665,'lea','rsi, [rsp + 0x10]'),
        (670,'mov','edx, 0x90'),(675,'call',None),(825,'call',hex(primary['bridge'])),
        (832,'cmp','byte ptr [rsp + 0x118], 2'),(840,'jb',hex(J+913)),
        (1150,'jmp',hex(J+1242)),(1152,'jmp',hex(J+1242)),
        (1224,'lea','rdi, [rsp + 0x10]'),(1229,'call',None),(1234,'jmp',hex(J+1258)),
        (1242,'mov','rbx, rax'),(1245,'lea','rdi, [rsp + 0x118]'),(1253,'call',None),
        (1258,'mov','rdi, rbx'),(1261,'call',None)]
    require(word_at(e,J,268)==callback and word_at(e,J,677)==memcpy,'job and transfer')
    proof=check_paths(e,J,entries,1253,[130,265,272,276,281,549,552,555,558,561,564,
                                     657,665,670,675,1242,1245])
    r=decode(e,J)
    proof['stack_writes']=reject_writes(e,J,r,681,1253)
    require(r[265].op_str.startswith('rbp, [rip'),'callback register')
    links,exc=cfg(e,J,r)
    require(1253 not in reach(links,1229)and 1229 not in reach(links,1253),'distinct cleanup paths')
    proof['result_unwinds']=[z for z in exc if 1253 in reach(links,z[1])]
    require(proof['result_unwinds']==[[825,1150,0],[1008,1242,0],[1080,1152,0]],'unwind sources')
    proofs.append(proof)
    for group in groups:
        nodes=group['nodes']
        inline=nodes['inline']
        for key,f in [('injected',0),('local',16)]:
            p=nodes[key]
            rows=[(126,'mov','byte ptr [rsp + 0x68], 0'),(261,'lea',None),
                  (268,'mov','qword ptr [rax + rsi], r15'),(272,'lea','rbp, [rsp + 0x10]'),
                  (277,'mov','qword ptr [rax + rsi + 8], rbp'),
                  (613-f,'mov','rcx, rbp'),(616-f,'xor','rcx, rdx'),(619-f,'mov','rsi, rax'),
                  (622-f,'xor','rsi, r15'),(625-f,'or','rsi, rcx'),(628-f,'je',hex(p+714-f)),
                  (714-f,'lea','rbx, [rsp + 0xc0]'),(722-f,'lea','rsi, [rsp + 0x10]'),
                  (727-f,'mov','edx, 0x90'),(732-f,'mov','rdi, rbx'),(735-f,'call',None),
                  (741-f,'mov','rdi, rbx')]
            call=749 if not f else 730
            require(word_at(e,p,264)==nodes['right'] and word_at(e,p,737-f)==memcpy and
                    word_at(e,p,call+1)==inline,'related invocation')
            r=decode(e,p)
            require(r[261].op_str.startswith('r15, [rip'),'right register')
            proofs.append(check_paths(e,p,rows,call,[k for k,_,_ in rows]))
        rows=[(10,'mov','rbx, rdi'),(99,'call',hex(group['bridge'])),
              (106,'cmp','byte ptr [rbx + 0x58], 2'),(110,'jb',hex(inline+175)),
              (273,'mov','r15, rax'),(276,'add','rbx, 0x58'),(280,'mov','rdi, rbx')]
        proofs.append(check_paths(e,inline,rows,283,[10,273,276,280]))
    stages=decode(e,callback)
    for k,args in [(139,'r13b, 1'),(211,'byte ptr [rbx + 0x58], r13b'),
                   (421,'byte ptr [rbx + 0x58], r13b'),(525,'r13b, 2')]:
        require(stages[k].mnemonic=='mov' and stages[k].op_str==args,'worker result encoding')
    return proofs


def live_pair(e):
    """Check reaching RBP/R13 definitions and the original job's tag store."""
    ins=decode(e,J)
    edges,_=cfg(e,J,ins)
    writes=[]
    for k in sorted(reach(edges,135)):
        if k==675 or 675 not in reach(edges,k):continue
        i=ins[k]
        if k>=281:
            for r in i.regs_access()[1]:
                require(i.reg_name(r) not in (
                    'rbp','ebp','bp','bpl','r13','r13d','r13w','r13b'),
                    'callback pair clobber')
        for arg in i.operands:
            if arg.type!=cs.CS_OP_MEM or not (arg.access & cs.CS_AC_WRITE or i.mnemonic=='lock cmpxchg'):
                continue
            m=arg.mem
            if m.base==cs.x86.X86_REG_RSP:
                require(not m.index and (m.disp>=0x80 or m.disp+arg.size<=0x68),
                        'original result overwritten')
            else:
                # The queue buffer and registry atomics live outside this
                # frame under the typed Rust job ownership contract.
                require(k in (272,281,296,338),'unexpected alias')
            writes.append([k,i.mnemonic,i.op_str])
    return writes


def drop_paths(e,groups):
    out=[]
    for kind,records in groups.items():
        for d in records:
            p=d['pc']
            ins=decode(e,p)
            if kind=='stack':
                header=[(5,'cmp','qword ptr [rdi], 0'),(9,'je',hex(p+27)),
                        (11,'mov','qword ptr [rdi + 0x28], 8'),
                        (19,'mov','qword ptr [rdi + 0x30], 0')]
                k,b,dest,args=27,31,101,'byte ptr [rdi + 0x58], 2'
            else:
                header=[]
                k,b,dest,args=5,8,78,'byte ptr [rdi], 2'
            rows=header+[(k,'cmp',args),(b,'jb',hex(p+dest)),
                         (b+21,'call','rax'),(dest,'pop','rbx'),(dest+1,'pop','r14'),
                         (dest+3,'pop','r15'),(dest+5,'ret','')]
            checked=check_paths(e,p,rows,dest+5,[k,b])
            edges,_=cfg(e,p,ins)
            require(reach(edges,dest)=={dest,dest+1,dest+3,dest+5},'unexpected return path')
            require(b+21 in reach(edges,b+2),'nonempty drop')
            out.append(checked)
    return out

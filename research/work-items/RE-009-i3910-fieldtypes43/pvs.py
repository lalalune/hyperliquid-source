"""Independent same-type anchor in the sibling ParentVaultState checkpoint slot."""
import struct
from capture import need
from image import arg, rip
from writer import bind, UNSIGNED
from reader import count_string


def pvs_writer(v):
    for p,x,off in [(0x5480950,0x54811d4,0x4240),(0x5481900,0x5482184,0x4db0)]:
        v.check(p,x,'lea rdx, [r15 + '+hex(off)+']')
        v.edge(p,x+13,0x5673f30)
    bind(v,0x5673f30,0x5673f41,'pvs',0x5673f53)
    p = 0x5b065e0
    v.edge(0x5673f30,0x5673f6c,p,'jmp')
    v.check(p,0x5b065ee,'mov r15, rsi')
    v.check(p,0x5b0660c,'mov edx, 2')
    v.check(p,0x5b0663e,'mov edx, 2')
    v.edge(p,0x5b06611,0x57ce100)
    v.edge(p,0x5b06643,0x57ceba0)
    bind(v,p,0x5b0665a,'mptc',0x5b06669)
    bind(v,p,0x5b06696,'ptc',0x5b066a5)
    v.check(p,0x5b06674,'mov rdx, qword ptr [r15]')
    v.check(p,0x5b066b0,'mov rdx, qword ptr [r15 + 8]')
    v.edge(p,0x5b0667f,UNSIGNED)
    v.edge(p,0x5b066bc,UNSIGNED)


def pvs_reader(v):
    p = 0x2fd7260
    table = rip(v.at(p,0x2fd7444))
    need(v.table(table,28)[27]==0x2fd7e05,'Exchange pvs arm')
    v.check(p,0x2fd78b8,'movsxd rax, dword ptr [r15 + rax*4]')
    v.check(p,0x2fd78bc,'add rax, r15')
    v.check(p,0x2fd78bf,'jmp rax')
    v.edge(p,0x2fd7e0e,0x2fdfc88,'je')
    v.key(p,0x2fdfc88,'pvs')
    v.check(p,0x2fdfc97,'mov qword ptr [rsp + 0x2ef8], 3')
    v.edge(p,0x2fd7e21,0x31a1270)
    p = 0x31a1270
    count_string(v,p,0x31a2144,0x31a215c,'ParentVaultState',2)
    v.edge(p,0x31a149f,0x31a2351,'je')
    v.key(p,0x31a2354,'ptc')
    v.check(p,0x31a2360,'mov qword ptr [rsp + 0x48], 3')
    v.edge(p,0x31a1a2a,0x31a236b,'je')
    v.key(p,0x31a236e,'mptc')
    v.check(p,0x31a237a,'mov qword ptr [rsp + 0x48], 4')
    literal = v.key(0x3309630,0x3309fbd,'UsdcNtl')
    for addr,n,call in [(0x31a14b0,0x31a14a5,0x31a14b7),(0x31a1a3b,0x31a1a30,0x31a1a42),
                       (0x31a1aae,0x31a1ab8,0x31a1ac0),(0x31a1adf,0x31a1ae9,0x31a1af1)]:
        need(v.key(p,addr,'UsdcNtl')==literal,'same newtype as mbs')
        v.check(p,n,'mov ecx, 7')
        v.edge(p,call,0x2f59a60)
    for pc,t in [
            (0x31a14cd,'mov qword ptr [rsp + 0x98], rax'),
            (0x31a1a58,'mov qword ptr [rsp + 0xa0], rax'),
            (0x31a1fad,'mov r15, qword ptr [rsp + 0xa0]'),
            (0x31a20ae,'mov rax, qword ptr [rsp + 0x98]'),
            (0x31a20b6,'mov qword ptr [rsp + 0xb0], r15'),
            (0x31a20be,'mov qword ptr [rsp + 0xb8], rax'),
            (0x31a1ad6,'mov r13, qword ptr [rsp + 8]'),
            (0x31a1afe,'mov rax, qword ptr [rsp + 8]'),
            (0x31a1f22,'mov qword ptr [rsp + 0x28], r13'),
            (0x31a1f27,'mov qword ptr [rsp + 0x30], rax')]:
        v.check(p,pc,t)


def header(v,t,size,align,visit,new):
    pos = v.elf._offset('.data.rel.ro',t)
    need(struct.unpack_from('<QQQ',v.elf.data,pos)==(0,size,align),'table layout')
    need((v.ptr(t+24),v.ptr(t+32))==(visit,new),'method pair')


def anchor(v):
    # Only the two source captures and the unrelated pvs descriptor are needed.
    p = 0x269a1b0
    v.check(p,0x269a1c1,'mov r15, rsi')
    v.check(p,0x269a247,'lea rax, [r15 + 0x670]')
    v.check(p,0x269a24e,'mov qword ptr [rsp + 0x168], rax')
    v.check(p,0x269a445,'lea rax, [r15 + 0x4240]')
    v.check(p,0x269a44c,'mov qword ptr [rsp + 0x278], rax')
    v.check(p,0x269a7e7,'lea rdi, [rsp + 0x128]')
    v.edge(p,0x269a7f4,0x2b7f5b0)
    p = 0x2b7f5b0
    v.check(p,0x2b7f5b7,'mov qword ptr [rsp + 8], rdi')
    v.check(p,0x2b7f88a,'mov r9, qword ptr [rdi + 0x150]')
    v.check(p,0x2b7f891,'mov qword ptr [rsp + 0x1b8], r9')
    need(rip(v.at(p,0x2b7f899))==0x644b640,'pvs table')
    v.check(p,0x2b7f8a0,'mov qword ptr [rsp + 0x1c0], r9')
    for table in [0x644b640,0x64a84d0]:
        header(v,table,16,8,0x35c31a0,0x35c3150)
    header(v,0x6465368,8,8,0x46f5490,0x46f53f0)
    header(v,0x64828c8,8,8,0x14199b0,0x14196d0)
    header(v,0x6484b28,0,1,0x41d6980,0x41ad060)
    for p,t1,t2 in [(0x35c31a0,0x6465368,0x6465368),(0x46f5490,0x64828c8,0x6484b28)]:
        v.check(p,p+7,'mov qword ptr [rsp + 8], rdi')
        need(rip(v.at(p,p+12))==t1,'first child descriptor')
        v.check(p,p+19,'mov qword ptr [rsp + 0x10], rcx')
        v.check(p,p+24,'add rdi, 8')
        v.check(p,p+28,'mov qword ptr [rsp + 0x18], rdi')
        shift = 0 if t1==t2 else 7
        if shift:
            need(rip(v.at(p,p+33))==t2,'second child descriptor')
        v.check(p,p+33+shift,'mov qword ptr [rsp + 0x20], rcx')
        v.check(p,p+48+shift,'mov qword ptr [rsp + 0x30], 1')
        v.check(p,p+67+shift,'mov qword ptr [rsp + 0x40], 1')
        v.edge(p,p+84+shift,0x41ae280)
    return dict(capture=(0x278-0x128)//8,slot=(0x1b8-8)//16,
                parent='0x644b640',sibling='0x64a84d0',children=['0x6465368']*2,
                inner=['0x64828c8','0x6484b28'])


def siblings(v):
    """Primitive and guard controls in Exchange. Track table reuse in the straight-line stores."""
    from image import cs,dest,disp
    kinds = {
        'BucketGuard': (0x2f413a0,0x56781f0,0x644b370,16,0x46f4560,0x46f4510),
        'a boolean': (0x64e2590,0x56783a0,0x644b5c8,1,0x1419d40,0x14193f0),
        'usize': (0x64dfeb0,0x56736b0,0x644b5f0,8,0x14199b0,0x14196d0),
        'u64': (0x64e2580,0x56771f0,0x644b500,8,0x14199b0,0x14196d0),
        'f64': (0x64e2228,0x5678170,0x644b488,8,0x1419900,0x14196d0),
    }
    p = 0x2b7f5b0
    regs = {}
    launch = {}
    for pc,i in v.instructions(p).items():
        if pc>0x2b7fba9:
            break
        a,b = i.operands
        if i.mnemonic=='lea' and rip(i):
            regs[a.reg] = ('table',rip(i),pc)
        elif i.mnemonic=='mov' and a.type==cs.CS_OP_REG and b.type==cs.CS_OP_MEM:
            need(b.mem.base==cs.x86.X86_REG_RDI,'capture load')
            regs[a.reg] = ('capture',disp(i),pc)
        elif i.mnemonic=='mov' and a.type==cs.CS_OP_MEM:
            need(a.mem.base==cs.x86.X86_REG_RSP,'store')
            if b.type==cs.CS_OP_REG and b.reg in regs:
                launch[disp(i,0)] = regs[b.reg]+(pc,)
        elif pc!=p:
            raise ValueError(('launch flow',hex(pc)))
    v.edge(0x56771f0,0x5677222,0x57cf860)
    v.edge(0x56771f0,0x5677238,UNSIGNED)
    v.check(0x56771f0,0x5677214,'mov edx, 0x16')
    p = 0x46f4560
    v.check(p,0x46f458d,'mov r12, rdi')
    v.check(p,0x46f4590,'lea r14, [rdi + 8]')
    v.check(p,0x46f45b9,'mov rdi, r14')
    v.check(p,0x46f45c9,'mov rdi, r12')
    v.check(p,0x46f45de,'mov rdi, r12')
    v.edge(p,0x46f45bf,0x64df530)
    v.edge(p,0x46f45ff,0x64df5d0,'jmp')
    need((v.ptr(0x64df530),v.ptr(0x64df5d0))==(0x14199b0,0x141b3c0),'guard order')
    records = {}
    for j,key,kind,load,cap in [
        (4,'funding_distribute_guard','BucketGuard',0x5480e6d,0x269a2ec),
        (5,'funding_update_guard','BucketGuard',0x5480e8c,0x269a2fb),
        (14,'cancel_aggressive_orders_at_open_interest_cap_guard','BucketGuard',0x5480fdc,0x269a382),
        (12,'max_order_distance_from_anchor','f64',0x5480f7d,0x269a364),
        (17,'post_only_until_height','u64',0x548105d,0x269a3af),
        (23,'spot_disabled','a boolean',0x548112a,0x269a409),
        (24,'prune_agent_idx','usize',0x5481156,0x269a418),
        (25,'max_hlp_withdraw_fraction_per_day','f64',0x5481181,0x269a427),
        (38,'evm_enabled','a boolean',0x548136e,0x269a4ea),
        (46,'hip3_no_cross','a boolean',0x548148b,0x269a562),
        (50,'dex_abstraction_enabled','a boolean',0x548152c,0x269a59e),
        (55,'pmn','usize',0x54815d4,0x269a5e9)]:
        slot,helper,table,size,visit,new = kinds[kind]
        wr = 0x5480950
        body = list(v.following(wr,load,4 if j==4 else 5 if j==17 else 6))
        off = disp(body[0])
        need(body[0].operands[1].mem.base==cs.x86.X86_REG_R15,'sibling source')
        if kind=='BucketGuard':
            need(body[0].mnemonic=='lea','borrow guard')
        else:
            need(body[0].operands[1].size==size,'scalar source size')
        if j==4:
            bind(v,wr,0x5480e4f,key,0x5480e5e)
            v.edge(wr,body[-1].address,0x5617020)
        else:
            v.key(wr,body[1].address,key)
            if j!=17:
                need(arg(body[3])==len(key),'sibling length')
            v.edge(wr,body[-1].address,helper)
        rd = 0x2fd7260
        branch = 0x655820+4*j
        base = v.elf._offset('.rodata',branch)
        pc = 0x655820+struct.unpack_from('<i',v.elf.data,base)[0]
        _,dup = v.following(rd,pc,2)
        need(dup.mnemonic in ('je','jne'),'duplicate branch')
        v.key(rd,dest(dup),key)
        need(arg(list(v.following(rd,dest(dup),3))[2])==len(key),'duplicate size')
        if kind=='BucketGuard':
            code = list(v.following(rd,pc,7))
            v.key(rd,code[2].address,kind)
            need(arg(code[4])==len(kind),'guard length')
        for _ in range(40):
            i = v.at(rd,pc)
            if i.mnemonic=='call':
                break
            pc = dest(i) if i.mnemonic=='jmp' else pc+i.size
        v.edge(rd,pc,slot)
        v.check(0x269a1b0,cap,'lea rax, [r15 + '+hex(off)+']')
        pos = 8+16*j
        a,b = launch[pos], launch[pos+8]
        need((a[0],b[0],b[1])==('capture','table',table),'descriptor pairing')
        v.check(0x269a1b0,cap+7,'mov qword ptr [rsp + '+hex(0x128+a[1])+'], rax')
        header(v,table,size,min(8,size),visit,new)
        records[key] = dict(slot=j,kind=kind,offset=hex(off),capture=hex(cap),writer=hex(load),
                            decoder=hex(pc),pair=[hex(a[2]),hex(a[3]),hex(b[2]),hex(b[3])],
                            table=hex(table),visitor=hex(visit),constructor=hex(new))
    return records

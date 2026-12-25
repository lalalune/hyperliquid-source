"""Independent decoder arms and Serde diagnostic vtables."""
import capstone as cs
from capture import KEYS, digest, need
from image import arg, dest, disp, rip, text

ROOT = 0x3309630
# Payload readers on the ordinary branch. Duplicate field paths are recovered
# separately from the same jump table. Order is checked by the literal bytes.
PATTERN = [0x37ce740]*4 + [
    0x64dfeb0,0x64dfeb0,0x37ce740,0x469a340,0x2f76320,0x309de10,
    0x64e2228,0x64e2228,0x312a930,0x2f413a0,0x3294480,0x3294480,
    0x30db2f0,0x3294480,0x3294480,0x37ce740,0x2f59a60,0x30b5d10]


def shape(v,p):
    # Shape comparison only among the three existing decoder instances.
    code = bytearray(v.body[p])
    offsets = []
    for x,i in v.instructions(p).items():
        if rip(i):
            k, n = i.disp_offset, i.disp_size
        elif (i.group(cs.CS_GRP_CALL) or i.group(cs.CS_GRP_JUMP)) and (
                i.operands[0].type == cs.CS_OP_IMM and not p<=dest(i)<p+len(code)):
            k, n = i.imm_offset,i.imm_size
        else:
            continue
        need(n==4,'non-rel32 operand')
        offsets.append(x-p+k)
        code[offsets[-1]:offsets[-1]+4] = bytes(4)
    return digest(code),offsets


def arms(v,p):
    add = p-ROOT
    label = rip(v.at(p,0x3309929+add))
    v.check(p,0x3309930+add,'movsxd rax, dword ptr [rcx + rax*4]')
    v.check(p,0x3309934+add,'add rax, rcx')
    v.check(p,0x3309937+add,'jmp rax')
    table = v.table(label,23)
    need(len(set(table))==23,'duplicate selector')
    result = {}
    for j,key in enumerate(KEYS):
        pc = table[j]
        branch = next(i for i in v.following(p,pc,4) if i.mnemonic in ('je','jne'))
        duplicate = dest(branch)
        error = list(v.following(p,duplicate,14))
        need(arg(error[2]) == len(key) and error[2].op_str.startswith('qword ptr [rsp + 0x48],'),
             ('duplicate name length',key))
        v.key(p,duplicate,key)
        need(any(rip(i) and v.literal(rip(i),16)==b'\x11duplicate field' for i in error
                 if i.mnemonic=='lea' and i.op_str.startswith('rsi,')), 'duplicate error')
        at = branch.address+branch.size
        for _ in range(40):
            i = v.at(p,at)
            if i.mnemonic == 'call':
                break
            at = dest(i) if i.mnemonic=='jmp' else at+i.size
        need(i.mnemonic == 'call', 'payload reader')
        if p == ROOT or rip(i):
            v.edge(p,at,PATTERN[j])
        result[key] = dict(arm=hex(pc), duplicate=hex(duplicate), call=hex(at), decoder=hex(dest(i)))
    return dict(table=hex(label),fields=result)


def readers(v):
    # Locus map arm 8 selects blp, with a discriminant plus a 296-byte tail.
    p = 0x332c430
    need(rip(v.at(p,0x332c7d9))==0x73da1c, 'Locus dispatch')
    v.check(p,0x332c7e0,'movsxd rax, dword ptr [rcx + rax*4]')
    v.check(p,0x332c7e4,'add rax, rcx')
    v.check(p,0x332c7e7,'jmp rax')
    need(v.table(0x73da1c,17)[8] == 0x332d33a,'Locus arm')
    v.edge(p,0x332d342,0x33301e6,'jne')
    v.key(p,0x33301e6,'blp')
    v.check(p,0x33301f5,'mov qword ptr [rsp + 0x2f8], 3')
    v.check(p,0x332d348,'lea rdi, [rsp + 0xc70]')
    v.edge(p,0x332d355,ROOT)
    v.check(p,0x332d3aa,'cmp rbx, 2')
    v.check(p,0x332d3b4,'mov edx, 0x128')
    v.check(p,0x332d3c4,'lea rsi, [rsp + 0xc98]')
    v.edge(p,0x332d3cc,0x64df508)
    v.check(ROOT,0x330afee,'lea rsi, [rsp + 0x430]')
    v.check(ROOT,0x330aff6,'mov edx, 0x150')
    v.edge(ROOT,0x330affe,0x64df508)
    results = {}
    for p in (ROOT,0x1b1c130,0x495bae0):
        results[hex(p)] = arms(v,p)
        pair = shape(v,p)
        if p == ROOT:
            first = pair
        need(first == pair and len(pair[1]) == 270,'decoder copies')
        diffs = [n for n,(a,b) in enumerate(zip(v.body[ROOT],v.body[p])) if a!=b]
        results[hex(p)].update(raw_mismatch_vs_first=diffs, raw_equal=len(v.body[p])-len(diffs),
                               shape_equal=len(v.body[p]))
    return dict(roots=results,shape_sha256=first[0],normalized_rel32_offsets=first[1])


def diagnostics(v):
    classes = {}
    paths = [
        ('usize',0x64dfeb0,0x14b7aa0,0x14b7d69,None),
        ('u64',0x64e2580,0x348e980,0x348ec49,None),
        ('a nonzero u64',0x64e2588,0x33cb6f0,0x33cb9f9,None),
        ('a boolean',0x64e2590,0x3482410,0x382c310,(0x348246a,0x382c2f0)),
        ('f64',0x64e2228,0x3423120,0x37dd6f7,(0x3423394,0x37dd6e0)),
    ]
    v.edge(0x37ce740,0x37ce7c5,0x64e2590)
    for kind,slot,reader,pc,via in paths:
        need(v.ptr(slot) == reader,'decoder GOT')
        helper = reader
        if via:
            v.edge(reader,*via)
            helper = via[1]
        seq = list(v.following(helper,pc,12))
        desc = rip(seq[0])
        need(text(seq[1]) == 'mov qword ptr [rsp + 0x10], rax' and
             text(seq[6]) == 'lea rax, [rsp + 8]' and text(seq[7]) == 'mov qword ptr [rsp + 0x28], rax' and
             text(seq[9]) == 'mov qword ptr [rsp + 0x30], rax', 'error argument pair')
        dispatch = rip(seq[8])
        need([text(i) for i in v.instructions(dispatch).values()] ==
             ['mov rax, qword ptr [rdi]','mov rcx, qword ptr [rdi + 8]',
              'mov rcx, qword ptr [rcx + 0x18]','mov rdi, rax','jmp rcx'], 'error virtual call')
        need(b'expected' in v.literal(rip(seq[10]),28), 'expected context')
        formatter = v.ptr(desc+24)
        code = list(v.instructions(formatter).values())
        need(len(code)==6 and text(code[2])=='mov rax, qword ptr [rax + 0x18]' and
             text(code[4])=='mov edx, '+(hex(len(kind)) if len(kind)>9 else str(len(kind))) and
             text(code[5])=='jmp rax', 'formatter length and tail')
        literal = v.key(formatter,code[3].address,kind)
        classes[kind] = list(map(hex,[slot,reader,helper,pc,desc,dispatch,formatter,literal]))
    for field, pc, name, child in [('pmv',0x469a340,'ScaledVlm',0x469a340),
                                   ('pma',0x330a27d,'UsdcNtli',ROOT),
                                   ('mbs',0x3309fbd,'UsdcNtl',ROOT),
                                   ('bog',0x330a12d,'BucketGuard',ROOT)]:
        v.key(child,pc,name)
        nearby = [i for x,i in v.instructions(child).items() if pc-18<=x<=pc+7]
        need(any(i.op_str == 'ecx, '+(hex(len(name)) if len(name)>9 else str(len(name)))
                 and i.mnemonic=='mov' for i in nearby),'newtype name length')
    v.edge(0x469a340,0x469a34c,0x2f57500,'jmp')
    for root, pc, slot in [(0x2f57500,0x2f5761b,0x64e2580),
                           (0x2f413a0,0x2f41c97,0x64e2588),(0x2f413a0,0x2f41cd3,0x64e2580),
                           (0x3294480,0x3294be1,0x64dfeb0),(0x3294480,0x3294c32,0x64e2588),
                           (0x30db2f0,0x30dba42,0x64dfeb0),(0x309de10,0x309e705,0x64e2590),
                           (0x309de10,0x309e8c4,0x64e2580)]:
        v.edge(root,pc,slot)
    v.key(0x30db2f0,0x30db544,'Time')
    return classes


def count_string(v,p,pc,call,name,n):
    slot = rip(v.at(p,pc))
    ptr = v.ptr(slot)
    off = v.elf._offset('.data.rel.ro',slot+8)
    count = int.from_bytes(v.elf.data[off:off+8],'little')
    s = f'struct {name} with {n} elements'
    need(count==len(s) and v.literal(ptr,count)==s.encode(),'expected '+s)
    v.edge(p,call,0x2f7fe90)
    v.reads[pc] = dict(root=hex(p),slot=hex(slot),address=hex(ptr),value=s)


def names(v):
    for p,pc,call,name,n in [(ROOT,0x330cfda,0x330cff2,'BolePool',22),
                             (0x2f413a0,0x2f42423,0x2f4243b,'BucketGuard',2),
                             (0x3294480,0x3295363,0x329537b,'BucketLimits',2),
                             (0x309de10,0x309f322,0x309f335,'Reserves',3)]:
        count_string(v,p,pc,call,name,n)
    # The quantity types have custom expecting messages. Keep the format
    # argument hole, and check their signedness independently of the writer.
    cases = [('u64','NtlPriv',0x2f59a60,0x2f59bab,0x64e2638,0x34513c0,0x34516aa,
              0x41d8d80,0x41d8d9c,0x4229540,0x4229562,0x345164a,0x41fb020,0x41fb03a),
             ('i64','NtliPriv',0x2f76320,0x2f76468,0x64e26e8,0x34287c0,0x3428a21,
              0x41d7c50,0x41d7c6c,0x4229280,0x42292a2,0x3428a3c,0x41fcff0,0x41fd00a)]
    for number,name,p,pc,slot,to,err,helper,load,fmt,x,failure,handler,y in cases:
        v.edge(p,pc,slot)
        need(v.ptr(slot)==to,'numeric reader')
        v.edge(to,err,helper)
        v.edge(to,failure,handler)
        need(v.ptr(rip(v.at(helper,load))+24)==fmt,'number formatter')
        for root,addr,prefix,suffix in [(fmt,x,number,' for '+name),
                                        (handler,y,'invalid value ',' for '+name+' when visiting '+
                                         ('i64' if number=='u64' else 'u64'))]:
            raw = bytes([len(prefix)])+prefix.encode()+bytes([192,len(suffix)])+suffix.encode()+bytes(1)
            ptr = rip(v.at(root,addr))
            need(v.literal(ptr,len(raw))==raw,('signedness text',name))
            v.reads[addr] = dict(root=hex(root),address=hex(ptr),value=prefix+'{}'+suffix)
    for p,pc,slot,to,err,helper,load,fmt,label in [
            (0x30db2f0,0x30db396,0x64e3410,0x349e630,0x349e876,0x41d8470,0x41d848c,
             0x4229770,'struct BucketCounter'),
            (0x312a930,0x312a9e6,0x64e3bd0,0x33e5fa0,0x33e61f6,0x35d2e20,0x35d2e40,
             0x36cd350,'struct BackstopLiquidator')]:
        v.edge(p,pc,slot)
        need(v.ptr(slot)==to,'struct reader')
        v.edge(to,err,helper)
        need(v.ptr(rip(v.at(helper,load))+24)==fmt,'struct formatter')
        v.key(fmt,fmt+11,label)
        need(arg(v.at(fmt,fmt+18))==len(label),'struct length')
    # b.e is a nullable tagged float. Its reader has a separate value check.
    v.edge(0x312a930,0x312aac9,0x4514e70)
    v.edge(0x4514e70,0x4514e70,0x2f404c0,'jmp')
    p = 0x2f404c0
    v.check(p,0x2f40546,'cmp al, 0xc0')
    v.check(p,0x2f4054a,'mov qword ptr [rbx + 8], 0')
    v.edge(p,0x2f4055d,0x46f3cb0)
    v.check(p,0x2f4056e,'mov qword ptr [rbx + 8], 1')
    v.check(p,0x2f40576,'movsd qword ptr [rbx + 0x10], xmm0')
    p = 0x46f3cb0
    v.edge(p,0x46f3d39,0x64e2228)
    v.edge(p,0x46f3d9f,0x46f3dd9,'je')
    v.key(p,0x46f3dd9,'invalid Duration')
    v.check(p,0x46f3de0,'mov edx, 0x10')
    v.edge(p,0x46f3de8,0x30466c0)


def success(v,arms,offsets):
    # Success packing in the reader. The two forms have distinct inputs and
    # agree from the first BucketGuard word through the final bool.
    p = ROOT
    writes = {}
    for form,lo,hi in [('map',0x330bb7d,0x330bd07),('seq',0x330d118,0x330d2b1)]:
        stores = {}
        for pc,i in v.instructions(p).items():
            if not lo<=pc<=hi or not i.mnemonic.startswith('mov'):
                continue
            m = i.operands[0]
            if m.type==cs.CS_OP_MEM and m.mem.base==cs.x86.X86_REG_RSP:
                offset = disp(i,0)-0x430
                need(offset not in stores,'duplicate output')
                stores[offset] = [hex(pc),m.size,i.mnemonic,i.reg_name(i.operands[1].reg)]
        need(sorted(byte for a,(_,w,_,_) in stores.items() for byte in range(a,a+w))==
             list(range(0xa8,0x14e)), 'gap in stores')
        for key,off in offsets.items():
            if off<0xa8:
                continue
            need(stores[off][1:3] == ([8,'movsd'] if key in ('p','n') else
                                    [1,'mov'] if off>=0x148 else [8,'mov']), 'wire width '+key)
        writes[form] = {hex(off):info for off,info in stores.items()}
    traces = [
        ('dp',0x10,0x330bcaa,0x330bcaf,'al'),
        ('du',0x2e0,0x330bcb8,0x330bcc0,'al'),
        ('o',0x2d8,0x330bcc9,0x330bcd1,'al'),
        ('os',0x350,0x330bcda,0x330bce2,'al'),
        ('e',0x348,0x330bceb,0x330bcf3,'al'),
        ('bwo',0x340,0x330bcf5,0x330bcfd,'cl')]
    for k,local,read,mask,reg in traces:
        pc = int(arms[k]['call'],16)
        v.edge(p,pc,0x37ce740)
        group = list(v.following(p,pc,6))
        var = 'byte ptr [rsp + '+hex(local)+']'
        v.check(p,group[2].address,'movzx eax, byte ptr [rsp + 0x111]')
        v.check(p,group[3].address,'mov '+var+', al')
        v.check(p,group[4].address,'cmp bpl, 9')
        v.edge(p,group[5].address,0x330a8f0,'je')
        v.check(p,read,'movzx '+('eax' if reg=='al' else 'ecx')+', '+var)
        v.check(p,mask,'and '+reg+', 1')
        need(writes['map'][hex(offsets[k])][3]==reg,'bool register')
    for x,line in [
        (0x330a821,'mov qword ptr [rsp + 0x3e8], r12'),
        (0x330a880,'mov qword ptr [rsp + 0x3f0], r12'),
        (0x330a8fc,'test byte ptr [rsp + 0x3a0], 1'),
        (0x330a913,'test byte ptr [rsp + 0x38], 1'),
        (0x330a904,'mov r12d, 0xa'),(0x330a90a,'cmovne r12, qword ptr [rsp + 0x3e8]'),
        (0x330a918,'mov r13d, 0x186a0'),(0x330a91e,'cmovne r13, qword ptr [rsp + 0x3f0]'),
        (0x330bc4e,'mov qword ptr [rsp + 0x540], r12'),
        (0x330bc56,'mov qword ptr [rsp + 0x548], r13'),
        (0x3309ee8,'mov qword ptr [rsp + 0x380], rax'),
        (0x330a2a3,'mov qword ptr [rsp + 0x378], rax'),
        (0x330bc5e,'mov rax, qword ptr [rsp + 0x380]'),
        (0x330bc6e,'mov rax, qword ptr [rsp + 0x378]'),
        (0x330a8da,'movsd qword ptr [rsp + 0x428], xmm0'),
        (0x330a7c1,'movsd qword ptr [rsp + 0x418], xmm0'),
        (0x330bc7e,'movsd xmm0, qword ptr [rsp + 0x428]'),
        (0x330bc90,'movsd xmm0, qword ptr [rsp + 0x418]'),
        (0x3309fe3,'mov qword ptr [rsp + 0x420], rax'),
        (0x330b85a,'mov rsi, qword ptr [rsp + 0x420]'),
        (0x330bca2,'mov qword ptr [rsp + 0x570], rsi'),
        (0x330a153,'mov qword ptr [rsp + 0x2e8], rax'),
        (0x330a163,'mov qword ptr [rsp + 0x400], rax'),
        (0x330b6a5,'cmp qword ptr [rsp + 0x2e8], 0'),
        (0x330b6d6,'mov eax, 0xbb8'),
        (0x330b6db,'mov qword ptr [rsp + 0x2e8], rax'),
        (0x330bb7d,'mov rax, qword ptr [rsp + 0x2e8]'),
        (0x330bb8d,'mov rax, qword ptr [rsp + 0x400]')]:
        v.check(p,x,line)
    for x,key in [(0x330b2af,'p'),(0x330b337,'n'),(0x330b7d2,'mbs')]:
        v.key(p,x,key)
        block = list(v.following(p,x,12))
        need(arg(block[2])==len(key) and
             any(i.mnemonic=='lea' and i.op_str.startswith('rsi,') and rip(i) and v.literal(rip(i),14)==b'\x0fmissing field'
                 for i in block), 'missing '+key)
    g = 0x2f413a0
    v.check(g,0x2f41ca1,'mov r12, qword ptr [rsp + 8]')
    v.check(g,0x2f41cea,'mov qword ptr [rsp + 0xc8], rsi')
    v.check(g,0x2f421fb,'mov rax, qword ptr [rsp + 0xc8]')
    v.check(g,0x2f424c8,'test r12, r12')
    v.edge(g,0x2f424cb,0x2f42871,'je')
    v.key(g,0x2f42877,'bucket_millis')
    v.check(g,0x2f424d1,'mov qword ptr [rsp + 0xd8], r12')
    v.check(g,0x2f424d9,'mov qword ptr [rsp + 0xe0], rax')
    return writes

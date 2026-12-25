"""Check source offsets and MessagePack classes independently of any BolePool visitor."""
from capture import KEYS, need
from image import arg, cs, dest, disp, rip, text

EMIT = 0x57cf860
ROOT = 0x5674790
UNSIGNED = 0x57d00b0


def bind(v,p,pc,name,call):
    v.key(p,pc,name)
    span = [i for x,i in v.instructions(p).items() if pc<x<call]
    need(any(i.mnemonic=='mov' and i.op_str.startswith('edx,') and arg(i)==len(name)
             for i in span),'key length '+name)
    v.edge(p,call,EMIT)


def fields(v):
    for p,pc in [(0x5480950,0x5480c3b),(0x5481900,0x5481beb)]:
        v.check(p,p+14,'mov r15, rsi')
        v.check(p,pc,'lea rdx, [r15 + 0x670]')
        v.edge(p,pc+13,ROOT)
    p = ROOT
    v.check(p,0x567479e,'mov r12, rdx')
    v.check(p,0x567485d,'mov qword ptr [rsp + 0x20], r12')
    v.check(p,0x5674972,'mov r13, qword ptr [rsp + 0x20]')
    bind(v,p,0x56747ad,'blp',0x56747bc)
    for x,f in [(0x56747da,0x57ce100),(0x567481a,0x57ceba0)]:
        v.check(p,x,'mov edx, 0x16')
        v.edge(p,x+5,f)
    # Every named field either writes its key inline, passes str to a wrapper,
    # or has a wrapper with the name baked in.
    simple = [0x57d0b20]*3 + [0x52eff10,UNSIGNED]
    via = [0x56736b0,0x56783a0,0x5679530,0x5678310,0x5678e40,
           0x5678170,0x5678170,0x5678fb0,0x56781f0,0x56737a0,0x56737a0,
           0x5677190,0x56737a0,0x56737a0,0x56783a0,0x5673c40,0x5677e30]
    names = dict(pmv=(0x567954e,0x5679566),r=(0x5678e51,0x5678e63),
                 b=(0x5678fc1,0x5678fd3),uobc=(0x56771a1,0x56771b3),u=(0x5677e4e,0x5677e66))
    table = {}
    group = []
    for pc,i in v.instructions(p).items():
        if not 0x567482f<=pc<=0x5674cc6:
            continue
        group.append(i)
        if i.mnemonic!='call' or dest(i)==EMIT:
            continue
        j = len(table)
        key = KEYS[j]
        helper = (simple+via)[j]
        v.edge(p,pc,helper)
        if key in names:
            name,emit = names[key]
            bind(v,helper,name,key,emit)
        else:
            name, = [i.address for i in group if i.mnemonic=='lea' and rip(i)]
            if j<len(simple):
                emit, = [k.address for k in group if k.mnemonic=='call' and dest(k)==EMIT]
                bind(v,p,name,key,emit)
            else:
                v.key(p,name,key)
                need(any(k.mnemonic=='mov' and k.op_str=='ecx, '+str(len(key)) for k in group),
                     'str length '+key)
                emit, = [x for x,k in v.instructions(helper).items()
                         if k.mnemonic=='call' and dest(k)==EMIT]
                shift = 6 if helper == 0x5678170 else 0
                if shift:
                    v.check(helper,emit-6,'movsd qword ptr [rsp + 8], xmm0')
                    v.check(helper,emit+5,'movsd xmm0, qword ptr [rsp + 8]')
                v.check(helper,emit-6-shift,'mov rsi, rdx')
                v.check(helper,emit-3-shift,'mov rdx, rcx')
                v.edge(helper,emit,EMIT)
        if key=='b':
            v.check(p,0x5674b33,'mov rdx, r13')
            source = v.at(p,0x5674b33)
            offset = 0
        elif key=='u':
            v.check(p,0x5674cb2,'mov rdx, qword ptr [rsp + 0x20]')
            source = v.at(p,0x5674cb7)
            need(source.mnemonic=='add' and source.op_str.startswith('rdx,'),'u operand')
            offset = arg(source)
        else:
            reg = 'r12' if j==0 else 'rax' if j in (1,2) or j>=14 else 'r13'
            k, = [n for n,c in enumerate(group) if len(c.operands)==2 and
                  c.operands[1].type==cs.CS_OP_MEM and c.reg_name(c.operands[1].mem.base)==reg
                  and not c.operands[1].mem.index and disp(c)>=0x58]
            source = group[k]
            if reg=='rax':
                need(text(group[k-1])=='mov rax, qword ptr [rsp + 0x20]','source reload')
            offset = disp(source)
        table[key] = dict(offset=hex(offset),source=hex(source.address),load=text(source),
                          name=hex(name),emit=hex(emit),call=hex(pc),writer=hex(helper))
        group = []
    need(list(table)==KEYS,'field order')
    return table


def classes(v):
    for p,pc,r in [(ROOT,x,'r14b') for x in [0x5674877,0x56748e5,0x567494f]]+[
            (0x52eff10,0x52eff3a,'dl'),(0x56783a0,0x56783ea,'bpl')]:
        a,b,c = v.following(p,pc,3)
        need(text(a)=='or '+r+', 0xc2' and text(b)=='movzx edi, '+r,'boolean low byte')
        v.edge(p,c.address,0x57d0b20)
    v.check(ROOT,0x5674a40,'mov r8d, dword ptr [r13 + 0x14c]')
    v.check(0x56783a0,0x56783ae,'mov ebp, r8d')
    v.check(0x57d0b20,0x57d0b20,'mov eax, edi')
    v.check(0x57d0b20,0x57d0b25,'lea edx, [rcx - 0xc0]')
    v.check(0x57d0b20,0x57d0b2b,'cmp edx, 0x20')
    v.check(0x57d0b20,0x57d0b30,'ret')
    for p,pc in [(0x56736b0,0x56736f3),(0x5679530,0x567957f),(0x5673c40,0x5673c83)]:
        v.edge(p,pc,UNSIGNED)
    v.edge(UNSIGNED,0x57d0184,0x57d08e0)
    v.check(0x57d08e0,0x57d090b,'mov byte ptr [rcx + rax], 0xcf')
    v.edge(0x5678310,0x5678353,0x4e386d0)
    v.check(0x4e386d0,0x4e386e0,'cmp rdx, -0x21')
    v.check(0x4e386d0,0x4e38914,'mov byte ptr [rax + rsi], 0xd3')
    v.edge(0x5678170,0x56781b2,0x4e380c0)
    v.check(0x4e380c0,0x4e380e9,'mov byte ptr [rax + rsi], 0xcb')
    v.check(0x4e380c0,0x4e38182,'movq rax, xmm0')
    v.check(0x4e380c0,0x4e38187,'bswap rax')
    v.check(0x4e380c0,0x4e3818e,'mov qword ptr [rcx + rsi], rax')


def nested(v):
    for p,x,to in [(0x5678e40,0x5678e7c,0x5a0a380),(0x5678fb0,0x5678fec,0x537f140),
                   (0x56781f0,0x5678226,0x5617020),(0x56737a0,0x56737d6,0x5184630),
                   (0x5677190,0x56771cc,0x5184a30)]:
        v.edge(p,x,to,'jmp')
    p = 0x5617020
    bind(v,p,0x561709a,'last_bucket',0x56170a9)
    bind(v,p,0x56170d3,'bucket_millis',0x56170e2)
    v.check(p,0x561708f,'mov r12, qword ptr [r15 + 8]')
    v.check(p,0x56170ba,'mov rdx, r12')
    v.check(p,0x56170ed,'mov rdx, qword ptr [r15]')
    v.edge(p,0x56170bd,UNSIGNED)
    v.edge(p,0x56170f6,UNSIGNED)
    p = 0x5184630
    bind(v,p,0x51846b2,'n',0x51846c1)
    bind(v,p,0x51846eb,'m',0x51846fa)
    v.check(p,0x5184650,'mov r12, qword ptr [rsi + 8]')
    v.check(p,0x51846a6,'test r12, r12')
    v.edge(p,0x51846a9,0x51846e4,'je')
    v.check(p,0x5184705,'mov rdx, qword ptr [r15]')
    v.edge(p,0x51846d5,UNSIGNED)
    v.edge(p,0x518470e,UNSIGNED)
    p = 0x5184a30
    bind(v,p,0x5184acd,'n',0x5184adc)
    bind(v,p,0x5184b18,'t',0x5184b27)
    v.check(p,0x5184a51,'mov r12, qword ptr [rsi]')
    v.check(p,0x5184a54,'mov eax, 0xf6401a')
    v.check(p,0x5184a59,'xor eax, dword ptr [rsi + 8]')
    v.check(p,0x5184a5c,'or eax, dword ptr [rsi + 0xc]')
    v.check(p,0x5184a64,'mov ebp, dword ptr [rsi + 0x10]')
    v.edge(p,0x5184af6,UNSIGNED)
    v.edge(p,0x5184b52,0x5307510)
    p = 0x537f140
    bind(v,p,0x537f1c3,'e',0x537f1d2)
    bind(v,p,0x537f1fd,'er',0x537f20c)
    v.check(p,0x537f161,'mov rbp, qword ptr [rsi]')
    v.check(p,0x537f1b7,'test rbp, rbp')
    v.edge(p,0x537f1ba,0x537f1f1,'je')
    v.check(p,0x537f1dd,'movsd xmm0, qword ptr [r14 + 8]')
    v.edge(p,0x537f1e6,0x4e380c0)
    v.check(p,0x537f217,'add r14, 0x10')
    v.edge(p,0x537f224,0x52a53b0)
    p = 0x5a0a380
    bind(v,p,0x5a0a409,'u',0x5a0a418)
    bind(v,p,0x5a0a470,'p',0x5a0a47f)
    bind(v,p,0x5a0a4ad,'t',0x5a0a4bc)
    v.check(p,0x5a0a3a1,'movzx ebp, byte ptr [rsi + 0x28]')
    v.check(p,0x5a0a48a,'mov rdx, qword ptr [r15 + 0x20]')
    v.check(p,0x5a0a4c7,'mov rax, qword ptr [r15]')
    v.edge(p,0x5a0a444,0x57d0b20)
    v.edge(p,0x5a0a496,UNSIGNED)
    v.edge(p,0x5a0a5bc,0x5283960)

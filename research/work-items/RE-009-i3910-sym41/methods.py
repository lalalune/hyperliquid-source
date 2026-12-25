"""Recover shared formatting and error paths from external code, data and real method tables."""
from outside import *
from cohort import LARGE,TABLE
from capture import mask,cfi
from ingress import disasm
from io import BytesIO
from elftools.dwarf.callframe import CallFrameInfo
from elftools.dwarf.structs import DWARFStructs


def frame_reader(raw,address):
    stack=CallFrameInfo(BytesIO(raw),len(raw),address,DWARFStructs(True,32,8),for_eh_frame=True)
    def read(q,addr,size):
        f=stack._parse_entry_at(addr-address)
        check(f['initial_location']==q and f['address_range']==size,'CFI range')
        return cfi(f)
    return read


def project(code,p,fields,refs):
    buf=bytearray(code)
    check(len(fields)==len(refs) and mask(code,fields)==code,'relocation holes')
    for k,q in zip(fields,refs):
        buf[k:k+4]=pack('<i',q-(p+k+4))
    return bytes(buf)


def sequence(s,p,disp,role,obj):
    code=bytes.fromhex(obj['child_source']['code'])
    check(project(code,p,LARGE,disp)==s.body(p),'compiler body and five independent bindings')
    rows=disasm(s,p)
    check(not any('rsi'in {i.reg_name(r)for r in i.regs_access()[0]}for i in rows),
          'input sequence address never read by visitor')
    check([(i.address-p,i.mnemonic)for i in rows if i.group(cs.CS_GRP_CALL) or
           i.group(cs.CS_GRP_JUMP) or i.group(cs.CS_GRP_RET)]==[(95,'call'),(115,'ret')],'single call')
    return dict(p=p,role=role,sha256=sha(s.body(p)),relocations=disp,call_return=p+100,
                instructions=[[i.address-p,i.mnemonic,i.op_str]for i in rows])


def instructions(s,q,expected):
    rows={i.address-q:(i.mnemonic,i.op_str)for i in disasm(s,q)}
    for k,v in expected.items():
        check(rows[k]==v,hex(q)+' +'+str(k)+' '+str(v))
    return sha(s.body(q))


def render(s,addr,args):
    # Only plain short ASCII runs and the default 0xc0 formatter occur in
    # these templates. Reject any unhandled encoding or surplus argument.
    out=[]
    index=0
    p=addr
    while p-addr<96:
        code=s.get('.rodata',p,1)[0]
        p+=1
        if code==0:
            check(index==len(args),'argument count')
            return ''.join(out),s.get('.rodata',addr,p-addr).hex()
        if code==0xc0:
            check(index<len(args),'missing argument')
            out.append(args[index])
            index+=1
        else:
            check(0<code<128,'unsupported template')
            out.append(s.get('.rodata',p,code).decode('ascii'))
            p+=code
    raise ValueError('unterminated template')


def decimal(s,q,n):
    instructions(s,q,{9:('mov','r8, qword ptr [rdi]'),27:('cmp','r8, 0x3e8'),
                      147:('cmp','rdx, 9'),161:('imul','ecx, ecx, 0x147b'),
                      167:('shr','ecx, 0x11'),170:('imul','r9d, ecx, 0x64'),
                      180:('movzx','edx, word ptr [rdi + rdx*2]'),
                      209:('movzx','ecx, byte ptr [rdi + rdx*2 + 1]')})
    check(10<=n<1000,'short decimal path')
    table=s.refs(q)[20]
    hundred=((n>>2)*0x147b)>>17
    rem=n-100*hundred
    check(0<=hundred<=9 and 0<=rem<=99,'decimal bounds')
    leading=s.get('.rodata',table+2*hundred+1,1)if hundred else b''
    result=(leading+s.get('.rodata',table+2*rem,2)).decode('ascii')
    check(result==str(n),'digits')
    return result,table


def shared(s,typed,common):
    unexpected_slot,bridge,pattern,constructor=common
    unexpected=s.dyn[unexpected_slot]
    sig=instructions(s,unexpected,{
        4:('movzx','eax, byte ptr [rdi]'),14:('movsxd','rax, dword ptr [rcx + rax*4]'),
        18:('add','rax, rcx'),21:('jmp','rax'),647:('mov','rdi, qword ptr [rsi]'),
        654:('mov','rax, qword ptr [rax + 0x18]'),665:('mov','edx, 8'),674:('jmp','rax')})
    table=s.refs(unexpected)[10]
    case=table+i32(s.get('.rodata',table+4*10,4))
    literal=s.refs(unexpected)[661]
    check(case==unexpected+647 and s.get('.rodata',literal,8)==b'sequence','Unexpected::Seq')
    thunk=instructions(s,bridge,{0:('mov','rax, qword ptr [rdi]'),3:('mov','rcx, qword ptr [rdi + 8]'),
                      7:('mov','rcx, qword ptr [rcx + 0x18]'),11:('mov','rdi, rax'),14:('jmp','rcx')})
    obj,=typed['custom']
    check(mask(s.body(constructor),obj['fields'])==bytes.fromhex(obj['code']) and
          set(s.refs(constructor))==set(map(int,obj['fields'])),'typed Error::custom')
    ctor=instructions(s,constructor,{11:('mov','r14, rdx'),14:('mov','rbx, rdi'),
                     17:('test','r14b, 1'),21:('jne',hex(constructor+37)),
                     23:('mov','rdi, rsp'),26:('mov','rdx, r14'),35:('jmp',hex(constructor+99)),
                     104:('mov','qword ptr [rbx + 0x18], rax'),112:('mov','qword ptr [rbx + 8], rax'),
                     121:('mov','qword ptr [rbx + 0x10], rax'),125:('mov','byte ptr [rbx], 6')})
    alloc=s.dyn[s.refs(constructor)[31]]
    check('format12format_inner' in obj['fields']['31'][2],'alloc path')
    alloc_hash=instructions(s,alloc,{280:('mov','rdx, r15'),283:('mov','rcx, r14'),
                         292:('test','al, al'),294:('jne',hex(alloc+327)),376:('mov','rbx, rax'),
                         379:('mov','rsi, qword ptr [rbp - 0x40]'),386:('je',hex(alloc+400)),
                         400:('mov','rdi, rbx')})
    writer=s.refs(alloc)[272]
    write_str=s.dyn[writer+24]
    append=instructions(s,write_str,{20:('mov','r15, qword ptr [rdi + 0x10]'),27:('cmp','rdx, rax'),
                         30:('ja',hex(write_str+71)),53:('add','r15, rbx'),
                         56:('mov','qword ptr [r14 + 0x10], r15'),60:('xor','eax, eax')})
    check(s.imports[s.refs(write_str)[49]]=='memcpy','writer copies payload')
    fmt_slot=s.refs(alloc)[288]
    fmt=s.dyn[fmt_slot]
    fmt_hash=instructions(s,fmt,{26:('test','bl, 1'),52:('mov','rcx, qword ptr [rsi + 0x18]'),
                         117:('call','qword ptr [rbp - 0x58]'),148:('cmp','r15d, 0xc0'),
                         164:('shl','rax, 4'),350:('mov','rdi, qword ptr [rbx + rax]'),
                         358:('call','qword ptr [rbx + rax + 8]'),366:('inc','r15')})
    methods={}
    for p,role in FAMILY.items():
        table=operands(s.md,s.c[p]['raw'],p)[TABLE[p]]
        check(s.get('.data.rel.ro',table,24)==pack('<QQQ',0,0,1) and
              not any(table+k in s.dyn for k in (0,8,16)),'ZST Expected header')
        method=s.dyn[table+24]
        edges=s.refs(method)
        if p==BINARY:
            check(s.sizes[method]==58,'binary method')
            width=unpack_from('<Q',s.get('.rodata',edges[14],8))[0]
            delta=0
        else:
            check(s.sizes[method]==62,'hex method')
            instructions(s,method,{11:('mov','qword ptr [rsp], 0x20')})
            width=i32(s.body(method),15)
            delta=4
        check(width==(256 if p==BINARY else 32) and edges[49+delta]==fmt_slot,'width and writer')
        number=s.dyn[edges[26+delta]]
        digits,digit_table=decimal(s,number,width)
        expected,template=render(s,edges[38+delta],[digits])
        message,outer=render(s,pattern,['sequence',expected])
        check(message=='invalid type: sequence, expected '+('256 bits of binary data in big endian order'
              if p==BINARY else 'a 32 byte hex string'),'diagnostic')
        methods[role]=dict(table=table,expected=method,code=sha(s.body(method)),number=number,
                           digit_table=digit_table,format=template,outer=outer,message=message)
    check(len({r['number'] for r in methods.values()})==1,'shared decimal formatter')
    return dict(unexpected=[unexpected,sig],tag=10,case=case,sequence=literal,bridge=[bridge,thunk],
                constructor=[constructor,ctor],format_inner=[alloc,alloc_hash],formatter=[fmt,fmt_hash],
                writer=writer,write_str=[write_str,append],methods=methods)

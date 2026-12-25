"""Check the forced Once control flow and the typed caller's cleanup continuation."""
import json

import capstone as cs
from image import ONCE, require, single
from unwind_compare_115 import parse_lsda


def text(i):
    return (i.mnemonic+' '+i.op_str).rstrip()


def ops(md,b):
    ins = {i.address:i for i in md.disasm(b,0)}
    require(sum(i.size for i in ins.values())==len(b),'complete instruction stream')
    return ins


def expect(d,tests):
    for pc,value in tests.items():
        require(text(d[pc])==value,'instruction '+hex(pc))


def reachable(d,sites):
    # The entry force flag is 1. Conditional edges below overapproximate
    # possible schedules. Include the LSDA successor of the callback.
    begin,size,handler,action = single((tuple(r) for r in sites if r[2]),'single cleanup')
    require(begin<=0xf4 and begin+size==0xf7 and handler==0x1ec and not action,'Once invoke')
    graph = {}
    work = [0]
    while work:
        pc = work.pop()
        if pc in graph:
            continue
        i = d[pc]
        successors = [pc+i.size]
        if pc==0x217 or i.mnemonic=='ret':
            successors = []
        elif pc==0xf4:
            successors.append(handler)
        elif i.mnemonic=='jmp':
            successors = [i.operands[0].imm]
        elif i.mnemonic.startswith('j') and pc!=0x24:
            successors.append(i.operands[0].imm)
        graph[pc] = successors
        work.extend(successors)
    require(set(d)-set(graph)=={k for k in d if 0x129<=k<0x1ec or k==0x3a},
            'ordinary branch excluded')
    return graph


def uses(i,registers):
    return [{i.reg_name(r) for r in group}&registers for group in i.regs_access()]


def identity(d,graph,callback):
    # Every incoming address difference is in RCX, the wrapper return PC,
    # or the memory reached through the table. Trace the saved pointer.
    rc = {'rcx','ecx','cx','ch','cl'}
    ra = {'rax','eax','ax','ah','al'}
    pc = 0
    while pc!=0x4d:
        read,write = uses(d[pc],rc)
        require((not read or pc==0x11) and not write,'vtable register before kill')
        pc, = graph[pc]
    require(text(d[pc])=='mov ecx, eax','kill initial table register')
    # Stack layout after five nonvolatile pushes, with RBP set before the
    # pushes. A single direct save and reload touch [RBP-80,RBP-72).
    require([text(d[k]) for k in (4,6,8,10,12,13)]==
            ['push r15','push r14','push r13','push r12','push rbx','sub rsp, 0x38'],
            'stack layout')
    touches = []
    for k in sorted(graph):
        i = d[k]
        for operand in i.operands:
            if operand.type!=cs.CS_OP_MEM or operand.mem.base not in (cs.x86.X86_REG_RSP,cs.x86.X86_REG_RBP):
                continue
            require(not operand.mem.index,'indexed stack access')
            m = operand.mem.disp - (96 if operand.mem.base==cs.x86.X86_REG_RSP else 0)
            if m < -72 and m+operand.size > -80:
                touches.append(k)
            require(m+operand.size<=0,'no direct use of return address')
    require(touches==[0x11,0xf0],'saved table use')
    expect(d,{0x11:'mov qword ptr [rbp - 0x50], rcx',0x15:'mov qword ptr [rbp - 0x48], rdx',
              0xec:'mov rdi, qword ptr [rbp - 0x48]',0xf0:'mov rax, qword ptr [rbp - 0x50]',
              0xf4:'call qword ptr [rax + 0x20]'})
    require(graph[0xf0]==[0xf4] and graph[0xf4]==[0xf7,0x1ec],'only method dispatch')
    require(all(not uses(callback[k],ra)[0] for k in (0,3,6))
            and 'rax' in uses(callback[6],ra)[1],'callback overwrites vtable before use')
    require(not any(uses(i,{'rsi','esi','si','sil'})[0] for i in callback.values()),
            'no OnceState read')
    return dict(save=17,first_kill=77,spill=-80,reload=240,dispatch=244,method_kill=6,
                unwind=492,return_offset=68)


def state_graph(d):
    # A finite abstraction of the forced state-word protocol, conditional on
    # the branches and constants checked against the actual instructions.
    expect(d,{0x1c:'mov eax, dword ptr [rdi]',0x22:'test esi, esi',0x24:'je 0x129',0x38:'jmp 0x4d',
        0x40:'or edx, 1',0x43:'lock cmpxchg dword ptr [rbx], edx',0x47:'je 0xd8',
        0x4d:'mov ecx, eax',0x4f:'and ecx, 3',0x52:'mov edx, eax',0x54:'and edx, 4',
        0x57:'lea esi, [rcx - 2]',0x5a:'cmp esi, 2',0x5d:'jb 0x40',0x5f:'cmp ecx, 1',
        0x62:'jne 0x11a',0x68:'mov r12d, eax',0x6b:'test edx, edx',0x6d:'jne 0x7f',
        0x6f:'or r12d, 4',0x73:'mov eax, 1',0x78:'lock cmpxchg dword ptr [rbx], r12d',
        0x7d:'jne 0x4d',0x7f:'mov qword ptr [rbp - 0x40], 0',0x90:'mov eax, dword ptr [rbx]',
        0x92:'cmp eax, r12d',0x95:'jne 0xd1',0x97:'cmp byte ptr [rbp - 0x40], 0',
        0x9b:'mov r8d, 0',0xa1:'cmovne r8, r13',0xa5:'mov dword ptr [rsp], 0xffffffff',
        0xac:'mov edi, 0xca',0xb1:'mov rsi, rbx',0xb4:'mov edx, 0x89',0xb9:'mov ecx, r12d',
        0xbc:'xor r9d, r9d',0xc1:'call r14',0xc4:'test rax, rax',0xc7:'jns 0xd1',
        0xc9:'call r15',0xcc:'cmp dword ptr [rax], 4',0xcf:'je 0x90',
        0xd1:'mov eax, dword ptr [rbx]',0xd3:'jmp 0x4d',0xd8:'cmp ecx, 2',0xdb:'sete dl',
        0xde:'mov dword ptr [rbp - 0x40], 0',0xe5:'mov byte ptr [rbp - 0x3c], dl',
        0xe8:'lea rsi, [rbp - 0x40]',0xf7:'mov eax, dword ptr [rbp - 0x40]',
        0xfa:'xchg dword ptr [rbx], eax',0xfc:'test al, 4',0xfe:'je 0x11a',
        0x11a:'add rsp, 0x38',0x128:'ret',0x1ec:'mov r14, rax',0x1ef:'mov eax, 2',
        0x1f4:'xchg dword ptr [rbx], eax',0x1f6:'test al, 4',0x1f8:'je 0x214',0x214:'mov rdi, r14'})
    for k in (0x100,0x1fa):
        expect(d,{k:'mov edi, 0xca',k+5:'mov rsi, rbx',k+8:'mov edx, 0x81',
                  k+13:'mov ecx, 0x7fffffff', k+18:'xor eax, eax'})
    status_mask,queued = (d[k].operands[1].imm for k in (0x4f,0x54))
    result = {}
    for state in range(8):
        low = state & status_mask
        if (low-2)&0xffffffff < d[0x5a].operands[1].imm:
            result[state] = dict(action='acquire',expected=state,desired=(state&queued)|1,
                    poisoned=low==2,cas_failure='classify returned value')
        elif low==1:
            result[state] = dict(action='wait',desired=state|queued,mark=not bool(state&queued),
                    cas_failure=None if state&queued else 'classify returned value')
        else:
            result[state] = dict(action='return')
    require([r['action'] for r in result.values()]==['return','wait','acquire','acquire']*2,
            'low-bit decision table')
    # For each state satisfying a claim, an intervening waiter can set bit 2.
    outcomes = []
    for start in (2,3,6,7):
        for old in sorted({result[start]['desired'],5}):
            for exceptional in (False,True):
                final = d[0x1ef if exceptional else 0xde].operands[1].imm
                outcomes.append([start,old,'resume' if exceptional else 'return',final,bool(old&queued)])
    # Interference on compare-exchange is a reload. A nested waiter on its
    # own thread cannot complete a state unchanged at 5, even on an EINTR.
    require(result[1]['desired']==result[5]['desired']==5 and result[5]['action']=='wait'
            and not result[5]['mark'],'closed wait under unchanged state')
    return dict(states=result,exchanges=outcomes,
                retries={'failed_claim':77,'failed_wait_mark':77,'different_word':209,
                         'wait_nonnegative':209,'errno_4':144,'other_errno':209})


def analyze(t,cohort,runtime):
    w = cohort['wrappers']
    methods = cohort['callbacks']
    d = ops(t.md,t.body(ONCE))
    graph = reachable(d,runtime['methods']['once']['unwind']['sites'])
    for r in w:
        ins = ops(t.md,t.body(r['start']))
        expect(ins,{0:'mov eax, dword ptr [rdi + 0x20]',3:'test eax, eax',5:'jne 8',7:'ret',
            8:'sub rsp, 0x28',12:'lea rax, [rsp + 0x10]',17:'mov qword ptr [rax], rsi',
            20:'mov qword ptr [rax + 8], rdi',24:'add rdi, 0x20',37:'lea rdx, [rsp + 8]',
            42:'mov qword ptr [rdx], rax',59:'push 1',61:'pop rsi',68:'add rsp, 0x28',72:'ret'})
        require(ins[62].mnemonic=='call' and ins[62].size==6 and
                r['unwind']['cfa']=='004c0e30710e38410e304a0e08000000','setter return CFI')
    for m in methods:
        cb = ops(t.md,t.body(m['start']))
        expect(cb,{0:'mov rdx, qword ptr [rdi]',3:'mov rcx, qword ptr [rdx]',
            6:'mov rax, qword ptr [rdx + 8]',10:'mov qword ptr [rdx], 0',17:'test rcx, rcx',
            20:'je 0x25',22:'movups xmm0, xmmword ptr [rcx]',
            25:'movups xmm1, xmmword ptr [rcx + 0x10]',29:'movups xmmword ptr [rax + 0x10], xmm1',
            33:'movups xmmword ptr [rax], xmm0',36:'ret',37:'push rax'})
        require([k for k,i in cb.items() if i.mnemonic=='call']==[45] and
                m['unwind']['cfa']=='00660e10','only missing capture calls out')
        trace = identity(d,graph,cb)
    control = state_graph(d)
    require(len({x['return_pc'] for x in w})==len({x['vtable'] for x in w})==len(w)==5,
            'five physical identities')
    return dict(identity=trace,forced_instructions=len(graph),
                branches={hex(k):list(map(hex,v)) for k,v in sorted(graph.items())
                          if len(v)!=1 or d[k].mnemonic.startswith('j')},**control)


def continuation(root,md):
    # Read only the unlinked Rust compilation. Never read the earlier measured
    # caller, any target placement, comparison, or proposed field value.
    build = root/'research/work-items/RE-009-i3910-dep-archive-callee/build.json'
    model = json.loads(build.read_bytes())['pair']
    unlinked = bytes.fromhex(model['object'])
    table = bytes.fromhex(model['lsda'])
    sites = parse_lsda(table,0,len(table),lambda *_:None)['sites']
    f = {r['offset']:r['object_symbol'] for r in model['relocations']}
    body = ops(md,unlinked)
    entries = {}
    for off,symbol in f.items():
        if symbol not in model['vtables']:
            continue
        methods = model['vtables'][symbol]['entries']
        if len(bytes.fromhex(model['callbacks'][methods[1]]['object']))!=51:
            continue
        call = body[off-1]
        require(call.mnemonic=='call' and call.size==5 and unlinked[off:off+4]==bytes(4),
                'unplaced setter')
        begin,length,pad,action = single((s for s in sites if s[0]<=off<s[0]+s[1]),'setter invokes')
        require(begin+length==off+4 and length==18 and pad>0 and action==0,'setter cleanup')
        args = body[begin]
        require(args.mnemonic=='lea' and args.reg_name(args.operands[0].reg)=='rdi',
                'cache destination')
        dest = args.operands[1].mem.disp
        landing = [i for k,i in body.items() if k>=pad]
        save,load,sub,cmp,br,test,reject = landing[:7]
        require(text(save)=='mov rbx, rax' and load.mnemonic=='mov' and
                load.op_str==f'eax, dword ptr [rsp + {dest+32:#x}]' and text(sub)=='lea ecx, [rax - 2]'
                and text(cmp)=='cmp ecx, 2' and br.mnemonic=='jb' and text(test)=='test eax, eax'
                and reject.mnemonic=='jne' and br.operands[0].imm==landing[7].address,'state test')
        drop = next(i for i in landing if i.mnemonic=='call')
        after = body[drop.address+drop.size]
        require(after.mnemonic=='jmp' and after.operands[0].imm==5574,'resume join')
        region = single((s for s in sites if s[0]<=drop.address<s[0]+s[1]), 'cleanup failures')
        failed = body[region[2]]
        panic = next(i for i in landing if i.address>=reject.operands[0].imm and i.mnemonic=='call')
        require(region[3]==1 and panic.address+panic.size==region[0]+region[1] and
                f[panic.address+panic.disp_offset].endswith('9panic_fmt') and
                f[failed.address+failed.disp_offset].endswith('16panic_in_cleanup'),'double panic')
        if drop.imm_size:
            name = f[drop.address+drop.imm_offset]
            kind = single((x for x in ('TxEip1559','TxEip2930','TxEip4844','TxEip7702')
                           if x in name),'concrete drop')
        else:
            require(text(drop)=='call qword ptr [rax + 0x20]' and
                    landing[7].op_str=='rax, qword ptr [rsp + 0x200]','legacy indirect cleanup')
            kind = 'indirect'
        expect(body,{5574:'mov rdi, rbx'})
        require(f[5578]=='_Unwind_Resume','resume exception')
        entries[off] = dict(begin=begin,pad=pad,cache_state=dest+32,drop=drop.address,
                    kind=kind,invalid=panic.address,panic_in_cleanup=failed.address)
    require(sorted(entries)==[4918,4941,4964,4987,5010],'five call sites')
    # Site selection uses the return PC in the caller, independently of
    # which equal-length setter supplied the common callback behavior.
    return entries

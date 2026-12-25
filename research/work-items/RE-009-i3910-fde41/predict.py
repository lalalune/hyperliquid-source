"""Select every operand from the exterior graph. This module never opens previous.json."""
from collections import Counter
from struct import pack,pack_into
import sys

sys.path.insert(0,'tools')
import cfi
from redact import (check,one,sha,canon,inputs,Outside,ROOTS,FOUR,LIST,FMT,FMT2,DEBUG,
                    SHELL,DROP,TRY,ERROR,SMALL,NODE)


def slots(s,dest):
    return [a for a,v in s.dyn.items() if v==dest]


def op(s,pc,pos):
    data=s.c[pc]['raw'] if pc in s.c else s.body(pc)
    i=next(s.md.disasm(data[pos:],pc+pos,1))
    return i.mnemonic+' '+i.op_str


def verify_ops(s,pc,expected):
    for k,v in expected.items():
        check(op(s,pc,k)==v,"instruction "+hex(pc)+"+"+str(k))


def literal(s,a,value):
    check(s.get('.rodata',a,len(value))==value,"literal "+hex(a))


def in_got(s,a):
    return s.base['.got']<=a<s.base['.got']+len(s.parts['.got'])


def common(s,p,k):
    return one([s.refs(q)[k] for q in s.peers(p)],f"operand {hex(p)}+{k}")


def candidate(s,p):
    options={}
    for k,_,_ in s.c[p]['fields']:
        options[k]={hex(a):n for a,n in Counter(s.refs(q)[k] for q in s.peers(p)).items()}
    return options


def message(s,p,incoming):
    pairs=sorted({(s.refs(q)[34],s.refs(q)[54]) for q in s.peers(p)})
    check(len(pairs)==6 and all(s.sizes[x]==110 and s.sizes[y]==51 for x,y in pairs),
          "message pair family")
    parents=set()
    stack=[]
    for parent,k in incoming[p]:
        parents.add(parent)
        ops=list(s.md.disasm(s.body(parent)[:k-1],parent))
        last=ops[-1]
        check(last.address+last.size==parent+k-1 and s.body(parent)[k-1]==232,
              "direct message call")
        check(last.op_str=='rsi, rsp' or
              (last.mnemonic=='lea' and last.op_str.startswith('rsi, [rsp') and
               last.operands[1].mem.disp%8==0),"aligned arguments")
        stack.append((parent,k,last.op_str))
    def uses(pc,choices):
        return [[pc,k,d]for k,d in s.refs(pc).items()if d in choices and s.body(pc)[k-1]==232]
    def edges(pcs):
        return [entry for parent in sorted(pcs) for entry in uses(parent,{a for a,b in pairs})]
    support=edges(parents)
    from_outer=[]
    if p==FMT2:
        check(not support,"unexpected local message peer")
        roots={a for a,k in incoming[SMALL[0]] if len(uses(a,parents))>=4}
        support=edges(roots)
        from_outer=[entry for a in sorted(roots) for entry in uses(a,parents)]
        check(len(roots)==len(support)==2 and len(from_outer)==8 and
              len({d for a,k,d in from_outer})==4,"reader paths")
    else:
        check(len(support)==2,"owned message sites")
    msg=one([d for a,k,d in support],"owned message")
    borrowed=one([b for a,b in pairs if a==msg],"borrowed message")
    fmt=common(s,p,26)
    check(len(stack)==(8 if p==FMT else 6) and in_got(s,fmt),"message calls")
    return [fmt,msg,borrowed],dict(pairs=pairs,selected=support,from_outer=from_outer,stack=stack)


def error_chain(s,p):
    outer=one(slots(s,p),"downcast slot")-24
    ref=s.dyn[outer+8]
    check(s.sizes[ref]==12,"object_ref size")
    verify_ops(s,ref,{0:'lea rax, [rdi + 0x38]',11:'ret '})
    table=s.refs(ref)[7]
    getter=s.dyn[table+56]
    verify_ops(s,getter,{0:'mov rax, rdi',10:'movups xmmword ptr [rdi], xmm0',13:'ret '})
    check(s.sizes[getter]==14 and op(s,getter,3).startswith('movups xmm0, xmmword ptr [rip'),
          "TypeId getter")
    pointer=s.refs(getter)[6]
    check(pointer%16==0,"constant alignment")
    return dict(outer=outer,object_ref=ref,table=table,debug=s.dyn[table+24],
                display=s.dyn[table+32],getter=getter,constant=pointer,
                bytes=s.get('.rodata',pointer,16).hex(),
                zst=s.get('.data.rel.ro',table,24)==pack('<QQQ',0,0,1) and table not in s.dyn)


def downcasts(s,incoming):
    census={}
    for q in s.peers(SHELL):
        case=error_chain(s,q)
        case['tested']=s.refs(q)[8]
        case['agrees']=case['tested']==case['constant']
        census[hex(q)]=case
    check(len(census)==43 and sum(x['agrees'] for x in census.values())==30 and
          sum(x['zst'] for x in census.values())==3 and
          all(x['agrees'] for x in census.values() if x['zst']),"getter counterexamples")
    values={}
    keys={SHELL:(14,b'Nul',14,b'cannot shell-quote string containing nul byte'),
          TRY:(35,b'TryFromIntError',6,b'out of range integral type conversion attempted'),
          ERROR:(14,b'Error',6,b'an error occurred when formatting an argument')}
    for p,(off1,name,off2,text) in keys.items():
        case=error_chain(s,p)
        check(case['zst'],"MessageError wrapper excluded")
        a,k=one(incoming[case['outer']],"constructor")
        check(k==8 and s.sizes[a]==152,"constructor reference")
        case['ctor']=a
        db,di=case['debug'],case['display']
        case['debug_text']=a=s.refs(db)[off1]
        case['display_text']=b=s.refs(di)[off2]
        literal(s,a,name)
        literal(s,b,text)
        if p!=SHELL:
            check({x['constant']for x in census.values() if x['zst'] and x['display']==di}
                  =={case['constant']},"second module")
        values[p]=case
    check(len({x['constant'] for x in values.values()})==3,"duplicate types")
    return values,census


def debug(s,table,incoming):
    check(s.get('.data.rel.ro',table,24)==pack('<QQQ',0,0,1) and table not in s.dyn,
          "fmt error debug table")
    calls=[]
    for parent,k in incoming[table]:
        a=s.refs(parent)[k-7]
        literal(s,a,b'a Display implementation returned an error unexpectedly')
        calls.append((parent,k,a))
    check(len(calls)==5,"formatting panic callers")
    # Learn the adjacency discriminator from visible instances. One earlier module
    # interposes 'EmptyInvalid', so adjacency of functions alone is insufficient.
    peers=[]
    for q in s.peers(DEBUG):
        prev=s.near(q)[0]
        if s.sizes[prev]!=293:
            continue
        text=s.refs(prev)[35]
        literal(s,text,b'TryFromIntError')
        actual=s.refs(q)[14]
        adjacent=s.get('.rodata',text+15,5)==b'Error'
        peers.append((q,prev,text,actual,adjacent))
        check((actual==text+15)==adjacent,"counterexample to paired string order")
    check(len(peers)==9 and sum(r[-1] for r in peers)==8,"literal pair census")
    prev=s.near(DEBUG)[0]
    check(s.sizes[prev]==293 and (prev+293+15)&~15==DEBUG,"previous debug adapter")
    at=s.refs(prev)[35]
    literal(s,at,b'TryFromIntErrorError')
    return [at+15],dict(table=table,calls=calls,pairs=peers,prior=prev,prior_literal=at)


def list_table(s,incoming):
    caller,slot=one(incoming[LIST],"checkpoint formatter")
    check(slot==1745 and s.sizes[caller]==3467,"checkpoint caller")
    raw=bytearray(s.body(caller))
    positions=tuple(s.refs(caller))
    check(len(positions)==102,"checkpoint external fields")
    for k in positions:
        raw[k:k+4]=bytes(4)
    twin=one([q for q in s.match(bytes(raw),positions) if q!=caller],"checkpoint counterpart")
    check(tuple(s.refs(twin))==positions,"counterpart references")
    formatter=s.refs(twin)[slot]
    check(formatter in s.peers(LIST),"counterpart vector")
    template=one([s.refs(q)[1757] for q in (caller,twin)],"checkpoint template")
    literal(s,template,b'+unable to load any current checkpoint from \xc0\x01 \xc0\x00')
    def isref(addr):
        return (addr not in s.dyn and s.dyn.get(addr+24) in s.sizes and
                s.get('.data.rel.ro',addr,24)==pack('<QQQ',0,8,8))
    def family(q):
        verify_ops(s,q,{1732:'mov qword ptr [rsp + 0x20], rax',
                        1749:'mov qword ptr [rsp + 0x30], rax'})
        sister=s.refs(q)[1728]
        check(s.sizes[sister]==205,"sibling formatter")
        anchor=s.refs(sister)[84]
        check(isref(anchor),"sibling table")
        low=high=anchor
        while isref(low-32):
            low-=32
        while isref(high+32):
            high+=32
        group=list(range(low,high+1,32))
        selected=one([t for t in group if s.sizes[s.dyn[t+24]]==23],"reference adapter")
        return dict(sister=sister,anchor=anchor,first=low,last=high,tables=len(group),
                    selected=selected,method=s.dyn[selected+24])
    left,right=family(caller),family(twin)
    x,y=left['method'],right['method']
    verify_ops(s,x,{0:'mov rdx, rsi',3:'mov rax, qword ptr [rdi]',
                    6:'mov rax, qword ptr [rax]',9:'mov rdi, qword ptr [rax + 8]',
                    13:'mov rsi, qword ptr [rax + 0x10]'})
    check(right['selected']==s.refs(formatter)[79] and left['last']<right['first'],
          "formatter table families")
    check(s.body(x)[:-4]==s.body(y)[:-4] and s.refs(x)==s.refs(y)=={19:common(s,SMALL[1],16)},
          "element callback target")
    check(s.refs(s.dyn[left['anchor']+24])==s.refs(s.dyn[right['anchor']+24])==
          {16:common(s,SMALL[1],16)},"anchor methods")
    begin,entry,end=[common(s,LIST,k)for k in (39,94,175)]
    literal(s,begin,b'[')
    literal(s,end,b']')
    return [begin,left['selected'],entry,end],dict(caller=caller,twin=twin,slots=positions,
            template=template,normalized=sha(raw),first=left,second=right,other_formatter=formatter)


def release(s,incoming):
    parent,k=one(incoming[DROP],"directory vector")
    check(s.sizes[parent]==273 and k==255,"directory cleanup")
    verify_ops(s,parent,{49:'mov edi, 0x10',169:'mov byte ptr [r14], cl',
             172:'mov qword ptr [r14 + 8], rax',240:'mov qword ptr [rsp + 0x18], 0',
             249:'lea rdi, [rsp + 8]'})
    verify_ops(s,DROP,{43:'mov r12d, 8',71:'add r12, 0x10',81:'mov rax, qword ptr [rbx + r12]',
             85:'lock dec qword ptr [rax]',91:'lea rdi, [rbx + r12]',95:'call rbp',230:'call rbp'})
    create=s.dyn[s.refs(parent)[160]]
    literal(s,s.refs(create)[425],b'OwnedDbDir')
    verify_ops(s,create,{437:'mov edx, 0xa',621:'mov edi, 0x58'})
    drop=s.refs(create)[1358]
    remove=s.refs(drop)[52]
    sentinel=s.refs(drop)[14]
    choices={s.refs(q)[52] for q in s.peers(DROP)}
    check(len(choices)==2,"directory and DB release")
    def fits(a):
        v=s.refs(s.dyn[a])
        return v.get(52)==remove and v.get(14)==sentinel
    arc=one([a for a in choices if fits(a)],"matching registration release")
    db=one(choices-{arc},"database release")
    slow=s.dyn[arc]
    verify_ops(s,slow,{9:'mov rbx, qword ptr [rdi]',43:'lea r15, [rbx + 0x28]',
               82:'lock dec qword ptr [rbx + 8]',89:'mov esi, 0x58'})
    check(s.refs(s.dyn[db])[149]==s.refs(s.dyn[db])[356]==arc,"nested release")
    ordinary=0x2433df0
    verify_ops(s,ordinary,{95:'lock dec qword ptr [rdx]',109:'call r15'})
    check(s.refs(ordinary)[38]==arc and s.refs(slow)[110]==common(s,DROP,132)==common(s,DROP,179)
          and s.refs(parent)[263]==common(s,DROP,188)
          and s.refs(parent)[269]==common(s,DROP,236),"owner release witness")
    return [arc]+[common(s,DROP,k)for k in (132,179,188,236)],dict(parent=parent,
              constructor=create,unwind_drop=drop,release_slot=remove,once=sentinel,
              candidates=sorted(choices),ordinary_use=ordinary,ordinary_drop=slow,db=s.dyn[db],
              length_at_landing=0)


def solve(s):
    table=one(slots(s,DEBUG),"debug slot")-24
    incoming=s.incoming([*ROOTS,table]+[error_chain(s,p)['outer'] for p in (SHELL,TRY,ERROR)])
    facts,answers={},{}
    ticks=one([a for a,name in s.imports.items() if name=='close' and in_got(s,a)],"close GLOB_DAT")
    answers[FOUR]=[ticks]*4
    check(answers[FOUR]==[common(s,FOUR,k)for k in (14,28,42,57)] and len(incoming[FOUR])==1,
          "optional descriptors")
    for p in SMALL:
        answers[p]=[common(s,p,16)]
    check(answers[SMALL[0]]!=answers[SMALL[1]],"display vs debug")
    tables=[]
    for i in (1,4,6):
        debug_pc,display_pc=SMALL[i:i+2]
        a=one(slots(s,debug_pc),"debug")-24
        short=s.dyn[a+40]
        check(s.dyn[a+32]==s.dyn[short+24]==display_pc and
              s.dyn[a]==s.dyn[short] and
              s.get('.data.rel.ro',a+8,16)==s.get('.data.rel.ro',short+8,16)==pack('<QQ',24,8),
              "display supertrait")
        tables.append([a,short,debug_pc,display_pc])
    facts["strings"]=tables
    check(all(len(incoming[SMALL[i]])==7 for i in (0,3)),"direct String users")
    for p in (FMT,FMT2):
        answers[p],facts[hex(p)]=message(s,p,incoming)
    proof,census=downcasts(s,incoming)
    facts['downcasts']=proof
    facts['downcast_controls']=census
    for p,r in proof.items():
        answers[p]=[r['constant']]
    answers[LIST],facts['list']=list_table(s,incoming)
    answers[DEBUG],facts['debug']=debug(s,table,incoming)
    answers[DROP],facts['release']=release(s,incoming)
    plan={}
    meta=cfi.solve(s)
    for p in ROOTS:
        obj=s.c[p]
        code=bytearray(obj['raw'])
        fields=[]
        for (k,kind,add),addr in zip(obj['fields'],answers[p],strict=True):
            word=addr+add-p-k
            field=dict(offset=k,kind=kind,addend=add,destination=addr,word=word)
            if kind==9:
                check(in_got(s,addr),"GOT bounds")
                if addr in s.imports:
                    field['symbol']=s.imports[addr]
                else:
                    field['callee']=s.dyn[addr]
                    check(field['callee'] in s.sizes,"unframed indirect call")
            if kind==4:
                check(addr in s.sizes or s.base['.plt']<=addr<s.base['.plt']+len(s.parts['.plt']),
                      "direct reference")
            pack_into('<i',code,k,word)
            fields.append(field)
        plan[hex(p)]=dict(pc=p,fields=fields,code=code.hex(),sha256=sha(code),metadata=meta[p],
                          peers=s.peers(p),alternatives=candidate(s,p))
    return dict(node=NODE,hidden=s.hidden,graph=facts,plan=plan,
                incoming={hex(p):rows for p,rows in incoming.items() if rows})


def predict(fill):
    s=Outside(fill,inputs())
    try:
        return canon(solve(s))
    finally:
        s.refs.cache_clear()
        s.match.cache_clear()


if __name__=='__main__':
    a=predict(0x55)
    b=predict(0xcc)
    check(a==b,"redaction dependence")
    sys.stdout.buffer.write(a)

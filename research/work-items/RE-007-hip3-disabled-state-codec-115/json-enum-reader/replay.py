"""Static enum control flow model. Execute only independently authored Rust."""
from pathlib import Path
import sys, csv, json
from collections import Counter
here = Path(__file__).parent
sys.path.insert(0,str(here.parent / "json-unit-value"))
from replay import body, img, unit, compare, table

xs=['', ' \n','true','[', '{}', '{"bad":null}', '"bad"', '{"Na"', '{"Na":',
    '{"Na":nul', '{"Na":nu!', '{"Na":false}', '{"Na":null', '{"Na":null,"m":null}']
for name in ['Na','UserDisabled','ValidatorDisabled','m',r'\u006d',r'N\u0061']:
    xs += [' \r"'+name+'"!', ' \n{\t"'+name+'" : null\r}x']
for i in range(128):
    xs += [chr(i)+'"Na"', '{"m":null'+chr(i)+'}', '{"Na":'+chr(i)+'null}']
cases = [(d,'@'+x) for d in [-1,*range(1,256)] for x in xs[:26]]
cases += [(d,'@'+x) for d in [-1,2] for x in xs[26:]]
wire = [f"{d} {s.encode().hex()}" for d,s in cases]

for family,args,plain,visitor,layout in [
    (1,(0x1e3e7c0,0x2bc44a0,0x1df0260,0x2bc4580),0x1e204c0,0x2b954f0,
     (0x24,0x6e,0x99,0x235,0x53,0x259,0x266,0x220,0x273,0x80,0xb4,0x1d8)),
    (2,(0x3fd2750,0x44a0eb0,0x3f7d8b0,0x44a0f9b),0x3fb9460,0x4446dd0,
     (0x28,0x76,0xa1,0x201,0x57,0x241,0x24e,0x1ec,0x25b,0x88,0xbc,0x19c))]:
    # unit already logs the enclosing FDE.
    payload = unit(*args)
    a=args[1]
    import contextlib, io
    with contextlib.redirect_stdout(io.StringIO()):
        code=body(a)
    string=body(plain)
    assert string[plain+0xc9].op_str==hex(visitor)
    call=string[plain+0xa4]
    slot=call.address+call.size+call.disp
    assert slot==0x64e08f8 and img.relative_addends([slot])[slot][1]==0x5c56b60
    assert any(i.mnemonic=='call' and i.op_str==hex(plain) for i in code.values())
    def imm(k):
        return code[a+k].operands[-1].imm
    mask,quote,opening,closing,eof,wrong,limit,end,extra=[imm(k) for k in layout[:9]]
    assert code[a+layout[10]].mnemonic=='dec' and code[a+layout[11]].mnemonic=='inc'
    assert imm(layout[10]+5)==a+layout[6]
    direct=table(code,a+layout[9])
    tags=[code[t].operands[-1].imm for t in direct[:4]]
    assert tags==[0,1,2,3]
    # Follow the four successful unit returns to their tag assignments.
    out=[]
    for target in table(code,args[3])[:4]:
        pc=target
        for _ in range(15):
            i=code[pc]
            if i.mnemonic=='mov' and i.op_str.startswith(('byte ptr [rsp + 0x19]', 'al,')):
                out.append(i.operands[-1].imm)
                break
            if i.op_str=='eax, eax' and i.mnemonic=='xor':
                out.append(0)
                break
            pc=i.operands[0].imm if i.mnemonic in ('je','jmp') else pc+i.size
    assert out==tags
    names={}
    with (here.parent/'writer-names.tsv').open() as f:
        for row in csv.DictReader(f,delimiter='\t'):
            if int(row['family'])==family:
                name=img.read(int(row['text_va'],16),int(row['length'])).decode()
                names[name]=int(row['tag'])
    print('tags',names,tags,out)

    def model(depth,s,restore=True,close=closing,order=out):
        def skip(n):
            while n<len(s) and ord(s[n])<=32 and mask>>ord(s[n])&1:
                n+=1
            return n
        n=skip(1)
        if n==len(s):
            return eof,n,depth
        obj=ord(s[n])==opening
        if obj:
            if depth==1:
                return limit,n,0
            n=skip(n+1)
        elif ord(s[n])!=quote:
            return wrong,n,depth
        final=depth-int(obj and depth>0 and not restore)
        if n==len(s) or ord(s[n])!=quote:
            return -2,n,final
        # Fixtures use complete JSON strings, including escaped names.
        name,n=json.JSONDecoder().raw_decode(s,n)
        if name not in names:
            return -2,n,final
        if not obj:
            return 100+tags[names[name]],n,final
        n=skip(n)
        if s[n:n+1]!=':':
            return -2,n,final
        status,used=map(int,payload(s[n+1:].encode()).split())
        n+=1+used
        if status:
            return status,n,final
        n=skip(n)
        if n==len(s):
            return end,n,final
        if ord(s[n])!=close:
            return extra,n,final
        return 100+order[names[name]],n+1,final

    expected=[model(*x) for x in cases]
    print(Counter(e[0] for e in expected))
    for change in [dict(restore=False),dict(close=93),dict(order=out[::-1])]:
        errors=sum(model(*x,**change)!=y for x,y in zip(cases,expected))
        assert errors
        print(change,errors)
    compare(wire,['%d %d %d'%y for y in expected],here/'probe.rs','mdenum')

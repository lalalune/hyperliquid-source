from pathlib import Path
import capstone, hashlib, json, subprocess, sys

assert __debug__
elf=Path(sys.argv[1]).read_bytes()
sha=lambda b: hashlib.sha256(b).hexdigest()
assert sha(elf)=='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print(capstone.__version__)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
md.detail=True
code={}
edges={0x1ed176a:0x1e30f40,0x1ed236a:0x1e30f40,0x1e31002:0x2b5c3e0,
       0x2b5c486:0x1dd99b0,0x1dd9b05:0x1e3e180,0x1dd9c5d:0x1e3e180,
       0x1dd9b43:0x1d77cf0,0x2b5c50d:0x2b6baf0,0x2b6bc65:0x26f5330}
ranges=[(0x1e30fb5,0x1e31029),(0x1dd9ada,0x1dd9cfb),(0x2b5c457,0x2b5c570),
        (0x2b6bafb,0x2b6bb07),(0x2b6bc47,0x2b6bc6a),(0x26f53e5,0x26f5424),
        (0x26f55da,0x26f565c)]
for line in Path('work/reverse-fdes').read_text(encoding="utf-8").splitlines():
    a,b=[int(x,16) for x in line.split('pc=')[1].split('..')]
    raw=elf[a-4096:b-4096]
    print(line,b-a,sha(raw))
    for i in md.disasm(raw,a):
        code[i.address]=i
        if i.address in edges or any(lo<=i.address<hi for lo,hi in ranges):
            print(hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).rstrip())
    assert i.address+i.size==b
for pc,callee in edges.items():
    assert (code[pc].mnemonic,code[pc].op_str)==('call',hex(callee))
assert code[0x1dd9bae].op_str=='word ptr [rbx], 0x100'
assert code[0x2b5c517].op_str=='0x2b5c480'
assert code[0x26f5417].op_str=='edi, 0xffff'
assert code[0x26f541f].op_str=='0x26f5611'
assert code[0x26f564f].op_str=='cl, 1'
message=code[0x2b5c53f].bytes[2:7]+code[0x2b5c531].bytes[2:]
assert message==b'duplicate key'
starts=[code[x].operands[1].mem.disp for x in (0x26f53f1,0x26f5401)]
width=starts[1]+code[0x26f5401].operands[1].size-starts[0]
assert starts==[8,24] and width==20
assert [code[x].operands[0].mem.disp for x in (0x26f55fa,0x26f5602)]==[28,44]
print(message,starts,width)
z=bytes(width)
key=z.hex()
nonce=[[key,[7,9]]]
pending=[[key,[[key,'1-1-1T0:0:0']]]]
queries=[]
answers=[]
def cases(rows,expected):
    for form in [[0,0,'rows',nonce,pending],dict(user_to_pending_agent_removals=pending,
             agent_to_user='rows',address_to_nonce_set=nonce,user_to_main_agent=0)]:
        queries.append(json.dumps(form,separators=(',',':')).replace('"rows"',rows)+'!\n')
        answers.append(expected)

duplicate='Reverse(DuplicateAgent)'
controls=[0]*4
for n in range(width):
    for byte in range(256):
        other=bytearray(z)
        other[n]=byte
        for agent,user in [(other,z),(z,other)]:
            hit=agent[:16]==z[:16] and agent[16:]==z[16:]
            rows=[[key,key],['0x'+agent.hex().upper(),user.hex()]]
            cases(json.dumps(rows),duplicate if hit else (z+z+agent+user).hex())
            for j,mutant in enumerate([agent[:16]==z[:16],agent[16:]==z[16:],user==z,False]):
                controls[j]+=2*(mutant!=hit)
cases('[]','')
cases(json.dumps([['ff'*width,'ab'*width],[key,'ab'*width]]),'ff'*width+'ab'*width+key+'ab'*width)
cases(json.dumps([[key,key],[' '*40,'ab'*width]]),duplicate)
for tail,e in [(']', 'Missing(1)'),(',0]]','Key(ExpectedQuote)'),
               (',"'+key+'"','ExpectedClose'),(',"'+key+'",0]]','ExpectedClose'),
               (',]', 'Separator(TrailingComma)')]:
    cases('[["'+key+'","'+key+'"],["'+key+'"'+tail,'Reverse(Pair('+e+'))')
data=''.join(queries).encode()
out=subprocess.check_output(['work/l1-reverse'],input=data)
got=out.decode().splitlines()
assert len(got)==len(answers)
for n,(x,y) in enumerate(zip(got,answers)):
    assert x==y,(n,queries[n],x,y)
assert all(controls)
print(json.dumps(dict(cases=len(got),differences=0,controls=controls,inputs=sha(data),outputs=sha(out))))

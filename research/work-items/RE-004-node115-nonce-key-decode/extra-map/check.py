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
edges={0x1d81d5f:0x1ed1180,0x1f2c2fd:0x1ed1180,
       0x1ed16e3:0x1e2c090,0x1ed21bd:0x1e2c090,0x1e2c15e:0x2b56ae0,
       0x1e2c183:0x1d77cf0,0x2b56b86:0x1dc79c0,0x1dc7b31:0x1e3e180,
       0x1dc7c51:0x1e30a60,0x1dc7b68:0x1d77cf0,0x2b56c1b:0x2b6c4c0,
       0x2b6c649:0x26f37a0,0x2b56d10:0x2e324f0}
ranges=[(0x1d81d50,0x1d81db2),(0x1f2c2e7,0x1f2c342),
        (0x1ed16c5,0x1ed1710),(0x1ed219f,0x1ed21e5),(0x1ed2247,0x1ed22b0),
        (0x1e2c110,0x1e2c190),(0x1dc7b48,0x1dc7bcb),(0x1dc7c51,0x1dc7cd9),
        (0x2b56b80,0x2b56c7c),(0x2b56cb1,0x2b56d10),(0x2b6c4cb,0x2b6c4d7),
        (0x2b6c617,0x2b6c64e),(0x26f37b3,0x26f37c6),(0x26f3863,0x26f38a0),
        (0x26f396a,0x26f397b),(0x26f3a0f,0x26f3ae1)]
for line in Path('work/extra-map-fdes').read_text(encoding="utf-8").splitlines():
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
for pc in (0x1d81d87,0x1f2c327):
    assert code[pc].operands[-1].imm+16==360
for pc in (0x1d81d9c,0x1f2c32c):
    assert pc+code[pc].size+code[pc].operands[0].mem.disp==0x64df508
assert code[0x2b56ce7].bytes[2:7]+code[0x2b56cd9].bytes[2:]==b'duplicate key'
assert code[0x26f3863].operands[-1].imm==code[0x26f3a5c].operands[-1].imm==56
assert code[0x26f3893].op_str=='edi, 0xffff'
assert code[0x26f389b].op_str=='0x26f3aa0'
assert code[0x26f396a].bytes[-8:]==code[0x2b56c25].bytes[-8:]==(1<<63).to_bytes(8,'little')
assert code[0x2b56c32].mnemonic=='je' and code[0x2b56c32].op_str=='0x2b56b80'
lo,hi=[code[x].operands[1] for x in (0x26f386c,0x26f387d)]
assert lo.mem.disp+lo.size==hi.mem.disp and lo.mem.disp==32
width=lo.size+hi.size
zero=bytes(width)
key=zero.hex()
agent='ab'*width
clock='1-1-1T0:0:0'
date=str(8208+elf[0x46be3c])
main=[[key,{'a':agent,'unused':4}]]
reverse=[[agent,key]]
nonce=[[key,[7,9]]]
pending=[[key,[[agent,clock]]]]
value={'a':agent,'name':'hi','v':clock,'unused':5}
items=[value,['x',None,key],value]
named=':hi'+agent+'/'+date+'/0/0'
suffix=named+':x'+key+named
queries=[]
answers=[]
def cases(rows,answer,md='06'):
    obj=dict(unused=1,user_to_extra_agents=rows,user_to_pending_agent_removals=pending,
             user_to_main_agent=main,address_to_nonce_set=nonce,agent_to_user=reverse)
    for form in [[main,rows,reverse,nonce,pending],obj]:
        queries.append(md+json.dumps(form,separators=(',',':'))+'!\n')
        answers.append(answer)
duplicate='Extra(DuplicateUser)'
mutants=[]
for i in range(width):
    for b in range(256):
        k=(zero[:i]+bytes([b])+zero[i+1:]).hex()
        records=[[key,[]],['0x'+k,items]]
        result=[key+' ',k+suffix+' ']
        for order in [1,-1]:
            success=date+' '+''.join(result[::order])
            cases(records[::order],success if b else duplicate)
            mutants.extend([[duplicate if hit else success for hit in
                (k[:2*lo.size]==key[:2*lo.size],k[2*lo.size:]==key[2*lo.size:],False,b==0 and order<0)]]*2)
cases([],date+' ')
cases([[key,items],[key,[{}]]],'Extra(Conversion)')
cases([[key,items],[key,[],1]],'Extra(ExpectedClose)')
cases([[key,items]],'Extra(Conversion)','05')
cases([[key,items]],date+' '+key+suffix+' ','10')
cases([[key,items],[agent,items]],date+' '+key+suffix+' '+agent+suffix+' ')
data=''.join(queries).encode()
out=subprocess.check_output(['work/l1-extra-map'],input=data)
rows=out.decode().splitlines()
assert len(rows)==len(answers)
for i,(x,y) in enumerate(zip(rows,answers)):
    assert x==y,(i,queries[i],x,y)
controls=[sum(x!=m[j] for x,m in zip(rows,mutants)) for j in range(4)]
assert all(controls)
print(json.dumps(dict(cases=len(rows),differences=0,controls=controls,inputs=sha(data),outputs=sha(out))))

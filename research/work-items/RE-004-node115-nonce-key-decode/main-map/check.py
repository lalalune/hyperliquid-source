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
edges={0x1ed17f0:0x1e363c0,0x1ed1b05:0x1e363c0,0x1e36482:0x2b52620,
       0x2b526c6:0x1dd6940,0x1dd6a90:0x1e3e180,0x1dd6bae:0x1f5c340,
       0x1dd6acb:0x1d77cf0,0x2b52729:0x2b6bff0,0x2b6c165:0x26f4f20}
ranges=[(0x1e36440,0x1e364ae),(0x2b52696,0x2b52785),(0x1dd6acb,0x1dd6b2a),
        (0x1dd6b89,0x1dd6c0c),(0x2b6bffb,0x2b6c007),(0x2b6c146,0x2b6c16a),
        (0x26f4fd5,0x26f5013),(0x26f51bf,0x26f524b)]
for line in Path('work/main-map-fdes').read_text(encoding="utf-8").splitlines():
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
assert code[0x26f4fd8].op_str=='rbx, 6'
assert code[0x26f5006].op_str=='edi, 0xffff'
assert code[0x26f500e].op_str=='0x26f51ff'
assert code[0x26f523b].op_str=='ecx, 1'
assert code[0x2b52733].op_str=='0x2b526c0'
assert code[0x2b52757].bytes[2:7]+code[0x2b52749].bytes[2:]==b'duplicate key'
lo,hi=[code[x].operands[1] for x in (0x26f4fe0,0x26f4ff0)]
assert lo.mem.disp+lo.size==hi.mem.disp
width=hi.mem.disp+hi.size-lo.mem.disp
assert width==20 and lo.mem.disp==40
z=bytes(width)
key=z.hex()
nonce=[[key,[7,9]]]
pending=[[key,[[key,'1-1-1T0:0:0']]]]
queries=[]
answers=[]
agent='ab'*width
reverse=[[agent,key]]
value={'a':agent,'v':'1-1-1T0:0:0','unused':0}
packed=8208+elf[0x46be3c]
def cases(rows,expected,md='06'):
    for form in [[rows,0,reverse,nonce,pending],dict(user_to_main_agent=rows,user_to_pending_agent_removals=pending,
             agent_to_user=reverse,address_to_nonce_set=nonce)]:
        queries.append(md+json.dumps(form,separators=(',',':'))+'!\n')
        answers.append(expected)
duplicate='Main(DuplicateUser)'
mutants=[]
for i in range(width):
    for b in range(256):
        k=(z[:i]+bytes([b])+z[i+1:]).hex()
        records=[[key,value],['0x'+k,[None,agent]]]
        result=[f'{key}{agent}/{packed}/0/0 ',k+agent+' ']
        for order in [1,-1]:
            cases(records[::order],''.join(result[::order]) if b else duplicate)
            success=''.join(result[::order])
            mutants.extend([[duplicate if hit else success for hit in
                (k[:2*lo.size]==key[:2*lo.size], k[2*lo.size:]==key[2*lo.size:], True, False)]]*2)
# Original failed expectation at depth five. Pending is visited first.
early=dict(user_to_pending_agent_removals=pending,agent_to_user=reverse,
           address_to_nonce_set=nonce,user_to_main_agent=[[key,value],['0x'+key,[None,agent]]])
queries.append('05'+json.dumps(early,separators=(',',':'))+'!\n')
answers.append('Linked(Tracker(Pending(Open(DepthOne))))')
cases([], '')
cases([[key,value],[key,{}]],'Main(Conversion)')
cases([[key,value],[key,{'address':key}]],duplicate)
cases([[key,value]],'Main(Conversion)','04')
cases([[key,value]],f'{key}{agent}/{packed}/0/0 ','10')
cases([[key,value],[agent,{'address':key}]],f'{key}{agent}/{packed}/0/0 {agent}{key} ')
data=''.join(queries).encode()
out=subprocess.check_output(['work/l1-main-map'],input=data)
rows=out.decode().splitlines()
assert len(rows)==len(answers)
for i,(x,y) in enumerate(zip(rows,answers)):
    assert x==y,(i,queries[i],x,y)
print('pending first at depth 5:',rows[len(mutants)])
controls=[sum(x!=m[j] for x,m in zip(rows,mutants)) for j in range(4)]
assert all(controls)
print(json.dumps(dict(cases=len(rows),differences=0,controls=controls,inputs=sha(data),outputs=sha(out))))

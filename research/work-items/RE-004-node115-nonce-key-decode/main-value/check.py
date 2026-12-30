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
edges={0x1dd6bae:0x1f5c340,0x1f5c4ef:0x22a9510,0x1f5c790:0x22a9510,
       0x1f5c6fb:0x1d75560,0x1f5c7ee:0x1e3e180,0x1f5c937:0x1e3e180,
       0x22a95ed:0x1e3e040,0x1f5c888:0x1d77cf0,0x1f5c43c:0x1d77b70}
ranges=[(0x1f5c3b5,0x1f5c3e7),(0x1f5c48e,0x1f5c53b),(0x1f5c5b1,0x1f5c618),
        (0x1f5c670,0x1f5c691),(0x1f5c710,0x1f5c71b),(0x1f5c848,0x1f5c861),
        (0x1f5c8b7,0x1f5c904),(0x1f5c95a,0x1f5c97f),(0x22a957c,0x22a961e)]
for line in Path('work/main-value-fdes').read_text(encoding="utf-8").splitlines():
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
def literal(pc,n):
    return code[pc].operands[-1].imm.to_bytes(n,'little').decode()
a=literal(0x1f5c5cf,1)
v=literal(0x1f5c5d4,1)
addr=literal(0x1f5c5f3,4)[:3]+literal(0x1f5c5fe,4)
until=literal(0x1f5c673,8)+literal(0x1f5c685,2)
assert code[0x1f5c978].mnemonic=='cmove'
assert code[0x1f5c8fe].op_str=='0x1f5ca8b'
import itertools
inputs=[]
expected=[]
def case(x,y,md='02'):
    inputs.append(md+x+'!\n')
    expected.append(y)
key='ab'*20
q='"'+key+'"'
t='"1-1-1T23:59:60.5"'
words=str(8208+elf[0x46be3c])+'/86399/1500000000'
for year in range(400):
    date=year*8192+16+elf[0x46be3b+year]
    text=f'"{year}-1-1T23:59:60.5"'
    ok=f'{key} {date}/86399/1500000000'
    case(f'[{text},{q}]',ok)
    for x,y in itertools.product([a,addr,r'\u0061'],[v,until,r'valid\u0055ntil']):
        fields=[f'"{x}":{q}',f'"{y}":{text}']
        for order in itertools.permutations(fields):
            case('{'+',"unknown": 0,'.join(order)+'}',ok)
for x in [a,addr]:
    field=f'"{x}":{q}'
    case('{'+field+'}',key+' -')
    for y in [v,until]:
        for z in [v,until]:
            case('{'+field+f',"{y}":null,"{z}":{t}'+'}','err')
        case('{'+field+f',"{y}":null'+'}',key+' -')
        case('{'+field+f',"{y}":nul'+'}','err')
    for z in [a,addr]:
        case('{'+field+f',"{z}":{q}'+'}','err')
for form in [f'[null,{q}]','{"a":'+q+'}']:
    for md in ['00','01','02','10','11']:
        case(form,key+' -' if md>='02' else 'err',md)
for bad in ['[]','{}','[null]',f'[{q},null]',f'[null,{q},0]',f'[null,{q},]',f'["bad",{q}]','{"v":null}','{"a":'+q+',}']:
    case(bad,'err')
data=''.join(inputs).encode()
out=subprocess.check_output(['work/l1-main-value'],input=data)
rows=out.decode().splitlines()
assert len(rows)==len(expected)
for i,(x,y) in enumerate(zip(rows,expected)):
    assert x==y,(i,inputs[i],x,y)
controls={'swap_tuple':sum(x!='err' for x in rows[:7600:19]),
          'drop_leap':sum('1500000000' in x for x in rows),
          'null_as_unseen':sum(x=='err' and ':null,"' in s and t in s for x,s in zip(rows,inputs))}
assert all(controls.values())
print(json.dumps(dict(cases=len(rows),differences=0,controls=controls,inputs=sha(data),outputs=sha(out))))

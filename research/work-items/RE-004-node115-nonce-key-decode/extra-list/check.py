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
edges={0x1dc7c51:0x1e30a60,0x1e30b22:0x2679b10,0x1e30b44:0x1d77cf0,
       0x2679b9e:0x1dbe700,0x2679bda:0x1f53530,0x1f5379a:0x1d75560,
       0x1f53823:0x22a9510,0x1f5395b:0x1e3e180,0x1f539dc:0x1e41b20,
       0x1f53acd:0x1d77b70,0x1f53b30:0x1e41b20,0x1f53c2f:0x22a9510,
       0x1f53cb2:0x1d77cf0,0x1f53d60:0x2425740,0x242577c:0x1e3e180}
ranges=[(0x1e30adf,0x1e30b54),(0x2679b60,0x2679c34),(0x1f535bd,0x1f535ef),
        (0x1f5367c,0x1f53728),(0x1f537b0,0x1f537bb),(0x1f53850,0x1f53868),
        (0x1f538b1,0x1f538c6),(0x1f53a03,0x1f53a51),(0x1f53b21,0x1f53bb1),
        (0x1f53c08,0x1f53c70),(0x1f53cce,0x1f53d2b),(0x1f53dab,0x1f53dd8),
        (0x1e41b9c,0x1e41c32),(0x242576b,0x2425787)]
for line in Path('work/extra-list-fdes').read_text(encoding="utf-8").splitlines():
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
import itertools, struct
table=0x5d1a04
targets=[table+i for i in struct.unpack_from('<10i',elf,table)]
print(hex(table),elf[table:table+40].hex(),list(map(hex,targets)))
assert targets==[0x1f536b3]+[0x1f53728]*2+[0x1f536f3]+[0x1f53728]*2+[0x1f536d4]+[0x1f53728]*2+[0x1f53702]
assert code[0x2679b65].operands[-1].imm==56
assert code[0x1e41bc3].operands[0].mem.disp+0x1e41bc9==0x64e08f8
for pc in (0x1f538c0,0x1f537b5,0x1f53862):
    assert code[pc].mnemonic=='jne'
assert code[0x1f53ba0].op_str=='r12d, r12d'
assert code[0x1f53dcc].mnemonic=='cmovne'
names=[literal(0x1f536c1,1),literal(0x1f536f3,4),r'\u006e']
addresses=[literal(0x1f536b8,1),literal(0x1f536d8,4)[:3]+literal(0x1f536e3,4)]
clocks=[literal(0x1f536ca,1),literal(0x1f53706,8)+literal(0x1f53718,2)]
key='ab'*code[0x242576b].operands[-1].imm
q=json.dumps(key)
rows=[]
expected=[]
def case(s,out='err',depth='03'):
    rows.append(depth+s+'!\n')
    expected.append(out)
for year in range(400):
    name=chr(year)+'🦀'
    t=f'"{year}-1-1T23:59:60.5"'
    item=f'{name.encode().hex()}:{key}/{8192*year+16+elf[0x46be3b+year]}/86399/1500000000 '
    fields=[json.dumps(name),t,q]
    seq='['+','.join(fields)+']'
    for aliases in itertools.product(names,clocks,addresses):
        for order in itertools.permutations(range(3)):
            obj='{'+',"unknown": 0,'.join(f'"{aliases[i]}":{fields[i]}' for i in order)+'}'
            case(f'[{obj},{seq}]',item*2)
empty=f':{key} '
for n,m in itertools.product(names,repeat=2):
    case('[{"a":'+q+f',"{n}":"","{m}":"x"'+'}]')
for s in ['{"a":'+q+'}', '["",null,'+q+']']:
    for md in ['00','01','02','03','10','11']:
        case('['+s+']',empty if md>='03' else 'err',md)
case('[]','')
for bad in ['{}','[]','[null,null,'+q+']','["",'+q+']','["",null,'+q+',1]',
            '{"a":'+q+',"n":null}',r'["\ud800",null,'+q+']','{"a":'+q+',"v":null,"validUntil":null}']:
    case('['+bad+']')
data=''.join(rows).encode()
out=subprocess.check_output(['work/l1-extra-list'],input=data)
actual=out.decode().splitlines()
assert len(actual)==len(expected)
for i,(x,y) in enumerate(zip(actual,expected)):
    assert x==y,(i,rows[i],x,y)
mutants=dict(collapse_equal=sum(x.count(' ')==2 for x in actual),
             require_name=sum(x==empty and '"a":' in s for s,x in zip(rows,actual)),
             overwrite_name=sum(x=='err' and ':"x"' in s for s,x in zip(rows,actual)))
assert all(mutants.values())
print(json.dumps(dict(cases=len(rows),differences=0,controls=mutants,inputs=sha(data),outputs=sha(out))))

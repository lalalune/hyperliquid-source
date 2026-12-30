import hashlib, json, subprocess, sys
from pathlib import Path
import capstone

assert __debug__
elf = Path(sys.argv[1]).read_bytes()
sha = lambda b: hashlib.sha256(b).hexdigest()
assert sha(elf) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print(capstone.__version__)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
code = {}
for line in Path('work/l1-clock-fdes').read_text(encoding="utf-8").splitlines():
    a, b = [int(s,16) for s in line.split('pc=')[1].split('..')]
    raw = elf[a-4096:b-4096]
    print(line, b-a, sha(raw))
    for i in md.disasm(raw,a):
        code[i.address] = i
        if a==0x26f99a0 or i.address==0x1e3e113 or (
                a==0x1627d60 and i.mnemonic in ('cmp','add','imul','lea','cmove')) or '0x46be3b' in i.op_str:
            print(hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).rstrip())
    assert i.address+i.size==b

def edge(pc):
    i = code[pc]
    return pc+i.size+int.from_bytes(i.bytes[-4:],'little',signed=True)

assert [edge(x) for x in [0x1e3e113,0x26f9a65,0x26f9a6c,0x26f9a7b,0x26f9aa4]] == [
    0x26f99a0,0x6405668,0x6405818,0x1620be0,0x64e1260]
assert code[0x26f9a96].mnemonic=='jne' and code[0x26f9aa2].op_str=='edx, edx'
assert code[0x26f9abb].op_str=='qword ptr [rbx + 4], rax'
assert code[0x26f9ab4].op_str=='dword ptr [rbx + 0xc], eax'
flags=elf[0x46be3b:0x46be3b+400]
print('year flags',sha(flags))
key='ab'*20
nonce=[ [key,[7,9]] ]
inputs=[]
expected=[]
mutants=[0,0,0]
corrupt=[]
def case(values, words):
    pending=[[key,[[key,t] for t in values]]]
    for form in [[0,0,0,nonce,pending],dict(user_to_main_agent=0,agent_to_user=0,
                address_to_nonce_set=nonce,user_to_pending_agent_removals=pending)]:
        inputs.append(json.dumps(form,separators=(',',':')).replace('T',r'\u0054')+'!\n')
        expected.append('Pending(Conversion)' if words is None else
                        ''.join('%d/%d/%d '%w for w in sorted(set(words))))

for y in [*range(-200,200),-262144,-262143,262142,262143,1900,2000]:
    f=flags[y%400]
    lengths=[31,29-(f>>3),31,30,31,30,31,31,30,31,30,31]
    for m,last in enumerate(lengths,1):
        for day in (1,last,last+1):
            text=f'{y:+}-{m}-{day}T23:59:60.1234567898'
            valid=day<=last and -262143<=y<=262142
            packed=y*8192+16*(sum(lengths[:m-1])+day)+f
            case([text],[(packed,86399,1123456789)] if valid else None)
            if valid:
                corrupt.extend([(0,len(inputs)-2,f"{packed-f+flags[(y+1)%400]}/86399/1123456789 "),
                                (1,len(inputs)-2,f"{packed}/86399/123456789 ")])
base='1-1-1T0:0:0'
date=8192+16+flags[1]
case([base, ' 0001-01-01T00:00:00.000 ', '-1-1-1T0:0:0',base+'.1'],
     [(date,0,0),(-8192+16+flags[-1],0,0),(date,0,100000000)])
for suffix in ['Z','+00:00','x','.', '.1x',' t']:
    case([base,base+suffix],None)
    corrupt.append((2,len(inputs)-2,f"{date}/0/0 "))
for h in [0,12,23,24]:
    for minute in [0,59,60]:
        for sec in [0,59,60,61]:
            case([f'1-1-1T{h}:{minute}:{sec}'],
                 [(date,h*3600+minute*60+min(sec,59),10**9*(sec==60))]
                 if h<24 and minute<60 and sec<=60 else None)
data=''.join(inputs).encode()
out=subprocess.check_output(['work/l1-clock'],input=data)
rows=out.decode().splitlines()
assert len(rows)==len(expected)
for n,(x,y) in enumerate(zip(rows,expected)):
    assert x==y,(n,inputs[n],x,y)
for k,index,wrong in corrupt:
    mutants[k]+=sum(x!=wrong for x in rows[index:index+2])
assert all(mutants)
print(json.dumps(dict(cases=len(rows),differences=0,controls=mutants,inputs=sha(data),outputs=sha(out))))

import capstone, json, itertools, subprocess, sys
from collections import Counter

data = open(sys.argv[1],'rb').read()
cs = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
cs.detail = True
ins = {}
ranges = [(0x1ed121e,0x1ed12fc),(0x1ed1c82,0x1ed1df9),(0x1ed205c,0x1ed210b),
          (0x1ed223e,0x1ed22b0),(0x1ed2473,0x1ed25ca),(0x1ed27bc,0x1ed2892),
          (0x1ed29db,0x1ed2a3d),(0x1ed32eb,0x1ed3304)]
for line in open('work/object-fdes'):
    print(line.strip())
    a,z = [int(x,16) for x in line.split('pc=')[1].split('..')]
    for i in cs.disasm(data[a-4096:z-4096],a):
        ins[i.address] = i
        if a!=0x1ed1180 or any(l<=i.address<h for l,h in ranges):
            print(hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).strip())
    assert i.address+i.size==z

def val(a,op='mov'):
    i = ins[a]
    assert i.mnemonic==op and i.operands[-1].type==capstone.CS_OP_IMM
    return i.operands[-1].imm

assert val(0x1ed1227,'cmp')==123 and val(0x1ed126c)==1
assert val(0x1ed1239,'jne')==0x1ed1252 and val(0x1ed1241,'je')==0x1ed388d
assert ins[0x1ed1247].mnemonic=='dec' and val(0x1ed124c,'je')==0x1ed32eb
assert val(0x1ed12db,'call')==0x1db9350 and val(0x1ed12f6,'jne')==0x1ed1d2e
assert val(0x1ed12e8,'je')==0x1ed1cd4 and val(0x1ed1d29,'jmp')==0x1ed1dd9
assert val(0x1ed2078,'call')==0x1d77b70 and val(0x1ed20b8,'jne')==0x1ed2106
assert val(0x1ed2a38,'jmp')==0x1ed2078 and val(0x1ed2a32,'je')==0x1ed2067
assert val(0x1ed1d88,'jne')==0x1ed223e and val(0x1ed24d7,'jne')==0x1ed2568
assert all(val(a,'call')==0x29af3c0 for a in [0x1ed2251,0x1ed2580,0x1ed2818])
p = 0x5d2e07
names = []
for n in [18,20,13,20,30]:
    names.append(data[p:p+n].decode())
    p+=n
required = []
for a,l in [(0x1ed1d8e,0x1ed1d9a),(0x1ed24dd,0x1ed24e9)]:
    i = ins[a]
    p = a+i.size+i.operands[-1].mem.disp
    name = data[p:p+val(l)].decode()
    print(hex(p),name)
    required.append(names.index(name))
assert required==[0,2]
cases,orders = [],[]
for n in range(6):
    for order in itertools.permutations(range(5),n):
        cases.append(json.dumps({names[k]:[] if k==3 else k for k in order},separators=(',',':')))
        orders.append(order)
subprocess.run(['work/object-probe'],input='\n'.join(cases)+'\n',text=True,check=True)
actual = open('work/object-tags','rb').read()
assert len(actual)==3*65536+len(orders)
mask = val(0x1db9372,'movabs')
close,quote,comma = [val(a,'cmp') for a in (0x1db93d0,0x1db93e9,0x1db93fa)]
eof,key,after,trailing,sep = [val(a) for a in (0x1db93a6,0x1db93ef,0x1db9447,0x1db9472,0x1db9485)]
assert val(0x1db9493)==key and val(0x1db946c,'cmp')==close==val(0x1d77beb,'cmp')
def predict(v,first):
    x = [b for b in v.to_bytes(2,'big') if not (mask>>b)&1]
    if not x: return eof
    if x[0]==close: return 40+required[0]
    if not first:
        if x.pop(0)!=comma: return sep
        if not x: return after
        if x[0]==close: return trailing
    return 30 if x[0]==quote else key

def compare(label,actual,expected,mutant):
    bad = sum(a!=b for a,b in zip(actual,expected,strict=True))
    control = sum(a!=b for a,b in zip(actual,mutant,strict=True))
    print(json.dumps(dict(label=label,cases=len(actual),differences=bad,control_differences=control,counts=Counter(actual))))
    assert bad==0 and control>0

first,later = [[predict(v,f) for v in range(65536)] for f in [True,False]]
compare('first',actual[:65536],first,later)
compare('after_unknown',actual[65536:131072],later,first)
depths = [50,val(0x1ed32eb),60]+[0]*65533
compare('depth',actual[131072:196608],depths,depths[:2]+[0]*65534)
def outcomes(fields):
    return [next((40+k for k in fields if k not in order),0) for order in orders]
compare('field_orders',actual[196608:],outcomes(required),outcomes(required[::-1]))

import capstone, json, struct, subprocess, sys

data = open(sys.argv[1], 'rb').read()
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
cs.detail = True
ins = {}
for line in open('work/tracker-fdes'):
    print(line.strip())
    a,z = [int(x,16) for x in line.split('pc=')[1].split('..')]
    for i in cs.disasm(data[a-4096:z-4096],a):
        ins[i.address] = i
        if 0x1ed12ae <= i.address < 0x1ed1958 or i.address in (0x1e33d95,0x2b4e8f6):
            print(hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).strip())
    assert i.address+i.size == z

def target(a,op):
    i = ins[a]
    assert i.mnemonic == op
    return i.operands[-1].imm

def lanes(a):
    i = ins[a]
    assert i.mnemonic == 'pcmpeqb'
    p = a+i.size+i.operands[-1].mem.disp
    print(hex(p),data[p:p+16].hex())
    return data[p:p+16]

table = 0x5d0e1c
raw = data[table:table+72]
print(hex(table),raw.hex())
jumps = {13+k:table+x for k,x in enumerate(struct.unpack('<18i',raw)) if table+x!=0x1ed1580}
assert jumps == {13:0x1ed136d,18:0x1ed14bd,20:0x1ed13fd,30:0x1ed1553}
assert target(0x1e33d95,'call') == 0x2b4e850 and target(0x2b4e8f6,'call') == 0x1dd1000
names = []
for k,(branch,colon,call,pos,dup) in enumerate([
    (0x1ed1533,0x1ed17d2,0x1ed17f0,0x1ed1b05,0x1ed14fe),
    (0x1ed1645,0x1ed16c5,0x1ed16e3,0x1ed21bd,0x1ed1610),
    (0x1ed13dd,0x1ed174c,0x1ed176a,0x1ed236a,0x1ed13a8),
    (0x1ed149d,0x1ed1935,0x1ed1953,0x1ed2a5b,0x1ed1468),
    (0x1ed16a5,0x1ed1859,0x1ed1877,0x1ed2e87,0x1ed1670)]):
    assert target(branch,'jae') == colon and target(colon,'cmp') == 58
    assert target(call,'call') == target(pos,'call')
    assert target(dup,'jne') > 0x1ed3300
    if k == 2:
        x,y = [target(a,'movabs').to_bytes(8,'little') for a in (0x1ed1370,0x1ed1381)]
        assert x[5:] == y[:3]
        name = x[:5]+y
    elif k == 4:
        x,y = lanes(0x1ed1557),lanes(0x1ed1564)
        assert x[14:] == y[:2] and target(0x1ed1579,'je') == 0x1ed1661
        name = x[:14]+y
    else:
        a,b,n = {0:(0x1ed14c1,0x1ed14d1,2),1:(0x1ed1401,0x1ed140e,4),3:(0x1ed142e,0x1ed143b,4)}[k]
        x,y = lanes(a),lanes(b)
        assert not any(y[n:])
        name = x+y[:n]
    print(k,name,hex(target(call,'call')))
    names.append(name)
assert target(0x1ed15eb,'call') == 0x1d75560
assert data[0x5d2e07:0x5d2e6c] == b''.join(names)
cases,expected,mutant = [],[],[]
def add(name,wire,seen,suffix):
    cases.append(f'{seen} {wire}"{suffix}\n')
    slot = names.index(name) if name in names else 5
    result = f'{slot} {len(wire)+1+len(suffix)}' if suffix.endswith(':') else 'E' if not suffix else 'C'
    mutant.append(result)
    expected.append('D' if slot<5 and seen>>slot&1 else result)
for name in names:
    for i in range(len(name)):
        for b in range(128):
            changed = name[:i]+bytes([b])+name[i+1:]
            wire = name[:i].decode()+f'\\u{b:04x}'+name[i+1:].decode()
            add(changed,wire,0,' :')
    for i in range(len(name)+1):
        add(name[:i],name[:i].decode(),0,':')
for name in names+[b'unknown']:
    for seen in range(32):
        for suffix in ('', '!', '\t:'):
            add(name,name.decode(),seen,suffix)
actual = subprocess.check_output(['work/tracker-probe'],input=''.join(cases),text=True).splitlines()
assert len(actual)==len(expected)
for label,values in [('target',expected),('ignore_duplicate',mutant),('drop_fifth',['5'+x[1:] if x.startswith('4') else x for x in expected])]:
    bad = sum(x!=y for x,y in zip(actual,values))
    print(json.dumps(dict(variant=label,cases=len(values),differences=bad)))
    assert (bad==0)==(label=='target')

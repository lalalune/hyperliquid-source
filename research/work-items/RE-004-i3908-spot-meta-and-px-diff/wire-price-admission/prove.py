"""Raw caller inputs, with fixed threshold witnesses derived from #115."""
import sys, struct, tempfile, subprocess as sp
from pathlib import Path
from collections import Counter
from itertools import product
q=Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0,str(q.parent/'perp-wire-grid'))
from check import elf, assets, md, capstone
print('capstone',capstone.__version__)
def code(a,*ranges):
    raw=elf.read(a,elf.ends[a]-a)
    print('FDE',hex(a),hex(elf.ends[a]),elf.sha(raw))
    ins={i.address:i for i in md.disasm(raw,a)}
    assert sum(i.size for i in ins.values())==len(raw)
    for i in ins.values():
        if not ranges or any(lo<=i.address<hi for lo,hi in ranges):
            print(hex(i.address),i.bytes.hex(),i.mnemonic,*i.op_str.split())
    return ins
def rip(i):
    return i.address+i.size+int.from_bytes(i.bytes[-4:],'little',signed=True)
caller=code(0x28946b0,(0x28946b0,0x28946f2),(0x28947a1,0x28947e7),
            (0x28948a0,0x28948aa),(0x289490f,0x2894919),(0x2894964,0x2894ab2),
            (0x2894ad6,0x2894b25),(0x2894bf5,0x2894bff),(0x2894c70,0x2894cc5),
            (0x2894d1c,0x2894d59),(0x2894df3,0x2894e4b))
assert elf.sha(elf.read(0x28946b0,0x8e4))=='ed1d3d6b31a5fde8727650467259488d30505923eb42d31309780e85d06a6745'
for a,b in [(0x28949db,0x25da0b0),(0x2894a69,0x2753840),(0x2894ca3,0x2891e00),
            (0x2894d54,0x276d0f0),(0x2894df8,0x2c6f290)]:
    assert caller[a].op_str==hex(b) and b in elf.ends
for a,b in [(0x28947ca,0x421a3c0),(0x2894e3c,0x4488300)]:
    slot=rip(caller[a])
    assert elf.rel[slot]==b
    print('RELATIVE',hex(slot),hex(b))
gate=code(0x2753840,(0x2753840,0x2753866),(0x27538d0,0x27538e4))
assert gate[0x275385a].op_str=='0x27538d0' and gate[0x27538d0].op_str=='word ptr [rbx], 0x62'
code(0x2891e00)
assert struct.unpack('<d',elf.read(rip(caller[0x2894c90]),8))==(0.1,)
def keys(a):
    parts=[elf.read(rip(i),16) for i in code(a).values() if i.mnemonic=='pcmpeqb']
    assert len(parts)==16 and all(b[4:]==bytes(12) for b in parts[::2])
    k=[y+x[:4] for x,y in zip(parts[::2],parts[1::2])]
    for b in k: print(hex(a),b.hex())
    return k
reduce_keys=keys(0x421a3c0)
exempt=keys(0x421a520)
assert len(set(reduce_keys+exempt))==16
rows=[]
want=[]
def case(tag='ok',*,owner=bytes(20),d=2,kind=2,sel=0,tr=100000,market=0,buy=0,red=0,
         client=None,px=100000,lots=1,dp=0,ds=0,dt=0,counter=6000,oracle=100000):
    row=bytearray([0xa5]*56)
    if kind==2: row[0]=sel
    else: struct.pack_into('<QB',row,0,tr*10**(d+2)+dt,market)
    row[9]=kind
    struct.pack_into('<QQIB',row,16,px*10**(d+2)+dp,lots*10**(8-d)+ds,110000,int(client is not None))
    if client is not None: row[37:53]=client
    row[53:55]=bytes((buy,red))
    rows.append(f'{row.hex()} {owner.hex()} {d} {counter} {oracle}\n')
    want.append(f'1a2 {px} {lots} {tr if kind!=2 else 0}' if tag=='ok' else tag)
for d,k,buy,m in product(range(7),[0,1,2],range(2),range(2)):
    opts=dict(d=d,kind=k,buy=buy,market=m)
    case(**opts)
    case('69',dp=1,ds=1,dt=1,**opts)
    case('6a',ds=1,dt=1,**opts)
    case('69' if k!=2 else '62',lots=0,dt=1,client=bytes(16),**opts)
    case('62',lots=0,client=bytes(16),**opts)
    case('84',lots=0,red=1,client=bytes(16),**opts)
    for j in range(16):
        case(lots=0,red=1,client=(1<<(8*j)).to_bytes(16,'little'),**opts)
    # At 100000 and table 1 the 10x ceiling is 5e12. A buy market
    # trigger reaches 110000. The sell shift remains below the limit.
    edge=5000000000000//(110000 if k!=2 and m and buy else 100000)
    case(lots=edge,**opts)
    case('6c 5000000',lots=edge+1,**opts)
    case('6d',oracle=2**64-1,**opts)
    case('63 50' if k==2 else 'ok',oracle=200000,**opts)
    case('63 50',px=50000,**opts)
for key in reduce_keys+exempt:
    for j in range(21):
        b=bytearray(key)
        if j<20:b[j]^=1
        case('19c' if b in reduce_keys else '69',owner=b,dp=1)
        case('ok' if b in exempt else '63 50',red=1,owner=b,px=50000)
        case('19c' if b in reduce_keys else 'ok',owner=b)
for s,c in product(range(5),[4999,5000,5999,6000]):
    inactive=f'78 {int(c>=5000)}' if c<6000 else 'ok'
    case('85' if s==4 else inactive if s else 'ok',sel=s,counter=c)
    case(inactive,kind=1,counter=c,market=1)
    case('85' if s==4 else '6c 500000' if s in (1,3) else 'ok',lots=5000001,sel=s)
case('c8 9',kind=0,tr=100001,oracle=2**64-1)
case('c8 0',px=100001,counter=0)
case('84',kind=0,tr=100001,client=bytes(16))
case('6c 5000000',kind=1,buy=1,market=1,lots=46000000)
case(kind=1,buy=0,market=1,lots=46000000)
# A lower limit exposes the additional tick on the sell path.
for d in range(7):
    edge=5000000000000//90001
    case(kind=0,buy=0,market=1,px=80000,lots=edge,d=d)
    case('6c 5000000',kind=0,buy=0,market=1,px=80000,lots=edge+1,d=d)
    case(kind=0,buy=0,market=0,px=80000,lots=edge+1,d=d)
data=''.join(rows).encode()
print('cases',len(rows),elf.sha(data),Counter(w.split()[0] for w in want))
for name in ('src/perp_admission.rs','src/perp_admission/wire.rs','src/perp_grid.rs','src/perp_notional.rs',
             'src/perp_notional/tier.rs','src/meta/relative.rs','Cargo.lock'):
    print(name,elf.sha((assets/name).read_bytes()))
with tempfile.TemporaryDirectory(dir='work') as t:
    for mode in ('debug','release'):
        lib = Path(t)/mode
        opts = ['--offline','--locked','--manifest-path',assets/'Cargo.toml','--target-dir',t]
        if mode=='release': opts.append('--release')
        for op in ('build','test'):
            log = sp.check_output(['cargo',op,'--quiet',*opts],text=True)
            for line in log.splitlines():
                if line.startswith('test result'): print(mode,line.split('; finished')[0])
        sp.run(['rustc','-O','--edition=2024','--extern',f'node115_assets={lib}/libnode115_assets.rlib',
                '-L',f'dependency={lib}/deps',q/'run.rs','-o',Path(t)/'run'],check=True)
        out = sp.check_output([Path(t)/'run'],input=data)
        for i,(got,w) in enumerate(zip(out.decode().splitlines(),want,strict=True)):
            assert got == w,(rows[i],got,w)
        print(mode,len(want),'matched',elf.sha(out))

        if mode=='release':
            for offset in (8,9,16,24,36,53,54,"plain"):
                altered=[]
                for row in rows:
                    raw,rest=row.split(' ',1)
                    buf=bytearray.fromhex(raw)
                    if offset=="plain":
                        buf[9]=0
                    elif offset!=9 or buf[9]!=2:
                        buf[offset]^=1
                    altered.append(buf.hex()+' '+rest)
                bad=sp.check_output([Path(t)/'run'],input=''.join(altered).encode())
                count=sum(a!=b for a,b in zip(out.splitlines(),bad.splitlines(),strict=True))
                assert (count==0)==(offset==9)
                print('flipped byte',offset,count)

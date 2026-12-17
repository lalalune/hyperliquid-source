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
caller=code(0x28946b0,(0x28946b0,0x2894874),(0x2894cd0,0x2894cdd))
slot=rip(caller[0x2894703])
assert slot==0x64e5b38 and elf.rel[slot]==0x46aac00
print('RELATIVE',hex(slot),hex(elf.rel[slot]))
resolver=code(elf.rel[slot])
assert elf.sha(elf.read(0x46aac00,0x22e))=="9be82a6d47bf4eedbb4ca8d9f9be69f7bea12c14fc34b8d7972b8e7801868354"
assert elf.sha(elf.read(0x28946b0,0x8e4))=="ed1d3d6b31a5fde8727650467259488d30505923eb42d31309780e85d06a6745"
assert elf.ends[0x46aac00]==0x46aae2e
for i in resolver.values():
    if i.mnemonic=='call' and 'rip' in i.op_str:
        print('RELATIVE',hex(rip(i)),hex(elf.rel[rip(i)]))
assert resolver[0x46aac29].op_str=='0x46aa570'
rows=[]
want=[]
def case(ext,expected,n=9990,d=0,lots=1):
    b=bytearray(56)
    b[9]=2
    struct.pack_into('<QQI',b,16,100000*10**(d+2),lots*10**(8-d),ext)
    rows.append(f'{n} {b.hex()}\n')
    want.append(expected)
# Frozen namespace transitions and fixture forward/reverse pairs.
for ext,result in [(9999,'64 9999'),(10000,'67 0'),(10001,'195 1'),(109999,'195 99999'),
                   (99999999,'64 99899999'),(100000000,'195 100000000'),
                   (100000070,'67 100000070'),(100000071,'67 100000071'),
                   (100000072,'195 100000072'),(4294967295,'195 4294967295')]:
    case(ext,result)
for dex in range(9990):
    base=dex*10000
    external=base+(100000 if dex else 0)
    case(external,f'64 {base}',dex)
    case(external+2,f'64 {base+2}')
    for local in (0,1):
        # Native reciprocal quotient and remainder, every accessible DEX.
        a=base+local
        assert a*0xd1b71759>>45==dex
        d=(dex+local)%7
        case(external+local,f'1a2 {a} 100000 1',d=d)
        case(external+local,'6c 5000000' if (dex+local)%2==0 else f'1a2 {a} 100000 50000001',d=d,lots=50000001)
data=''.join(rows).encode()
print('inputs',elf.sha(data),'expected',Counter(w.split()[0] for w in want))
with tempfile.TemporaryDirectory(dir='work') as t:
    for mode in ('debug','release'):
        lib = Path(t)/mode
        opts = ['--offline','--locked','--manifest-path',assets/'Cargo.toml','--target-dir',t]
        if mode=='release': opts.append('--release')
        for op in ('build','test'):
            log = sp.check_output(['cargo',op,'--quiet',*opts],text=True)
            for line in log.splitlines():
                if line.startswith('test result'): print(mode,line.split('; finished')[0])
        sp.run(['cargo','build','--quiet','--offline','--locked','--manifest-path','src/node115-order-group-admission/Cargo.toml','--target-dir',t]+(['--release'] if mode=='release' else []),check=True)
        sp.run(['rustc','-O','--edition=2024','--extern',f'node115_assets={lib}/libnode115_assets.rlib',
                '--extern',f'node115_order_group_admission={lib}/libnode115_order_group_admission.rlib',
                '-L',f'dependency={lib}/deps',q/'run.rs','-o',Path(t)/'run'],check=True)
        out = sp.check_output([Path(t)/'run'],input=data)
        for i,(got,w) in enumerate(zip(out.decode().splitlines(),want,strict=True)):
            assert got == w,(rows[i],got,w)
        print(mode,len(want),'matched',elf.sha(out))

        altered=[]
        for line in rows:
            n,h=line.split()
            b=bytearray.fromhex(h)
            b[32]^=2
            altered.append(f'{n} {b.hex()}\n')
        bad=sp.check_output([Path(t)/'run'],input=''.join(altered).encode())
        diff=sum(x!=y for x,y in zip(out.splitlines(),bad.splitlines(),strict=True))
        assert diff>=39960
        print('row+32 XOR 2 changed',diff)

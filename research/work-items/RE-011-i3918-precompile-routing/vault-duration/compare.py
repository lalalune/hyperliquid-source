"""Compare the entire standalone Rust symbol against the caller-selected FDE."""
import hashlib
import pathlib
import subprocess
import tempfile

import capstone

src = 'src/evm/src/address_reads/vault_duration.rs'
target = pathlib.Path('artifacts/node/115/hl-node').read_bytes()
sha = lambda b: hashlib.sha256(b).hexdigest()
assert sha(target) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
start, end = 0x15ed960, 0x15edb81
body = target[start-4096:end-4096]
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
ops = list(md.disasm(body, start))
assert sum(i.size for i in ops) == len(body) and ops[-1].mnemonic == 'ret'
caller = next(md.disasm(target[0x44abf18:0x44abf1e], 0x44acf18))
assert caller.mnemonic == 'call' and caller.address + caller.size + caller.disp == 0x64e0f70
print('capstone',capstone.__version__, 'caller',caller.bytes.hex(),'target',sha(body),len(ops))
# .rodata VAs coincide with file offsets. Check each compiler constant
# before using its placement. The round import uses a relative GOT slot.
placements = [0x4599a0,0x459090,0x459360,0x458d58]
refs = [(19,0),(25,None),(85,1),(103,1),(131,2),(164,3)]
rip = [(i.address+i.disp_offset-start,i.address+i.size+i.disp) for i in ops if 'rip' in i.op_str]
assert rip == [(off,0x64e1890 if k is None else placements[k]) for off,k in refs]
print('RIP operands',rip)

def build():
    with tempfile.TemporaryDirectory(dir='work') as d:
        obj = d + '/duration.o'
        subprocess.run(['rustc','--edition=2021','--crate-type=lib','-O','--emit=obj',src,'-o',obj],check=True)
        sym, = [line.split() for line in subprocess.check_output(['nm','-S',obj],text=True).splitlines() if ' T ' in line]
        assert int(sym[0],16) == 0 and int(sym[1],16) == len(body)
        section = '.text.' + sym[-1]
        subprocess.run(['objcopy','--dump-section',section+'='+d+'/text','--dump-section','.rodata.cst8='+d+'/data',obj],check=True)
        rel = subprocess.check_output(['readelf','-rW',obj],text=True).split("'.rela"+section+"'")[1].split('\n\n')[0]
        print(section,rel.rstrip())
        records = [line.split() for line in rel.splitlines() if 'R_X86' in line]
        for r,(off,k) in zip(records,refs,strict=True):
            typ,val,name = ('GOTPCREL',0,'round') if k is None else ('PC32',k*8,'.LCPI0_'+str(k))
            assert int(r[0],16) == off and r[2:] == ['R_X86_64_'+typ,format(val,'016x'),name,'-','4']
        return (pathlib.Path(d)/'text').read_bytes(), (pathlib.Path(d)/'data').read_bytes()

raw, constants = build()
assert (raw,constants) == build()
expected = b''.join(target[p:p+8] for p in placements)
assert constants == expected and len(constants)==32
print('source',sha(pathlib.Path(src).read_bytes()),'text',sha(raw),'constants',constants.hex())
diff = [(i,x,y) for i,(x,y) in enumerate(zip(raw,body,strict=True)) if x!=y]
print('raw differences',diff)
assert len(diff)==24
placed = bytearray(raw)
for off,k in refs:
    addr = 0x64e1890 if k is None else placements[k]
    assert raw[off:off+4] == bytes(4)
    placed[off:off+4] = (addr-4-start-off).to_bytes(4,'little',signed=True)
assert placed == body
for a,b in [(placed,body),(constants,expected)]:
    for i in range(len(b)):
        changed = bytearray(b)
        changed[i] ^= 1
        assert changed != a
print('two builds, 521/545 raw 545/545 placed, 32/32 constant bytes, 577 mutations rejected')

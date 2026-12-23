"""Compare the entire standalone Rust symbol against the caller-selected FDE."""
import hashlib
import pathlib
import subprocess
import tempfile

import capstone

src = 'src/evm/src/address_reads/vault_user_index.rs'
target = pathlib.Path('artifacts/node/115/hl-node').read_bytes()
sha = lambda b: hashlib.sha256(b).hexdigest()
assert sha(target) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
start, end = 0x45578e0, 0x4557acc
body = target[start-4096:end-4096]
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
ops = list(md.disasm(body, start))
assert sum(i.size for i in ops) == len(body) and ops[-1].mnemonic == 'ret'
caller = next(md.disasm(target[0x44aceb2-4096:][:5], 0x44aceb2))
assert caller.mnemonic == 'call' and caller.operands[0].imm == start
print('capstone', capstone.__version__, 'caller', caller.bytes.hex(), 'target', sha(body), len(ops))
assert [(i.address, i.op_str) for i in ops if i.mnemonic == 'call' and not i.disp_size] == [(0x45579ce, 'rbp')]
calls = [i for i in ops if i.disp_size and 'rip' in i.op_str]
fields = [i.address + i.disp_offset - start for i in calls]
assert fields == [68, 189, 281, 400, 445]
for i in calls:
    assert i.bytes[:2].hex() in ('ff15','488b') and i.disp_size == 4
    assert i.address + i.size + i.disp == 0x64dfb50

def build():
    with tempfile.TemporaryDirectory(dir='work') as d:
        obj, raw = d + '/index.o', d + '/body'
        subprocess.run(['rustc','--edition=2021','--crate-type=lib','-O','--emit=obj',src,'-o',obj],check=True)
        sym, = [line.split() for line in subprocess.check_output(['nm','-S',obj],text=True).splitlines() if ' T ' in line]
        assert int(sym[0],16) == 0 and int(sym[1],16) == len(body)
        section = '.text.' + sym[-1]
        subprocess.run(['objcopy','--dump-section',section+'='+raw,obj],check=True)
        rel = subprocess.check_output(['readelf','-rW',obj],text=True).split("'.rela"+section+"'")[1].split('\n\n')[0]
        print(section, rel.rstrip())
        records = [line.split() for line in rel.splitlines() if 'R_X86' in line]
        assert [int(r[0],16) for r in records] == fields
        assert all(r[2:] == ['R_X86_64_GOTPCREL','0000000000000000','memcmp','-','4'] for r in records)
        return pathlib.Path(raw).read_bytes()

def resolve(raw):
    result = bytearray(raw)
    for off in fields:
        assert raw[off:off+4] == bytes(4)
        result[off:off+4] = (0x64dfb50 - 4 - (start + off)).to_bytes(4,'little',signed=True)
    return result

a, b = build(), build()
assert a == b and len(a) == len(body)
print('source', sha(pathlib.Path(src).read_bytes()), 'object text', sha(a))
print('raw differences', [(i,x,y) for i,(x,y) in enumerate(zip(a,body)) if x != y])
assert resolve(a) == body
for pos in range(len(body)):
    damaged = bytearray(body)
    damaged[pos] ^= 1
    assert resolve(a) != damaged
print('two builds, resolved equality 492/492, 492 mutations rejected')

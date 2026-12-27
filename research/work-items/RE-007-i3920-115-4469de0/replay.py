"""Run from the repository root with python3 -I. Only the local Rust tests run."""
import hashlib
from pathlib import Path
from struct import pack, unpack_from
import subprocess
import tempfile
import capstone as cs

here = Path(__file__).resolve().parent
sha = lambda data: hashlib.sha256(data).hexdigest()
digest = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('RE-007-i3920-115-4469de0', digest, 'Capstone', cs.__version__)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ops = {}
with open('artifacts/node/115/hl-node', 'rb') as f:
    h = hashlib.sha256()
    for part in iter(lambda: f.read(1 << 20), b''):
        h.update(part)
    if h.hexdigest() != digest:
        raise ValueError('unexpected node')
    for off, start, end in [(0x5fded8, 0x4469de0, 0x446a859),
                            (0x5b9760, 0x3d71740, 0x3d71a56),
                            (0x56cbb4, 0x37c3570, 0x37c3748)]:
        pc = 0xca6ed8 + off + 8
        f.seek(pc)
        delta, size = unpack_from('<iI', f.read(8))
        assert (pc + delta, size) == (start, end - start)
        print('FDE', hex(start), hex(end))
    for start, end in [(0x2c46c9a,0x2c46d28),(0x4469eca,0x4469ed3),
                       (0x4469fd1,0x4469ffc),(0x446a0b4,0x446a104),
                       (0x446a168,0x446a203),(0x3d71740,0x3d71786),
                       (0x3d717c0,0x3d717d7),(0x3d71844,0x3d718bd),
                       (0x3d71930,0x3d71946),(0x3d719af,0x3d719b7),
                       (0x37c3570,0x37c35c5),(0x37c3626,0x37c3648),
                       (0x37c366c,0x37c3671),(0x37c36af,0x37c36b8),
                       (0x37c36f9,0x37c3718)]:
        f.seek(start - 0x1000)
        raw = f.read(end - start)
        print(hex(start), hex(end), sha(raw))
        for ins in md.disasm(raw, start):
            ops[ins.address] = ins
            print(f'{ins.address:x} {ins.mnemonic} {ins.op_str}'.rstrip())
        assert ins.address + ins.size == end

def disp(addr):
    return ops[addr].operands[-1].mem.disp

assert ops[0x446a1c4].operands[0].imm == 0x3d71740
assert all(ops[a].operands[0].imm == 0x37c3570 for a in (0x3d717c3,0x3d71933))
assert ops[0x446a0d2].mnemonic == 'jno' and ops[0x446a0e6].mnemonic == 'je'
base = ops[0x2c46c9a].operands[1].imm
fields = [base + disp(a) for a in (0x446a0c5,0x446a0d4,0x446a0ef,0x446a0e8)]
assert fields == [0x378,0x380,0x388,0x390]
length = disp(0x37c363b)
stride = ops[0x37c36f9].operands[1].mem.scale
keys = ops[0x37c36fd].operands[1].imm
status = disp(0x37c3701)
assert (length, stride, keys, status) == (98,8,8,100)
assert all(ops[a].operands[1].imm == 0 for a in (0x3d717cd,0x3d71941))
data = bytearray()
wrong_status = wrong_order = wrong_count = 0
for n in range(-1,12):
    for mask in range(1 << max(n,0)):
        # Unused fields poisoned to expose accidental reads.
        root = 4096 if n >= 0 else 0
        header = pack('<4Q', 1 << 63, root, 0 if root else 13, n if root else 7)
        node = bytearray(112)
        node[length:length+2] = pack('<H',max(n,0))
        for i in range(11):
            v = (1 << 63) + i if i >= 5 else i
            node[keys+i*stride:keys+(i+1)*stride] = pack('<Q',v)
            node[status+i] = (2,255,128)[i%3] if mask >> i & 1 else 0
        # Manually traced iterator state. The first next initializes the cursor.
        remaining = unpack_from('<Q',header,24)[0] if root else 0
        cursor, hits, result = 0, bytearray(11), []
        while remaining:
            remaining -= 1
            assert cursor < unpack_from('<H',node,length)[0]
            p = keys + stride*cursor
            if node[status+cursor] == 0:
                hits[cursor] = 1
                result.append(node[p:p+stride])
            cursor += 1
        data.extend(header + node + bytes([len(result)]) + hits + b''.join(result))
        wrong_status += any(node[status+i] and not node[status+i]&1 for i in range(n))
        wrong_order += len(result) > 1
        wrong_count += not root
print('cases=4096 membership=45056 fixtures_sha256', sha(data))
print('divergent cases: bit-only status', wrong_status, 'reverse', wrong_order,
      'unconditional count', wrong_count)
assert min(wrong_status,wrong_order,wrong_count) > 0
rust = ['rustup','run','1.95.0','rustc']
print(subprocess.check_output(rust+['-V'],text=True).strip(), 'source', sha((here/'leaf.rs').read_bytes()))
with tempfile.TemporaryDirectory() as tmp:
    out = Path(tmp).resolve()
    flags = rust + ['--edition=2021','-Copt-level=3','-Coverflow-checks=yes']
    obj = out/'leaf.o'
    def build():
        subprocess.run(flags+['--crate-type=lib','--target=x86_64-unknown-linux-gnu',
                              '--emit=obj','leaf.rs','-o',obj],cwd=here,check=True)
        return sha(obj.read_bytes())
    first, second = build(), build()
    print('Linux object builds',first,second)
    assert first == second
    exe = out/'leaf_test'
    subprocess.run(flags+['--test','leaf.rs','-o',exe],cwd=here,check=True)
    run = subprocess.run([exe,'--test-threads=1'],input=data,stdout=subprocess.PIPE,check=True)
    print(run.stdout.decode().split('; finished in')[0].strip())

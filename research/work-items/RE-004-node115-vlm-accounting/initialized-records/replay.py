"""Compare complete constructor bodies and statically evaluate their output stores."""
import capstone as cs
from hashlib import sha256
from pathlib import Path
import struct
import subprocess
import tempfile

assert __debug__
src = Path('src/node115-fees/src/vlm/defaults.rs')
b = Path('artifacts/node/115/hl-node').read_bytes()
digest = sha256(b).hexdigest()
assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('RE-004 #3913 node #115', digest, 'source', sha256(src.read_bytes()).hexdigest())
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def run(*cmd):
    return subprocess.check_output(cmd, text=True)


print('capstone', cs.__version__, run('python3', '-V'), run('rustc', '-vV'),
      run('objdump', '-v').splitlines()[0])
rel = {a: dst for a, kind, dst in struct.iter_unpack('<QQq', b[0x6be8:0x16a8b0]) if kind == 8}


def build():
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        obj = Path(tmp) / 'defaults.o'
        run('rustc', '--edition', '2024', '-O', '--crate-type', 'lib', '--emit=obj', src, '-o', obj)
        data = obj.read_bytes()
        print('object', sha256(data).hexdigest())
        rows = run('objdump', '-h', obj).splitlines()
        assert 'RELOCATION RECORDS FOR [.text.' not in run('objdump', '-r', obj)
        bodies = {}
        for name in ['spot_default', 'perp_default']:
            row, = [r.split() for r in rows if '.text.' in r and name in r]
            start, size = int(row[5], 16), int(row[2], 16)
            print(row[1], 'file', hex(start), size)
            bodies[name] = data[start:start+size]
        return bodies


def stores(raw, va):
    ins = list(md.disasm(raw, va))
    assert sum(i.size for i in ins) == len(raw)
    assert (ins[0].mnemonic, ins[0].op_str) == ('mov', 'rax, rdi')
    assert ins[-1].mnemonic == 'ret'
    zero = False
    out = {}
    for i in ins[1:-1]:
        if i.mnemonic == 'xorps' and i.op_str == 'xmm0, xmm0':
            zero = True
            continue
        dst, value = i.operands
        assert dst.type == cs.CS_OP_MEM and i.reg_name(dst.mem.base) == 'rdi'
        assert not dst.mem.index and not dst.mem.segment
        if i.mnemonic == 'movups':
            assert zero and value.type == cs.CS_OP_REG and i.reg_name(value.reg) == 'xmm0'
            val = bytes(16)
        else:
            assert i.mnemonic == 'mov' and value.type == cs.CS_OP_IMM
            val = value.imm.to_bytes(dst.size, 'little')
        for j, byte in enumerate(val, dst.mem.disp):
            assert j not in out
            out[j] = byte
    return out


def compare():
    bodies = build()
    assert bodies == build()
    for name, slot, fde, va, size, written in [
        ('spot_default', 0x64fd958, 0xe59160, 0x3d25c00, 50, 80),
        ('perp_default', 0x64fda80, 0xec4d50, 0x44e9f40, 77, 116),
    ]:
        delta, extent = struct.unpack_from('<iI', b, fde+8)
        assert rel[slot] == fde+8+delta == va and extent == size
        print(name, 'R_X86_64_RELATIVE', hex(slot), hex(va), 'FDE', hex(fde), size)
        target = b[va-4096:va-4096+size]
        compiled = bodies[name]
        for label, raw in [('target', target), ('rust', compiled)]:
            print(label, len(raw), sha256(raw).hexdigest(), raw.hex())
        expected = stores(target, va)
        assert set(expected) == set(range(written)) and stores(compiled, 0) == expected
        assert (compiled == target) if written == 80 else len(compiled) == 65
        print('raw equal', compiled == target, 'initialized', bytes(expected[i] for i in range(written)).hex())
        bad = bytearray(compiled)
        bad[compiled.index(bytes.fromhex('48c74708'))+4] ^= 1
        assert stores(bytes(bad), 0) != expected
        print('changed +8 immediate detected')


if __name__ == '__main__':
    compare()

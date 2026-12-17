"""Resolve every RIP operand of the five shared helpers, starting at settlement."""
from hashlib import sha256
from pathlib import Path
import subprocess
import sys
import capstone as cs

sys.path.insert(0, 'tools')
import bole_rate115 as elf

digest = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('node #115', digest, 'capstone', cs.__version__)
node = elf.load_image(expected=digest)
rust = elf.Image(Path(sys.argv[1]).read_bytes())
nm = subprocess.check_output(['nm', '-S', sys.argv[1]], text=True).splitlines()
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def symbol(end):
    line, = [s for s in nm if s.endswith(end)]
    print(line)
    return int(line.split()[0], 16)


def read(img, va, n):
    pos = img.offset(va)
    return img.blob[pos:pos+n]


def decode(img, va):
    a, b = img.exact_fde(va)
    assert a == va
    code = read(img, a, b-a)
    ins = {i.address: i for i in md.disasm(code, a)}
    assert sum(i.size for i in ins.values()) == len(code)
    print('FDE', hex(a), hex(b), sha256(code).hexdigest(), code.hex())
    return ins


def rip(i):
    assert i.disp_size == 4 and 'rip' in i.op_str
    return i.address + i.size + i.disp


def entry(img, va, guards, expected):
    ins = decode(img, va)
    calls = {}
    for offset, op, name in guards:
        branch = ins[va+offset]
        assert branch.mnemonic == op
        tail = branch.operands[0].imm
        if op == 'jno':
            # Untimed overflow falls through to the unconditional jump.
            jmp = ins[branch.address+branch.size]
            assert jmp.mnemonic == 'jmp'
            tail = jmp.operands[0].imm
        load = ins[tail]
        assert load.mnemonic == 'lea'
        assert load.op_str.startswith('rdx,' if name == 'bounds' else 'rdi,')
        loc = rip(load)
        path, line, col = img.location(loc, img.relative())
        assert (path, line, col) == expected[name]
        call = ins[tail+load.size]
        while call.mnemonic == 'mov':
            call = ins[call.address+call.size]
        assert call.mnemonic == 'call'
        slot = rip(call)
        dest = img.relative()[slot]
        assert calls.setdefault(name, dest) == dest
        print(name, op, *map(hex, (branch.address, tail, loc, call.address, slot, dest)),
              read(img, loc, 24).hex(), path, line, col)
    return calls


target = entry(node, 0x4205370, [
    (0x2d3, 'jae', 'bounds'), (0x2f6, 'js', 'range'), (0x300, 'jo', 'range'),
    (0x739, 'jae', 'bounds'), (0x75c, 'js', 'range'), (0x766, 'jno', 'range')],
    {'range': ('l1/src/clearinghouse/position_map.rs', 274, 61),
     'bounds': ('l1/src/clearinghouse/oracle/oracle.rs', 438, 18)})
path = str(Path(sys.argv[2]))
compiled = entry(rust, symbol(' checked_notional'), [
    (0x25, 'jae', 'bounds'), (0x3b, 'js', 'range'), (0x41, 'jo', 'range')],
    {'range': (path, 12, 10), 'bounds': (path, 5, 17)})

names = {'range': 'option13unwrap_failed', 'bounds': '18panic_bounds_check',
         'panic': '9panicking5panic', 'fmt': '9panicking9panic_fmt',
         'decimal': 'impjNtB9_7Display3fmt', 'pad': '9Formatter12pad_integral',
         'unwind': '17rust_begin_unwind'}
local = {name: symbol(suffix) for name, suffix in names.items()}
assert all(local[k] == v for k, v in compiled.items())
native = dict(range=0x1680c10, bounds=0x1680cbf, panic=0x1680e60, fmt=0x1680e80,
              decimal=0x1689420, pad=0x167e9d0, unwind=0x5c826c0)
assert all(native[k] == v for k, v in target.items())
edges = {'range': ['unwrap_text', 'panic'], 'panic': ['fmt'],
         'bounds': ['decimal', 'template', 'fmt'], 'decimal': ['digits', 'pad'],
         'fmt': ['unwind']}
data = {'unwrap_text': b'called `Option::unwrap()` on a `None` value',
        'template': b' index out of bounds: the len is \xc0\x12 but the index is \xc0\x00',
        'digits': ''.join(f'{i:02}' for i in range(100)).encode()}


def check(img, symbols, key, mutation=None):
    va = symbols[key]
    ins = decode(img, va)
    code = bytearray(b''.join(i.bytes for i in ins.values()))
    refs = [i for i in ins.values() if 'rip' in i.op_str]
    for i, name in zip(refs, edges[key], strict=True):
        off = i.address-va+i.disp_offset
        dest = rip(i)
        if name in data:
            assert i.mnemonic == 'lea'
            value = read(img, dest + int(mutation == name), len(data[name]))
            assert value == data[name], (name, value)
            print('literal', name, hex(dest), len(value), value.hex())
        else:
            actual = img.relative()[dest] + int(mutation == name)
            assert actual == symbols[name]
            print('edge', name, hex(dest), hex(actual))
        print('mask', key, off, off+4)
        code[off:off+4] = bytes(4)
    return code


for key in edges:
    a = check(node, native, key)
    b = check(rust, local, key)
    assert a == b
    print('equal', key, len(a)-4*len(edges[key]), len(a), sha256(a).hexdigest())

for key, change in [('bounds', 'template'), ('bounds', 'decimal'), ('decimal', 'digits'),
                    ('panic', 'fmt')]:
    try:
        check(node, native, key, change)
    except AssertionError:
        print('detected', key, change)
    else:
        raise RuntimeError('undetected shift')

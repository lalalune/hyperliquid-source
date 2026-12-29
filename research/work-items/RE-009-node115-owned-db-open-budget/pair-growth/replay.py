"""Static #115 family collector growth comparison. Run only Rust stub tests."""
import hashlib
import io
from pathlib import Path
import struct
import subprocess as sp
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

assert __debug__
here = Path(__file__).resolve().parent
node = Path('artifacts/node/115/hl-node')
raw = node.read_bytes()


def sha(data):
    return hashlib.sha256(data).hexdigest()


assert sha(raw) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('RE-009 #3910 storage Linux x86-64 node #115', sha(raw))
print('pyelftools', elftools.__version__, 'capstone', capstone.__version__)
for cmd in [['rustc', '-Vv'], ['readelf', '--version']]:
    print(sp.check_output(cmd, text=True).strip())
print('grow.rs', sha((here/'grow.rs').read_bytes()))
va = 0x5c414d0
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def body(a):
    entry = next(line for line in Path('work/index/node-115-fde.tsv').read_text(encoding="utf-8").splitlines()
                 if line.startswith(hex(a)+'\t'))
    print(entry)
    _, end, size, section, fde, *_ = entry.split('\t')
    off = int(fde, 16)+8
    delta, length = struct.unpack_from('<iI', raw, off)
    assert off+delta == a and a+length == int(end, 16) and length == int(size)
    assert section == '.text'
    return raw[a-4096:a-4096+length]


def decode(a, start, stop):
    b = body(a)
    instructions = list(md.disasm(b, a))
    assert sum(i.size for i in instructions) == len(b)
    for i in instructions:
        if start <= i.address < stop:
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or '-')
    return {i.address:i for i in instructions}


for a, start, call, target in [(0x5c416e0, 0x5c417d2, 0x5c417e2, 0x5c415c0),
                               (0x5c415c0, 0x5c415c0, 0x5c4161f, va)]:
    ins = decode(a, start, 0x5c4164e if target == va else call+5)
    assert ins[call].mnemonic == 'call' and ins[call].operands[0].imm == target
target = body(va)
assert len(target) == 233
print('target', sha(target), target.hex())
prior = (here.parent/'pair-collector/offline.log').read_text(encoding="utf-8").splitlines()[-1]
assert prior.startswith('unmatched finish_grow 266 ') and prior.endswith('233 '+sha(target))
print('prior packet', prior)
ins = decode(va, va, va+233)
bindings = {'aligned_resize': (111, 0x64df580, 0x635a790),
            'plain_resize': (125, 0x64df588, 0x635a7a0),
            'mallocx': (168, 0x64df590, 0x63577f0),
            'plain_allocate': (179, 0x64df480, 0x6355830)}
slots = {int(a, 16):int(d, 16)
         for line in sp.check_output(['readelf', '-Wr', node], text=True).splitlines()
         if 'R_X86_64_RELATIVE ' in line for a, _, _, d in [line.split()]}
for name, (k, slot, dest) in bindings.items():
    i = ins[va+k-2]
    assert i.mnemonic == 'call' and i.bytes[:2] == b'\xff\x15'
    assert i.address+i.size+i.disp == slot and slots[slot] == dest
    print(name, 'RELATIVE', hex(slot), hex(dest), sha(body(dest)))
jump = decode(0x635a790, 0x635a790, 0x635a79b)[0x635a796]
assert jump.mnemonic == 'jmp' and jump.operands[0].imm == 0x6350210

with tempfile.TemporaryDirectory(dir='work') as t:
    root = Path(t)
    (root/'grow.rs').write_bytes((here/'grow.rs').read_bytes())
    cmd = ['rustc', '--edition=2021', '-O']
    for args in [['--emit=obj', '--crate-type=lib', 'grow.rs'], ['--test', 'grow.rs']]:
        print(*cmd, *args)
        sp.run(cmd+args, cwd=root, check=True)
    result = sp.check_output(['./grow', '--exact', 'tests::reserve_edges'], cwd=root, text=True)
    assert '1 passed; 0 failed' in result
    print(result.split('finished in')[0].strip())
    obj = ELFFile(io.BytesIO((root/'grow.o').read_bytes()))

source = obj.get_section_by_name('.text.grow').data()
assert len(source) == len(target)
print('source', sha(source), source.hex())
placed = bytearray(source)
seen = set()
for r in obj.get_section_by_name('.rela.text.grow').iter_relocations():
    sym = obj.get_section_by_name('.symtab').get_symbol(r['r_info_sym'])
    k, slot, _ = bindings[sym.name]
    assert sym['st_shndx'] == 'SHN_UNDEF' and sym.name not in seen
    seen.add(sym.name)
    assert (r['r_offset'], r['r_info_type'], r['r_addend']) == (k, 9, -4)
    assert source[k:k+4] == bytes(4)
    print('GOTPCREL', k, sym.name, -4, hex(slot))
    struct.pack_into('<i', placed, k, slot-va-k-4)
assert seen == bindings.keys()
for label, b in [('raw', source), ('placed', placed)]:
    diff = [k for k, (x, y) in enumerate(zip(b, target, strict=True)) if x != y]
    print(label, len(b)-len(diff), '/', len(b), 'differences', diff)
assert placed == target
for k in range(len(placed)):
    bad = placed.copy()
    bad[k] ^= 1
    assert bad != target
for k, slot in [(111, 0x64df588), (179, 0x64df590)]:
    bad = placed.copy()
    struct.pack_into('<i', bad, k, slot-va-k-4)
    assert bad != target
    print('rejected wrong slot', k, hex(slot))
print('rejected 233 byte mutations')

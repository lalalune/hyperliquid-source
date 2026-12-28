from hashlib import sha256
from pathlib import Path
from struct import unpack
import capstone
import elftools
from elftools.elf.elffile import ELFFile

artifact = Path('artifacts/node/115/hl-node')
digest = sha256(artifact.read_bytes()).hexdigest()
assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('node115', digest, 'capstone', capstone.__version__, 'pyelftools', elftools.__version__)
stream = artifact.open('rb')
elf = ELFFile(stream)
segments = [s for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD']


def read(addr, size):
    for s in segments:
        offset = addr - s['p_vaddr']
        if 0 <= offset and offset + size <= s['p_filesz']:
            stream.seek(s['p_offset'] + offset)
            return stream.read(size)
    raise ValueError(hex(addr))


decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoder.detail = True
bounds = {}
for line in Path('work/index/node-115-fde.tsv').read_text(encoding="utf-8").splitlines()[1:]:
    start, end = line.split('\t', 2)[:2]
    bounds[int(start, 16)] = int(end, 16)
sites = {
    0x2ad918a: 0x64e7378, 0x2ad9197: 0x64e7380,
    0x2ad9269: 0x2a0e110, 0x2ad965e: 0x64e6f68,
    0x2ad9768: 0x64e09e0, 0x2adbd48: 0x2a0e680,
    0x5d34c74: 0x60b2170,
}
for start in [0x2ad7140, 0x2a0e680, 0x5d34c70, 0x60b2170]:
    end = bounds[start]
    print(f'FDE {start:x}..{end:x}')
    for ins in decoder.disasm(read(start, end-start), start):
        a = ins.address
        if a in sites:
            op = ins.operands[0]
            dest = (op.imm if op.type == capstone.x86.X86_OP_IMM
                    else a + ins.size + op.mem.disp)
            assert dest == sites.pop(a)
        elif not (0x2ad9655 <= a < 0x2ad965e or a in (0x2ad9185, 0x2adb052)
                  or start == 0x60b2170 or (start == 0x2a0e680 and a in (0x2a0e697, 0x2a0e6a9, 0x2a0e6c2))):
            continue
        print(f"{a:x} {ins.mnemonic} {ins.op_str}".rstrip())
assert not sites
for addr in [0x459960, 0x4591d8]:
    print(f'{addr:x}', unpack('<II', read(addr, 8)))

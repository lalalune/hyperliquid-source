"""Static comparison for the two dispatcher cleanup sites. Run from repo root."""
import hashlib
import io
import re
import subprocess
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
root = Path(__file__).parent
node = Path('artifacts/node/115/hl-node')
digest = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
data = node.read_bytes()
if not (hashlib.sha256(data).hexdigest() == digest):
    raise AssertionError()
print(digest, capstone.__version__, elftools.__version__)
elf = ELFFile(io.BytesIO(data))
run = subprocess.check_output
for cmd in [['rustc', '-Vv'], ['readelf', '--version']]:
    print(run(cmd, text=True).strip().split('Copyright')[0].strip())
frames = run(['readelf', '-wf', node], text=True)
relocs = run(['readelf', '-rW', node], text=True)
if not (node.read_bytes() == data):
    raise AssertionError()
base = 0x2abe430
parent = 0x2ae1690
fde = {}
for start, end in [(base, base+53), (parent, 0x2ae27b2), (0x2cd8370, 0x2cd83af),
                   (0x2ab8830, 0x2ab89ef), (0x5cfc620, 0x5cfc6e6), (0x1680cab, 0x1680cbf)]:
    line, = re.findall(rf'^\w+ .* FDE .* pc={start:016x}\.\.{end:016x}$', frames, re.M)
    print(line)
    fde[start] = elf.get_section_by_name('.eh_frame')['sh_addr'] + int(line.split()[0], 16)

def window(va, length):
    off, = elf.address_offsets(va, length)
    return data[off:off+length]

def lsda(start):
    # Both zPLR FDEs have a four-byte PC-relative LSDA field.
    field = fde[start] + 17
    if not (window(field-1, 1) == b'\x04'):
        raise AssertionError()
    addr = field + int.from_bytes(window(field, 4), 'little', signed=True)
    stream = io.BytesIO(window(addr, 1024))
    def uleb():
        n = shift = 0
        while True:
            x = stream.read(1)[0]
            n |= (x & 127) << shift
            if x < 128:
                return n
            shift += 7
    if not (stream.read(2) == b'\xff\x9b'):
        raise AssertionError()
    size = uleb()
    type_end = stream.tell() + size
    if not (uleb() == 1):
        raise AssertionError()
    length = uleb()
    end = stream.tell() + length
    rows = []
    while stream.tell() < end:
        off, width, pad, action = [uleb() for _ in range(4)]
        rows.append((start+off, start+off+width, start+pad if pad else 0, action))
    if not (stream.tell() == end):
        raise AssertionError()
    print('LSDA', hex(addr), 'rows', len(rows))
    return window(addr, type_end+4), rows

table, rows = lsda(base)
print('target table', table.hex())
for row in rows:
    print(*map(hex, row))
_, callers = lsda(parent)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
def show(a, b):
    ins = list(md.disasm(window(a, b-a), a))
    if not (sum(i.size for i in ins) == b-a):
        raise AssertionError()
    for i in ins:
        print(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}')
    return ins

show(base, base+53)
show(0x63f0a50, 0x63f0a56)
for slot, dest in [(0x64e17a0, '5cfc620'), (0x64df4c0, '1680cab'), (0x64ee178, '_Unwind_Resume@GCC_3.0')]:
    line, = re.findall(rf'^{slot:016x} .*$', relocs, re.M)
    if not (dest in line.split()):
        raise AssertionError()
    print(line)
if not (show(0x2cd83a2, 0x2cd83a7)[0].op_str == hex(parent)):
    raise AssertionError()
body = list(md.disasm(window(parent, 0x2ae27b2-parent), parent))
if not (body[-1].address + body[-1].size == 0x2ae27b2):
    raise AssertionError()
sites = [i.address for i in body if i.mnemonic == 'call' and i.op_str == hex(base)]
if not (sites == [0x2ae252a, 0x2ae2727]):
    raise AssertionError()
for site in sites:
    show(site-8, site+5)
if not ((0x2ae1c53, 0x2ae1c5c, 0x2ae250b, 0) in callers):
    raise AssertionError()
if not ((0x2ae2338, 0x2ae233d, 0x2ae24d0, 0) in callers):
    raise AssertionError()
show(0x2ae1c53, 0x2ae1c5c)
show(0x2ae2338, 0x2ae233d)
for row in callers:
    if row[2] in (0x2ae250b, 0x2ae24d0, 0x2ae271f, 0x2ae2522):
        print('parent call range', *map(hex, row))
show(0x2ae24d0, 0x2ae24e8)
show(0x2ae250b, 0x2ae2534)

def build(out, model):
    run(['rustc', '--edition=2021', '--crate-type=lib', '-O', '-C', 'relocation-model='+model,
         '--emit=obj', root/'release.rs', '-o', out])
    return out.read_bytes()

with tempfile.TemporaryDirectory() as tmp:
    out = Path(tmp)/'release.o'
    obj = build(out, 'pie')
    if not (obj == build(out, 'pie')):
        raise AssertionError()
    print('two identical objects', hashlib.sha256(obj).hexdigest())
    pic = ELFFile(io.BytesIO(build(out, 'pic')))
    print('negative pic length', pic.get_section_by_name('.text.release').data_size)
    if not (pic.get_section_by_name('.text.release').data_size != 53):
        raise AssertionError()

candidate = ELFFile(io.BytesIO(obj))
raw = candidate.get_section_by_name('.text.release').data()
exception = candidate.get_section_by_name('.gcc_except_table.release').data()
print('raw', raw.hex(), 'exception', exception.hex())
if not (exception == table and len(table) == 28):
    raise AssertionError()
fixups = candidate.get_section_by_name('.rela.text.release')
symbols = candidate.get_section(fixups['sh_link'])
expected = [(9, 9, 'first', 0x64e17a0), (24, 4, '7cleanup', 0x2ab8830),
            (35, 4, '7cleanup', 0x2ab8830), (43, 4, '_Unwind_Resume', 0x63f0a50),
            (49, 9, 'panic_in_cleanup', 0x64df4c0)]
if not (fixups.num_relocations() == len(expected)):
    raise AssertionError()
placed = bytearray(raw)
for rel, (offset, kind, tag, dest) in zip(fixups.iter_relocations(), expected):
    name = symbols.get_symbol(rel['r_info_sym']).name
    if not (tag in name and (rel['r_offset'], rel['r_info_type'], rel['r_addend']) == (offset, kind, -4)):
        raise AssertionError()
    print(hex(offset), kind, name, -4, hex(dest))
    placed[offset:offset+4] = (dest-4-base-offset).to_bytes(4, 'little', signed=True)
target = window(base, 53)
print('placed', placed.hex(), 'target', target.hex())
if not (placed == target):
    raise AssertionError()
for buf, ref, pos in [(placed, target, 0), (placed, target, 35), (bytearray(exception), table, 7)]:
    bad = buf.copy()
    bad[pos] ^= 1
    if not (bad != ref):
        raise AssertionError()
    print('rejected flipped byte', len(buf), pos)
print('code 53/53 LSDA 28/28 relocations 5/5 masks 0')

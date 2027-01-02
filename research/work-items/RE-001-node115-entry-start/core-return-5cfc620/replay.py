"""Static #115 core return. Frame reader adapted from sibling dispatcher packet."""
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
base = 0x5cfc620
parent = 0x2ae1690
fde = {}
for start, end in [(base, base+198), (0x24535c0, 0x245390d), (0x2ac6f60, 0x2ac6fef), (0x5cf8810, 0x5cf888a), (0x5ce6590, 0x5ce668a), (parent, 0x2ae27b2), (0x2cd8370, 0x2cd83af),
                   (0x2ab8830, 0x2ab89ef), (0x635de30, 0x635ded5), (0x1680b70, 0x1680b9f), (0x1680e80, 0x1680eac)]:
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

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
def show(a, b):
    ins = list(md.disasm(window(a, b-a), a))
    if not (sum(i.size for i in ins) == b-a):
        raise AssertionError()
    for i in ins:
        print(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())
    return ins

_, rows = lsda(parent)
for a, b, pad in [(0x2ae22f6, 0x2ae230b, 0x2ae271c),
                  (0x2ae2338, 0x2ae233d, 0x2ae24d0),
                  (0x2ae235c, 0x2ae236a, 0x2ae24f0),
                  (0x2ae236a, 0x2ae2377, 0x2ae266d)]:
    if not ((a,b,pad,0) in rows):
        raise AssertionError()
    print('dispatcher cleanup', hex(a), hex(b), hex(pad))
calls = {i.address:i for i in show(0x2ae22f6, 0x2ae2381) if i.mnemonic == 'call'}
md.detail = True
def edge(site, dest):
    ins = next(md.disasm(window(site, 15), site))
    op = ins.operands[0]
    if op.type == capstone.CS_OP_MEM:
        if not (op.mem.base == capstone.x86.X86_REG_RIP):
            raise AssertionError()
        actual = site + ins.size + op.mem.disp
    else:
        actual = op.imm
    if not (ins.mnemonic in ('call','jmp') and actual == dest):
        raise AssertionError()
    print('edge',hex(site),hex(actual),ins.bytes.hex())

if not (list(calls) == [0x2ae2306,0x2ae2338,0x2ae2364,0x2ae2372]):
    raise AssertionError()
for site,dest in [(0x2cd83a2,parent),(0x2ae2306,0x24535c0),(0x2ae2338,0x2ac6f60),
                  (0x2ae2364,0x64e17a0),(0x2ae2372,0x2ab8830),(0x2ae24fb,0x2ab8830),
                  (0x2ab88b2,0x2ac6f60),(0x63f0a50,0x64ee178)]:
    edge(site,dest)
resume, = re.findall(r'^00000000064ee178 .*$',relocs,re.M)
if not ('_Unwind_Resume@GCC_3.0' in resume):
    raise AssertionError()
print(resume)
show(0x2ae24f0, 0x2ae2505)
show(0x2ab889a, 0x2ab88b7)
show(base, base+198)
for slot, dest in [(0x64e17a0,base), (0x64df4a0,0x635de30), (0x64df6b8,0x1680e80),
                   (0x64e12e0,0x1680b70), (0x64c6e30,0x432827), (0x64c6e48,0x432827)]:
    line, = re.findall(rf'^{slot:016x} .*$', relocs, re.M)
    if not (line.split()[2:] == ['R_X86_64_RELATIVE', f'{dest:x}']):
        raise AssertionError()
    print(line)
path = window(0x432827,87)
if not (path.endswith(b'tokio/src/runtime/scheduler/current_thread/mod.rs')):
    raise AssertionError()
print('path digest',hashlib.sha256(path).hexdigest())
field = fde[base]+17
if not (window(field-1,1)==b'\x04'):
    raise AssertionError()
addr = field+int.from_bytes(window(field,4),'little',signed=True)
table = window(addr,20)
print('target LSDA',hex(addr),table.hex())
if not (table[:4] == bytes.fromhex('ffff010e')):
    raise AssertionError()
for off, start, width, pad in [(4,0x3a,8,0x98),(9,0x56,7,0xb7)]:
    if not (table[off:off+5] == bytes([start,width,pad,1,0])):
        raise AssertionError()
    print('cleanup',hex(base+start),hex(base+start+width),hex(base+pad))

def compile_object(out, source):
    run(['rustc','--edition=2021','--crate-name=restore','--crate-type=lib','-O',
         '-C','relocation-model=pie','--emit=obj',source,'-o',out])
    return out.read_bytes()

with tempfile.TemporaryDirectory() as tmp:
    out = Path(tmp)/'restore.o'
    src = root/'restore.rs'
    obj = compile_object(out,src)
    if not (obj == compile_object(out,src)):
        raise AssertionError()
    print('two builds',hashlib.sha256(obj).hexdigest())
    control = Path(tmp)/'control.rs'
    control.write_text(src.read_text().replace('add(4)).swap','add(3)).swap'))
    bad = ELFFile(io.BytesIO(compile_object(out,control))).get_section_by_name('.text.restore').data()

candidate = ELFFile(io.BytesIO(obj))
raw = candidate.get_section_by_name('.text.restore').data()
exception = candidate.get_section_by_name('.gcc_except_table.restore').data()
target = window(base,198)
print('raw',raw.hex(),'LSDA',exception.hex())
if not (exception == table and len(raw)==len(target)):
    raise AssertionError()
if not ([i for i in range(len(raw)) if raw[i]!=bad[i]] == [0x34]):
    raise AssertionError()
print('rejected shared +24 instead of +32',bad[0x34],target[0x34])
fixups = candidate.get_section_by_name('.rela.text.restore')
symbols = candidate.get_section(fixups['sh_link'])
expected = [(0x3e,4,'7discard',0x5cf8810),(0x4e,9,'free_block',0x64df4a0),
            (0x59,4,'signal',0x5ce6590),(0x75,2,'.rodata',0x94d7fa),
            (0x7c,2,'5WRONG',0x64c6e30),(0x87,9,'wrong',0x64df6b8),
            (0x8e,2,'4BUSY',0x64c6e48),(0x94,9,'busy',0x64e12e0),
            (0xa7,9,'free_block',0x64df4a0),(0xb3,4,'_Unwind_Resume',0x63f0a50),
            (0xc2,4,'_Unwind_Resume',0x63f0a50)]
placed = bytearray(raw)
if not (fixups.num_relocations()==len(expected)):
    raise AssertionError()
for rel,(off,kind,tag,dest) in zip(fixups.iter_relocations(),expected):
    sym = symbols.get_symbol(rel['r_info_sym'])
    section = candidate.get_section(sym['st_shndx']) if isinstance(sym['st_shndx'],int) else None
    name = sym.name or section.name
    if not (tag in name and (rel['r_offset'],rel['r_info_type'],rel['r_addend'])==(off,kind,-4)):
        raise AssertionError()
    print(hex(off),kind,name,-4,hex(dest))
    if kind==2:
        buf = section.data()
        ref = window(dest,len(buf))
        print('data',buf.hex(),ref.hex())
        if dest==0x94d7fa:
            if not (len(buf)==33 and buf==ref):
                raise AssertionError()
        else:
            if not (len(buf)==24 and buf[16:]==ref[16:] and buf[8:16]!=ref[8:16]):
                raise AssertionError()
    placed[off:off+4]=(dest-4-base-off).to_bytes(4,'little',signed=True)
print('placed',placed.hex(),'target',target.hex())
if not (placed==target):
    raise AssertionError()
for buf, ref, off in [(placed,target,0x59),(bytearray(exception),table,6)]:
    corrupt = buf.copy()
    corrupt[off]^=1
    if not (corrupt!=ref):
        raise AssertionError()
    print('rejected bit flip',len(buf),off)
print('raw equal bytes',sum(a==b for a,b in zip(raw,target)),'placed 198/198 masks 0 LSDA 20/20')

"""Run from repository root, Python 3 with pyelftools. No target execution."""
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'tools')
from elf_index import sections
from fde_extents import eh_frame_records

def require(ok):
    if not ok:
        raise ValueError('comparison failed')

def digest(data):
    return hashlib.sha256(data).hexdigest()

src = Path('src/node115-stake-count-gate/member_count.rs')
target = Path('artifacts/node/115/hl-node')
data = target.read_bytes()
require(digest(data) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301')
print('target', digest(data), 'source', digest(src.read_bytes()))
base = 0x2738a80
_, records = eh_frame_records(data, sections(data))
for lo, hi in [(base, base+511), (0x28aa050, 0x28aa36e), (0x2387b20, 0x2387d36)]:
    require(sum(r['start']==lo and r['end']==hi for r in records)==1)
    print('FDE',hex(lo),hex(hi))
elf = ELFFile(target.open('rb'))

def read(va, size):
    off, = elf.address_offsets(va, size)
    return data[off:off+size]

def dest(va):
    return va + 4 + int.from_bytes(read(va,4),'little',signed=True)

require(read(0x28aa2b1,1)==b'\xe8' and dest(0x28aa2b2)==base)
body = read(base,511)
require(digest(body)=='800f94bde8c7331e02b294dfb54d22f2edbb625e9713f963df380f2f84c893a5')
print('target body',digest(body),body.hex())
objects = []
for i in range(2):
    path = Path(f'work/count{i}.o')
    subprocess.run(['rustc','--crate-type=lib','--emit=obj','-O','-Coverflow-checks=yes',
                    '-Cllvm-args=-rotation-max-header-size=0',src,'-o',path], check=True)
    objects.append(path.read_bytes())
require(objects[0]==objects[1])
print('two identical objects',digest(objects[0]))
obj = ELFFile(path.open('rb'))
built = obj.get_section_by_name('.text.member_count').data()
print('source body',digest(built),built.hex())
require(len(built)==len(body))
rel = obj.get_section_by_name('.rela.text.member_count')
symbols = obj.get_section(rel['sh_link'])
pins = [(135,9,'memcmp',0x64dfb50),(177,4,'next_key',0x2387b20),
        (406,2,'LCPI',0x451210),(418,2,'LCPI',0x450170),
        (501,2,'data.rel.ro',0x643b488),(507,9,'panic_const_add_overflow',0x64df520)]
require(rel.num_relocations()==len(pins))
mask = set()
for r,(off,kind,label,addr) in zip(rel.iter_relocations(),pins):
    sym = symbols.get_symbol(r['r_info_sym'])
    name = sym.name or obj.get_section(sym['st_shndx']).name
    require((r['r_offset'],r['r_info_type'],r['r_addend'])==(off,kind,-4))
    require(label in name and dest(base+off)==addr and built[off:off+4]==bytes(4))
    mask.update(range(off,off+4))
    print(hex(off),kind,name,hex(addr))
    if label=='LCPI':
        start = sym['st_value']
        cell = obj.get_section(sym['st_shndx']).data()[start:start+16]
        require(cell==read(addr,16))
        print('constant',cell.hex())
    if label=='next_key':
        print('local iterator extent',obj.get_section(sym['st_shndx']).data_size)
diff = [i for i,(x,y) in enumerate(zip(body,built)) if x!=y]
require(set(diff)==mask)
for i in range(len(body)):
    if i not in mask:
        bad = bytearray(built)
        bad[i] ^= 1
        require(any(bad[j]!=body[j] for j in range(len(body)) if j not in mask))
print(json.dumps(dict(start=base,end=base+511,raw_equal=511-len(diff),
                      outside_mask_equal=511-len(mask),corruptions_detected=511-len(mask),
                      differences=diff)))

import hashlib
import runpy
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile

sha = lambda data: hashlib.sha256(data).hexdigest()
path = Path("artifacts/node/115/hl-node")
data = path.read_bytes()
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert sha(data) == digest and capstone.__version__ == "5.0.7"
print("RE-010 Linux x86-64 #115", digest)
support = runpy.run_path("research/work-items/RE-001-node115-registry-row-labels/verify.py")
image = support["Image"](data)
_, records = support["eh_frame_records"](data, image.sections)
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
ends={r["start"]:r["end"] for r in records}
import struct
import sys

packet = Path(__file__).parent
live = Path('src/action-dispatch/src/accounts/cancellation_inputs.rs')
inputs = [live, packet.parent/'orders-drop/retain.rs', packet/'context.rs']
expected = b''.join(p.read_bytes() for p in inputs)
print("probe", sha(expected))
assert sha(Path('research/work-items/RE-002-node115-alloc-ring-row-units/probe.rs').read_bytes()) == '9879ccc0843c92f14c70a5e36120df7ff648f2561c632046daeafa2abc3eb938'

def extract(root):
    assert (root/'probe.rs').read_bytes() == expected
    symbols = {}
    for obj in sorted(root.glob('main.main*.o')):
        with obj.open('rb') as f:
            elf = ELFFile(f)
            table = elf.get_section_by_name('.symtab')
            for sym in table.iter_symbols():
                if sym['st_info']['type'] != 'STT_FUNC' or not sym['st_size']:
                    continue
                sec = elf.get_section(sym['st_shndx'])
                rel = elf.get_section_by_name('.rela'+sec.name)
                if not rel:
                    continue
                refs = [(r['r_offset'], r['r_info_type'], r['r_addend'],
                         table.get_symbol(r['r_info_sym']).name) for r in rel.iter_relocations()]
                assert sym['st_value']==0 and sym['st_size']==len(sec.data())
                symbols[sym.name] = sec.data(), refs
    return symbols

a,b = map(Path, sys.argv[1:])
assert a.resolve()!=b.resolve()
symbols = extract(a)
assert symbols == extract(b)
caller, = [k for k in symbols if 'probe..Additional' in k]
outer, edges = symbols[caller]
print('two builds agree',caller,len(outer),outer.hex(),edges)
pos,kind,add,name = edges[1]
assert (pos,kind,add)==(34,4,-4) and outer[pos-1]==0xe8
assert 'vec_deque..VecDeque' in name and '4drop17' in name
raw,refs = symbols[name]
va = 0x24fc7a0
assert ends[va]==va+len(raw)==0x24fc8ed
for start,site in [(0x242dfc0,0x242e01d),(0x242e150,0x242e1ad)]:
    assert ends[start]==start+388 and start<site<ends[start]-5
    call = image.get(site,5)
    assert call==bytes([232])+struct.pack('<i',va-site-5)
    print('caller',hex(start),hex(ends[start]),hex(site),call.hex())
slot = 0x64df4a0
with path.open('rb') as f:
    rel = ELFFile(f).get_section_by_name('.rela.dyn')
    r, = [r for r in rel.iter_relocations() if r['r_offset']==slot]
    assert (r['r_info_type'],r['r_addend'])==(8,0x635de30)
    print('RELATIVE',hex(slot),hex(r['r_addend']))
assert refs==[(p,9,-4,'sdallocx') for p in (118,295,327)]
print('object',name,sha(raw),raw.hex(),refs)
body=image.get(va,len(raw))
print('FDE',hex(va),hex(ends[va]),sha(body),body.hex())
for i in decoder.disasm(body,va):
    print(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())
assert i.address+i.size==ends[va]
placed=bytearray(raw)
for p,_,add,_ in refs:
    assert raw[p:p+4]==bytes(4)
    struct.pack_into('<i',placed,p,slot+add-va-p)
print('raw equal',sum(x==y for x,y in zip(raw,body)))
print('placed differences',[i for i in range(len(raw)) if placed[i]!=body[i]])
assert placed==body
for p in range(len(raw)):
    bad=placed.copy()
    bad[p]^=1
    assert bad!=body
for p,_,add,_ in refs:
    bad=placed.copy()
    struct.pack_into('<i',bad,p,slot+8+add-va-p)
    assert bad!=body
print('placed equal 333/333, rejected 333 byte flips and 3 neighboring slots')

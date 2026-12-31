"""Verify the driver-to-allocation links of the displaced scheduler core."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import re
import runpy
import tempfile

from elftools.elf.elffile import ELFFile

root = Path(__file__).parent
caller = root.parent / 'displaced-core-5cf8810'
log = io.StringIO()
with contextlib.redirect_stdout(log):
    ctx = runpy.run_path(str(caller / 'replay.py'))['ctx']
assert log.getvalue() == (caller / 'offline.txt').read_text()
print('displaced replay passed', ctx['digest'], hashlib.sha256(log.getvalue().encode()).hexdigest(), flush=True)
window, edge = ctx['window'], ctx['edge']
catalogue = Path('research/catalogue/byte-coverage.json').read_bytes()

def body(start, end, identity):
    line, = re.findall(rf'^\w+ .* FDE .* pc={start:016x}\.\.{end:016x}$', ctx['frames'], re.M)
    print(line, flush=True)
    key = b'{"id":"' + identity.encode() + b'"'
    offset = catalogue.index(key)
    record, _ = json.JSONDecoder().raw_decode(catalogue[offset:offset+4096].decode())
    data = window(start, end-start)
    assert (record['target'], record['start'], record['end'], record['target_body_sha256']) == (
        'node115', start, end, hashlib.sha256(data).hexdigest())
    print(identity, record['target_body_sha256'], record['label'], flush=True)
    ctx['show'](start, end)
    return data

def slot(address, dest):
    line, = re.findall(rf'^{address:016x} .*$', ctx['relocs'], re.M)
    print(line, flush=True)
    if isinstance(dest, int):
        assert line.split()[2:] == ['R_X86_64_RELATIVE', f'{dest:x}']
    else:
        assert line.split()[2:] == ['R_X86_64_GLOB_DAT', '0000000000000000', dest, '+', '0']

base = 0x5cf7eb0
for site in (0x5cf884f, 0x5cf8877):
    edge(site, base)
driver = body(base, base+178, 'node115-tokio-scheduler-5cf7eb0')
for site, dest in [(0x5cf7edb,0x64e17f8), (0x5cf7ef1,0x64df4a0),
                   (0x5cf7f18,0x64e1800), (0x5cf7f3d,0x64df4a0),
                   (0x5cf7f55,0x5ce9860), (0x5cf7f5d,0x63f0a50)]:
    edge(site, dest)
slot(0x64e17f8,0x5ce9190)
slot(0x64e1800,0x5ce8560)
slot(0x64df4a0,0x635de30)
slot(0x64dfe78,'close@GLIBC_2.2.5')
load = next(ctx['md'].disasm(driver[74:],base+74))
assert load.op_str.startswith('r14, [rip +') or load.op_str.startswith('r14, qword ptr [rip +')
assert load.address+load.size+load.operands[1].mem.disp == 0x64dfe78
assert [(i.mnemonic,i.op_str) for i in ctx['md'].disasm(driver[81:90],base+81)] == [
    ('call','r14'),('mov','edi, dword ptr [rbx + 0x30]'),('call','r14')]
field = 0x13d5120 + 17
addr = field + int.from_bytes(window(field,4),'little',signed=True)
assert addr == 0x404a78 and window(field-1,1)==b'\x04'
table = window(addr,17)
print('LSDA',hex(field),hex(addr),table.hex(), flush=True)
assert table == bytes.fromhex('ffff010d 00680000 68069b0100 6e440000')
assert base+table[8] == 0x5cf7f18 and base+(table[10]&127)+128*table[11] == 0x5cf7f4b

with tempfile.TemporaryDirectory() as tmp:
    out = Path(tmp)/'counts.o'
    cmd = ['rustc','--edition=2021','--crate-name=counts','--crate-type=lib','-O',
           '-C','relocation-model=pie','--emit=obj',root/'counts.rs','-o',out]
    ctx['run'](cmd)
    obj = out.read_bytes()
    ctx['run'](cmd)
    assert obj == out.read_bytes()
print('two builds',hashlib.sha256(obj).hexdigest(), flush=True)
elf = ELFFile(io.BytesIO(obj))
for va, name in [(0x5ce9190,'large'),(0x5ce8560,'small'),(0x5ce9860,'small')]:
    target = body(va,va+30,f'node115-tokio-driver-{va:x}')
    edge(va+23,0x64df4a0)
    raw = elf.get_section_by_name('.text.'+name).data()
    rel = elf.get_section_by_name('.rela.text.'+name)
    r, = rel.iter_relocations()
    assert elf.get_section(rel['sh_link']).get_symbol(r['r_info_sym']).name == 'free_block'
    assert (r['r_offset'],r['r_info_type'],r['r_addend']) == (25,9,-4)
    placed = bytearray(raw)
    placed[25:29] = (0x64df4a0-va-29).to_bytes(4,'little',signed=True)
    assert placed == target
    print(name,raw.hex(),'GOTPCREL +25 free_block -4',placed.hex(), flush=True)
    print('raw equal',sum(x==y for x,y in zip(raw,target)), 'placed',len(target),'masks 0', flush=True)
    other = 'small' if name=='large' else 'large'
    wrong = elf.get_section_by_name('.text.'+other).data()
    assert [i for i in range(30) if wrong[i]!=raw[i]] == [17]
    for i in (6,13,25):
        corrupt = placed.copy()
        corrupt[i] ^= 1
        assert corrupt != target
    print('rejected swapped size +17 and flips +6 +13 +25', flush=True)

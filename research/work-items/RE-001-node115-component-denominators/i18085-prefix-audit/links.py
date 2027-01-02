"""Resolve the two masked operands downstream of the six-byte cut."""
from hashlib import sha256
from pathlib import Path
import json
import struct

from byte_progress import compare
from elf_index import sections
from fde_extents import fde_extents
import capstone

data = Path('artifacts/node/115/hl-node').read_bytes()
if not (sha256(data).hexdigest() == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'):
    raise AssertionError()
secs = {s['name']:s for s in sections(data)}
def read(name, va, n):
    section = secs[name]
    delta = va-section['address']
    if not (0 <= delta <= section['size']-n):
        raise AssertionError()
    off = section['offset']+delta
    return data[off:off+n]

rela = secs['.rela.dyn']
slots = {slot: (info, addend) for slot,info,addend in
         struct.iter_unpack('<QQq',read('.rela.dyn',rela['address'],rela['size']))}
fde = {f['start']:f for f in fde_extents(data)[1]}
cov = json.loads(Path('research/catalogue/byte-coverage.json').read_bytes())
windows = {w['start']:w for w in cov['windows'] if w['target']=='node115'}
src = Path('research/work-items/RE-010-alt-action-deserializers')
ev = (src/'comparison.json').read_bytes()
if not (sha256(ev).hexdigest()=='54c5cef4fdefe2cd3bf73f39b72056db7c0057cdf6007b8a9b5b19da12e98edc'):
    raise AssertionError()
record = json.loads(ev)['sources'][1796]
off = record['source_offset']
body = (src/'bodies.bin').read_bytes()[off:off+34]
if not (sha256(body).hexdigest()==record['source_body_sha256']):
    raise AssertionError()
if not ('ScheduleCancelAction' in record['symbol']):
    raise AssertionError()
print('compiled body',off,sha256(body).hexdigest(),record['refers'])
masks = record['relocations']
if not ([(m['offset'],m['kind']) for m in masks]==[(20,2),(30,4)]):
    raise AssertionError()
print('masks',masks)
md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
md.detail = True

def decode(va, size):
    w = windows[va]
    if not (fde[va]['end']==w['end']==va+size):
        raise AssertionError()
    raw = read('.text',va,size)
    if not (sha256(raw).hexdigest()==w['target_body_sha256']):
        raise AssertionError()
    print(w['id'],w['label'],hex(fde[va]['fde']),sha256(raw).hexdigest())
    code = {i.address-va:i for i in md.disasm(raw,va)}
    if not (sum(i.size for i in code.values())==size):
        raise AssertionError()
    for i in code.values():
        print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str or '-')
    return raw,code

def rip(i, reg):
    if not (i.mnemonic=='lea' and i.reg_name(i.operands[0].reg)==reg):
        raise AssertionError()
    if not (i.operands[1].mem.base==capstone.x86.X86_REG_RIP):
        raise AssertionError()
    return i.address+i.size+i.disp

for start in (0x2888ab0,0x445c3e0):
    raw,v = decode(start,34)
    result = compare(body,raw,masks)
    print(result)
    if not (result['relocation_qualified'] and result['raw_equal_bytes']==27):
        raise AssertionError()
    if not (raw[:6]==body[:6] and raw[8:12]==b'time'):
        raise AssertionError()
    if not (all(v[k].mnemonic=='jne' and v[k].operands[0].imm==start+17 for k in (4,12))):
        raise AssertionError()
    slot = rip(v[17],'rdx')
    info,lit = slots[slot]
    descriptor = read('.data.rel.ro',slot,16)
    n = int.from_bytes(descriptor[8:],'little')
    if not (info==8 and n==4 and read('.rodata',lit,n)==raw[8:12]):
        raise AssertionError()
    print('descriptor',hex(slot),descriptor.hex(),'RELATIVE',hex(lit),n,raw[8:12])
    if not (v[24].bytes.hex()=='b901000000' and v[29].mnemonic=='jmp'):
        raise AssertionError()
    dest = v[29].operands[0].imm
    _,h = decode(dest,139)
    if not (h[14].op_str=='rcx, rcx' and h[14].mnemonic=='test'):
        raise AssertionError()
    if not (h[17].mnemonic=='jne' and h[17].operands[0].imm==dest+63):
        raise AssertionError()
    for offset,call,expected in [(41,53,b'\x0funknown field \x60\xc0\x16\x60, there are no fields\0'),
                                 (117,129,b'\x0funknown field \x60\xc0\x0c\x60, expected \xc0\0')]:
        fmt = rip(h[offset],'rdi')
        template = read('.rodata',fmt,len(expected))
        if not (template==expected and h[call].mnemonic=='call'):
            raise AssertionError()
        callee = h[call].operands[0].imm
        if not (callee in fde):
            raise AssertionError()
        print('rcx',int(offset==117),'format',hex(fmt),template,'call',hex(callee))
    for at in (5,8,20,30):
        changed = bytearray(raw)
        changed[at] ^= 1
        qualified = compare(body,changed,masks)['relocation_qualified']
        if not (qualified==(at in (20,30))):
            raise AssertionError()
        print('bit flip',at,'qualified',qualified)
        if at==20:
            if not (rip(next(md.disasm(bytes(changed[17:]),start+17)),"rdx")==slot+1):
                raise AssertionError()
            if not (slot+1 not in slots):
                raise AssertionError()
        if at==30:
            if not (list(md.disasm(bytes(changed),start))[-1].operands[0].imm==dest+1):
                raise AssertionError()
            if not (dest+1 not in fde):
                raise AssertionError()

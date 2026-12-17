"""Static controls for the paired withdrawal continuation."""
import hashlib
from pathlib import Path
import subprocess
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

sys.path.insert(0, "tools")
from elf_index import sections
from fde_extents import eh_frame_records

here = Path(__file__).resolve().parent
target = Path("artifacts/node/115/hl-node")
data = target.read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-005 #3917 node #115", digest)
sec = sections(data)
text = next(s for s in sec if s["name"] == ".text")
_, fdes = eh_frame_records(data, sec)
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
ops = {}
def extent(start):
    f, = (f for f in fdes if f["start"]==start)
    offset = text["offset"]+start-text["address"]
    b = data[offset:offset+f["end"]-start]
    print("FDE",hex(start),hex(f["end"]),hex(offset),hashlib.sha256(b).hexdigest())
    return b

from struct import pack, unpack

def raw(va, n):
    section, = (s for s in sec if s['name'] in ('.rodata', '.data.rel.ro')
                and s['address'] <= va and va+n <= s['address']+s['size'])
    pos = section['offset'] + va-section['address']
    result = data[pos:pos+n]
    print(hex(va), result.hex(), repr(result))
    return result

for start in (0x4526e40,0x1778c60,0x1546aa0,0x15472b0,0x154ad50,0x1680c10):
    body = extent(start)
    for i in md.disasm(body,start):
        ops[i.address] = i
        if (start == 0x4526e40 and not (i.address <= 0x4526f31 or 0x45270af <= i.address <= 0x45270b6)
            or start == 0x1546aa0 and i.address > 0x1546b15):
            continue
        print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
    assert i.address+i.size == start+len(body)
rel = {int(l.split()[0],16):int(l.split()[-1],16) for l in
       subprocess.check_output(['readelf','-rW',target],text=True).splitlines()
       if 'R_X86_64_RELATIVE ' in l}
def rip(pc):
    i = ops[pc]
    return pc+i.size+i.operands[-1].mem.disp
def imm(pc):
    return ops[pc].operands[-1].imm
for pc,dst in [(0x4526e72,0x1778c60),(0x4526e98,0x141e3a0),(0x4526eb1,0x1546aa0),
               (0x1546b15,0x15472b0),(0x4526eec,0x154ad50),(0x45270b6,0x1680c10)]:
    print('RELATIVE',hex(pc),hex(rip(pc)),hex(rel[rip(pc)]))
    assert rel[rip(pc)] == dst
assert imm(0x4526ef7) == 0x45270af
loc = rip(0x45270af)
length,line,col = unpack('<QII',raw(loc+8,16))
assert raw(rel[loc],length) == b'l1/src/bridge_request.rs' and (line,col)==(83,78)
assert raw(rip(0x1680c17),imm(0x1680c1e)) == b'called `Option::unwrap()` on a `None` value'
template = raw(rip(0x4526e81),10)
assert template[8:] == b'\xc0\0'
table = rip(0x1778c66)
keys = []
for mode,disp in enumerate(unpack('<4i',raw(table,16))):
    arm = table+disp
    name = template[1:1+template[0]]+raw(rip(arm),imm(arm+7))
    assert len(name)<=imm(0x1546abe)
    key = 0
    for byte in reversed(name):
        key = (key<<imm(0x15472dd)) | byte
    selector = int(mode==imm(0x4526eda)) ^ imm(0x4526ee1)
    keys.append((selector,key))
    print('mode',mode,name,selector,hex(key))
assert len(set(keys)) == 4
assert [ops[pc].mnemonic for pc in (0x154ae5e,0x154ae64,0x154ae67,0x154ae6b,0x154ae71,0x154ae74)] == ['cmp','sbb','setb','cmp','sbb','sbb']
assert ops[0x154ae78].operands[-1].imm == 20
assert [imm(pc) for pc in (0x154ad8b,0x154ae07,0x154ae1e,0x154aea7)] == [0x154af6b]*2+[0x154aece]*2

# Compare sorted entries using the target's two limb borrow chains.
def compare(a,b):
    low = (1<<64)-1
    def borrow(x,y):
        return (x>>64)-(y>>64)-int((x&low)<(y&low)) < 0
    return int(borrow(a,b))-int(borrow(b,a))

inputs, expected = bytearray(),bytearray()
hits = misses = 0
def case(mode, rows):
    global hits, misses
    inputs.extend(pack('<BH',mode,len(rows)))
    for (outer,inner),value in rows.items():
        inputs.extend(bytes([outer])+inner.to_bytes(16,'little')+value)
    selector,key = keys[mode]
    for (outer,inner),value in sorted(rows.items()):
        if outer != selector:
            continue
        order = compare(inner,key)
        if order == 0:
            expected.extend(b'\1'+value)
            hits += 1
            return
        if order < 0:
            break
    misses += 1
    expected.extend(b'\0'+b'\xa5'*20)

for mode,(outer,inner) in enumerate(keys):
    address = bytes(range(20))
    if mode >= 2:
        va = (0x466f0d,0x466ed5)[mode-2]
        assert int.from_bytes(raw(va,14),'little') == inner
        address = bytes.fromhex(raw(va+14,42).decode()[2:])
    case(mode,{})
    case(mode,{keys[mode]:bytes(20)})
    case(mode,{keys[mode]:address})
    for bit in range(136):
        other = (outer^(bit>=128)*(1<<max(0,bit-128)),inner^(1<<bit if bit<128 else 0))
        case(mode,{other:address})
    for bit in range(160):
        value = bytearray(address)
        value[bit//8] ^= 1<<(bit%8)
        case(mode,{keys[mode]:value})
    rows = {(i,inner):bytes([i])*20 for i in range(256) if i!=outer}
    rows.update({(outer,inner^(1<<bit)):bytes([bit])*20 for bit in range(128)})
    case(mode,rows)
    rows[keys[mode]] = address
    case(mode,rows)
for level in (0,3):
    got = subprocess.check_output([Path(sys.argv[1])/f'probe{level}'],input=inputs)
    assert got == expected
    print('opt',level,'hits',hits,'misses',misses,'bytes',len(got),hashlib.sha256(got).hexdigest())

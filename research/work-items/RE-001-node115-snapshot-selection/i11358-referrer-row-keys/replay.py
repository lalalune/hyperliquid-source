"""Read-only #115 row-key xrefs and object comparison. No code execution."""
import capstone
import json
from pathlib import Path
from hashlib import sha256
from struct import iter_unpack, unpack_from

elf = Path('artifacts/node/115/hl-node').read_bytes()
digest = sha256(elf).hexdigest()
if not __debug__ or digest != 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301':
    raise SystemExit('require #115 and assertions')
print(digest,capstone.__version__, flush=True)
slots = {s:v for s,t,v in iter_unpack('<QQq',elf[0x6be8:0x16a8b0]) if t==8}
md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
md.detail = True
bodies = {}
ins = {}
for f in (0xd1f4f0,0x10e54c0,0xcf517c,0xcf5828,0xd31224,0xd9ee34,0xd5147c,
          0xd513e4,0xd51430,0xd2c2b8,0xd2c304,0xd2c4a0,0xd2c4ec,0xd2c5d8,
          0xd2c61c,0x102d9c8,0x11005f0,0xe7ef3c):
    _,c,d,n = unpack_from('<IIiI',elf,f)
    assert f+4-c in (0xca6ed8,0x103d604)
    a = f+8+d
    data = bodies[a] = elf[a-4096:a-4096+n]
    print(f'{f:x} {elf[f:f+16].hex()} {a:x}..{a+n:x}',sha256(data).hexdigest(), flush=True)
    for i in md.disasm(data,a):
        ins[i.address] = i
    assert i.address+i.size==a+n

def check_edge(site,dest):
    i = ins[site]
    assert i.mnemonic=='call' and dest in bodies
    if i.disp_size:
        slot = site+i.size+i.disp
        assert slots[slot]==dest
        print(f'{site:x} RELATIVE {slot:x} -> {dest:x}', flush=True)
    else:
        assert i.operands[0].imm==dest

for edge in [(0x252c595,0x238d500),(0x22505d3,0x238d500),
             (0x252c774,0x2630fd0),(0x2630fe0,0x2eabb50),(0x252c82d,0x273ab80),
             (0x2250683,0x2297f40),(0x2250742,0x273a730),
             (0x22507e4,0x22962a0),(0x22508cb,0x2739fc0)]:
    check_edge(*edge)

root = Path('research/work-items')
source = bytes.fromhex((root/'RE-010-node115-action-address-elements/rebuilt.hex').read_text())
assert len(source)==357 and sha256(source).hexdigest()=='b059cbb9021c435924e6e94243c8fc0cc7f2f39231778f5f043d35cde4487ec4'
records = json.loads((root/'RE-001-node115-foundation-fde-twins/windows-dependency.json').read_text())['records']
offsets = [72,141,185,250,261]
mask = {k+j for k in offsets for j in range(4)}
def compare(a,code,targets,verbose=False):
    assert len(code)==len(source)
    diff = {j for j,(x,y) in enumerate(zip(source,code)) if x!=y}
    assert not diff-mask
    fields = next(x['relocations'] for x in records if x['start']==a)
    assert [x['offset'] for x in fields]==offsets
    assert [x['callee']['start'] for x in fields]==[0x3d50270,0x3d517e0,0x635de30,0x2eabb50,0x41c6110]
    if verbose:
        print(f'{a:x} raw={357-len(diff)}/357 outside=337/337 diff={sorted(diff)}', flush=True)
    for x,dest in zip(fields,targets,strict=True):
        k = x['offset']
        assert x['addend']==-4 and source[k:k+4]==bytes(4)
        assert x['kind'] in (4,9)
        direct = x['kind']==4
        site = a+k-(1 if direct else 2)
        assert code[k-(1 if direct else 2):k]==(b'\xe8' if direct else b'\xff\x15')
        addr = a+k+4+unpack_from('<i',code,k)[0]
        actual = addr if direct else slots[addr]
        assert actual==dest and dest in bodies
        if verbose:
            check_edge(site,dest)
            print(f'{site:x} {x["symbol"]} canonical={x["callee"]["start"]:x} operand={addr:x} actual={actual:x}', flush=True)

paths = {0x2297f40:[0x25e7940,0x25e9c70,0x635de30,0x2eabb50,0x25e8750],
         0x22962a0:[0x25e7c10,0x25e9f10,0x635de30,0x2eabb50,0x25e8bf0]}
for a,targets in paths.items():
    compare(a,bodies[a],targets,True)
    assert ins[a+235].op_str=='esi, 0x2a' and ins[a+240].op_str=='ecx, 0x14'
    assert ins[a+245].op_str=='r8d, r8d'
for a,op in [(0x252c758,'esi, 0x2a'),(0x252c75d,'ecx, 0x14'),(0x2630fdd,'r8d, r8d'),
             (0x2250420,'rcx, 0x20'),(0x225045f,'0x2250484'),(0x2eabb62,'word ptr [rdi], 0x7830')]:
    assert ins[a].op_str==op
for a in (0x2eabb89,0x2eabbaa):
    i = ins[a]
    assert a+i.size+i.disp==0x455d40
alphabet = elf[0x455d40:0x455d50]
assert alphabet==b'0123456789abcdef'
print('455d40',alphabet.hex(), flush=True)
for lo,hi in [(0x225041d,0x2250495),(0x2250518,0x2250527),(0x225055e,0x2250688),
              (0x2250739,0x2250747),(0x2250770,0x22507e9),(0x22508c2,0x22508d0),
              (0x252c537,0x252c5b5),(0x252c758,0x252c77c),(0x252c820,0x252c835),
              (0x2630fd0,0x2631010),(0x2297f40,0x22980a5),(0x22962a0,0x2296405),
              (0x2eabb50,0x2eabc6f)]:
    pc = lo
    while pc<hi:
        i = ins[pc]
        print(f'{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip(), flush=True)
        pc += i.size
    assert pc==hi
for a,targets in paths.items():
    for k in (72,141,261):
        bad = bytearray(bodies[a])
        bad[k:k+4] = (
            {72:0x3d50270,141:0x3d517e0,261:0x41c6110}[k]-a-k-4).to_bytes(4,'little',signed=True)
        try:
            compare(a,bad,targets)
        except AssertionError:
            print(f'rejected canonical redirect {a:x}+{k}', flush=True)
        else:
            raise RuntimeError('redirect accepted')
print('2/2 twin bodies, 10/10 call bindings, 6/6 wrong canonical targets rejected', flush=True)

# Compare the resolved direct edges to separately linked Rust, without masks.
linked = (root/'RE-002-node115-rmp-encode-link/linked-code.bin').read_bytes()
placements = {0x25e7940:3255,0x25e7c10:3968,0x25e8750:6364,
              0x25e8bf0:7548,0x25e9c70:11746,0x25e9f10:12404}
assert set(placements)=={p[j] for p in paths.values() for j in (0,1,4)}
total = 0
for dest,off in placements.items():
    n = len(bodies[dest])
    candidate = linked[off:off+n]
    assert candidate==bodies[dest]
    total += n
    print(f'linked-code.bin+{off} -> {dest:x} raw={n}/{n}',sha256(candidate).hexdigest(), flush=True)
print('raw linked bytes',total, flush=True)

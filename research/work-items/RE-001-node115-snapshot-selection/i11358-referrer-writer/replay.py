"""Join the CLI edge to three independently compiled, previously recorded bodies."""
from hashlib import sha256
import json
from pathlib import Path
from struct import iter_unpack, unpack_from
import capstone

def digest(data):
    return sha256(data).hexdigest()

elf = Path('artifacts/node/115/hl-node').read_bytes()
if not __debug__ or digest(elf) != 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301':
    raise SystemExit('need #115 and assertions')
print(digest(elf), 'capstone', capstone.__version__)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
rel = {a:c for a,t,c in iter_unpack('<QQq',elf[0x6be8:0x16a8b0]) if t == 8}
frames = {}
for f in [0x11366b4,0x112c7f8,0xcb9990,0x10e54c0,0xd1f4f0,0xfe3448,
          0x102d848,0xcb139c,0x104b114,0x102d9c8,0x112ca44,0x112ca74,0xca7208]:
    _,cie,d,n = unpack_from('<IIiI',elf,f)
    if not (f+4-cie in (0xca6ed8,0x103d604)):
        raise AssertionError()
    a = f+8+d
    frames[a] = a+n
    print(f'FDE {f:x} {elf[f:f+16].hex()} {a:x}..{a+n:x}')

def body(a):
    return elf[a-4096:frames[a]-4096]

def log(i):
    print(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())

def compare(a,packet,file='records.json'):
    folder = Path('research/work-items')/packet
    dataset = json.loads((folder/file).read_bytes())
    if not (dataset['target_sha256'] == digest(elf)):
        raise AssertionError()
    r = next(x for x in dataset['records'] if x['start']==a)
    t = body(a)
    off = r['source_offset']
    s = (folder/'bodies.bin').read_bytes()[off:off+len(t)]
    if not (r['end']==frames[a] and digest(t)==r['target_body_sha256']):
        raise AssertionError()
    if not (len(t)==len(s) and digest(s)==r['source_body_sha256']):
        raise AssertionError()
    mask = set()
    for x in r['relocations']:
        k = x['offset']
        if not (x.get('width',4)==4 and x['kind'] in (2,4,9) and x['addend']==-4):
            raise AssertionError()
        if not (0<=k<=len(t)-4 and not mask.intersection(range(k,k+4))):
            raise AssertionError()
        mask.update(range(k,k+4))
    diff = {i for i,(u,v) in enumerate(zip(t,s)) if u!=v}
    print(packet,r['symbol'],digest(t),digest(s))
    print(f'{a:x} raw={len(t)-len(diff)}/{len(t)} masked={len(mask)} outside_diff={sorted(diff-mask)}')
    print('relocation offsets',*[x['offset'] for x in r['relocations']])
    if not (diff<=mask):
        raise AssertionError()
    return r

writer = 0x26a4970
r = compare(writer,'RE-009-node115-abci-collection-state-writers')
compare(0x252c440,'RE-002-i3929-json-collect-seq-p10','comparison.json')
compare(0x22503c0,'RE-002-i3929-rmp-seq-layouts')
caller = next(i for i in md.disasm(body(0x273bb10),0x273bb10) if i.address==0x273bc6d)
if not (caller.mnemonic=='call' and caller.operands[0].imm==writer):
    raise AssertionError()
log(caller)

def bind(code, slots, verbose=False):
    rows = list(md.disasm(code,writer))
    if not (rows[-1].address+rows[-1].size==frames[writer]):
        raise AssertionError()
    calls = {i.address for i in rows if i.mnemonic=='call'}
    for x,b in zip(r['relocations'],r['bindings'],strict=True):
        k = x['offset']
        if not (k==b['offset'] and x['kind']==b['kind']):
            raise AssertionError()
        i = next(i for i in rows if i.address+i.size==writer+k+4)
        addr = i.address+i.size+unpack_from('<i',code,k)[0]
        if x['kind']==2:
            if not (i.mnemonic=='lea' and i.disp_size==4):
                raise AssertionError()
            value = bytes.fromhex(b['literal'])
            if not (elf[addr:addr+len(value)]==value):
                raise AssertionError()
        else:
            calls.remove(i.address)
            if x['kind']==9:
                if not (i.disp_size==4 and addr==int(b['slot'],16)):
                    raise AssertionError()
                addr = slots[addr]
            else:
                if not (i.imm_size==4 and addr==i.operands[0].imm):
                    raise AssertionError()
            if not (addr in frames or addr==0x63f0a50):
                raise AssertionError()
        if not (addr==int(b['node'],16)):
            raise AssertionError()
        if verbose:
            print(f"{i.address:x} -> {addr:x}",b.get('slot','direct'),b.get('literal',b['symbol']))
    if not (not calls):
        raise AssertionError()

bind(body(writer),rel,True)
for a,end in [(writer,0x26a4dda),(0x159fca0,0x159fcb3),(0x252c440,0x252c4c0),(0x22503c0,0x2250413)]:
    for i in md.disasm(body(a)[:end-a],a):
        log(i)
for i in md.disasm(elf[0x159fd95-4096:0x159fde1-4096],0x159fd95):
    log(i)
bad = bytearray(body(writer))
bad[677:681] = (0x22503c0-(writer+681)).to_bytes(4,'little',signed=True)
for why,code,slots in [('JSON redirected to RMP',bad,rel),
                       ('write slot redirected to parent',body(writer),rel|{0x64e09e8:0x15020f0})]:
    try:
        bind(code,slots)
    except AssertionError:
        print('rejected',why)
    else:
        raise RuntimeError(why)
print('writer operands 17/17, calls 15/15, corruptions rejected 2/2')

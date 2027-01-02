"""Compare a compiler-generated destructor without borrowing target instructions."""
import hashlib, json, struct, subprocess as sp, sys
from pathlib import Path
import capstone

obj, out = map(Path, sys.argv[1:])
node = Path('artifacts/node/115/hl-node')
data = node.read_bytes()
def sha(b):
    return hashlib.sha256(b).hexdigest()
digest = sha(data)
if not (digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'):
    raise AssertionError()
print(digest, sys.version, capstone.__version__)
base, end = 0x53dc0b0, 0x53dc16b
target = data[base-4096:end-4096]
def lines(*args):
    return sp.check_output(args, text=True).splitlines()
frames = lines('readelf','-wf',node)
for lo, hi in [(base,end),(0x53dbda0,0x53dc0ab),(0x51dcbd0,0x51dcf7a),(0x635de30,0x635ded5)]:
    row, = [s for s in frames if f'pc={lo:016x}..{hi:016x}' in s]
    print(row)
slot, = [s for s in lines('readelf','-Wr',node) if s.startswith('00000000064df4a0 ')]
if not ('R_X86_64_RELATIVE' in slot and int(slot.split()[-1],16)==0x635de30):
    raise AssertionError()
print(slot)
md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
md.detail = True
def decode(blob, va):
    ins = list(md.disasm(blob,va))
    if not (sum(i.size for i in ins)==len(blob)):
        raise AssertionError()
    for i in ins:
        print(hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).rstrip())
    return ins
incoming = decode(data[0x53dbf19-4096:0x53dbf29-4096],0x53dbf19)
if not (incoming[-1].mnemonic=='jmp' and incoming[-1].operands[0].imm==base):
    raise AssertionError()
print('target',target.hex())
code = {i.address-base:i for i in decode(target,base)}
if not (code[0x73].mnemonic=='jmp' and base+0x79+code[0x73].disp==0x64df4a0):
    raise AssertionError()
if not (code[0xa6].mnemonic=='call' and code[0xa6].operands[0].imm==0x51dcbd0):
    raise AssertionError()
def symbol(key):
    row, = [s for s in lines('objdump','-t',obj) if ' F ' in s and key in s]
    print(row)
    return row.split()
off,_,_,sec,size,label = symbol('drop_in_place')
if not ('Payload' in label and int(off,16)==0 and int(size,16)==187):
    raise AssertionError()
tree = symbol('dying_next')
if not (int(tree[4],16)==938):
    raise AssertionError()
caller = symbol('retain_match')
def refs(section):
    return [s.split() for s in lines('objdump','-r','-j',section,obj) if 'R_X86' in s]
edge, = [r for r in refs(caller[3]) if r[2].split('-')[0]==sec]
print('compiler cleanup reference',edge)
sp.check_call(['objcopy','-O','binary','-j',sec,obj,out/'body'])
raw = (out/'body').read_bytes()
if not (len(raw)==187):
    raise AssertionError()
linked = bytearray(raw)
relocs = []
for (off,kind,sym),(pos,how,name,dest) in zip(refs(sec),[
        (0x75,'R_X86_64_GOTPCREL','_rjem_sdallocx',0x64df4a0),
        (0xa7,'R_X86_64_PLT32',tree[3],0x51dcbd0)],strict=True):
    if not (int(off,16)==pos and kind==how and sym==name+'-0x0000000000000004'):
        raise AssertionError()
    if not (raw[pos:pos+4]==bytes(4)):
        raise AssertionError()
    struct.pack_into('<i',linked,pos,dest-base-pos-4)
    relocs.append(dict(offset=pos,type=kind,symbol=name,destination=hex(dest),addend=-4))
def diff(body):
    return [i for i,(a,b) in enumerate(zip(body,target,strict=True)) if a!=b]
if not (len(diff(raw))==8 and not diff(linked)):
    raise AssertionError()
for j in range(len(linked)):
    bad = linked.copy()
    bad[j] ^= 1
    if not (diff(bad)==[j]):
        raise AssertionError()
print('detected one-bit changes at all 187 offsets')
record = dict(component='l1-shared',dependency='rust-core',target='node115',target_sha256=digest,
    label=label,section=sec,offset=0,start=base,end=end,size=len(raw),compiler_hex=raw.hex(),
    source_sha256=sha(raw),inputs={f.name:sha(f.read_bytes()) for f in sorted((obj.parent/'src').glob('*.rs'))},
    raw_equal=False,raw_differences=diff(raw),relocations=relocs,masks=[],
    target_body_sha256=sha(target),placed_sha256=sha(linked),placed_equal=True)
print(json.dumps(record))
(out/'candidate.json').write_text(json.dumps(record,indent=2)+'\n')
(out/'compiler.hex').write_text(raw.hex()+'\n')
(out/'placed.hex').write_text(linked.hex()+'\n')

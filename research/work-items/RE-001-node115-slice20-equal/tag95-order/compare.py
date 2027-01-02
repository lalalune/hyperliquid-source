"""Compare a compiler-generated ordering without borrowing target instructions."""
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
base, end = 0x4d3caa0, 0x4d3cb24
target = data[base-4096:end-4096]
def lines(*args):
    return sp.check_output(args, text=True).splitlines()
frames = lines('readelf','-wf',node)
for lo, hi in [(base,end),(0x5378220,0x537aa59),(0x4d3bbe0,0x4d3c990),(0x4e02ca0,0x4e02e3a),(0x4e5c5a0,0x4e5cc94)]:
    row, = [s for s in frames if f'pc={lo:016x}..{hi:016x}' in s]
    print(row)
slot, = [s for s in lines('readelf','-Wr',node) if s.startswith('00000000064dfb50 ')]
if not ("R_X86_64_GLOB_DAT" in slot and "memcmp@GLIBC_2.2.5" in slot):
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
def block(a,b):
    return decode(data[a-4096:b-4096],a)
if not (block(0x5378715,0x5378722)[-1].operands[0].imm==0x4d3bbe0):
    raise AssertionError()
block(0x4d3bbe0,0x4d3bc2e)
entry=0x91310c+4*(95-20)
print('outer slot',hex(entry),data[entry:entry+4].hex())
if not (0x91310c+struct.unpack_from('<i',data,entry)[0]==0x4d3c4b5):
    raise AssertionError()
if not (block(0x4d3c4b5,0x4d3c4cd)[-1].operands[0].imm==base):
    raise AssertionError()
code={i.address-base:i for i in decode(target,base)}
table=0x9132d0
if not (base+0x48+code[0x41].disp==table):
    raise AssertionError()
if not (base+0x70+code[0x6a].disp==0x64dfb50):
    raise AssertionError()
if not (code[0x7f].operands[0].imm==0x4e02ca0):
    raise AssertionError()
if not (block(0x4e02e23,0x4e02e32)[-1].operands[0].imm==0x4e5c5a0):
    raise AssertionError()
for a,b in [(0x4e5c600,0x4e5c621),(0x4e5cac3,0x4e5cb02),(0x4e5cb35,0x4e5cbba)]:
    block(a,b)
def section(o,sec):
    sp.check_call(['objcopy','-O','binary','-j',sec,o,out/'body'])
    return (out/'body').read_bytes()
def refs(o,sec):
    rows=[s.split() for s in lines('objdump','-r','-j',sec,o) if 'R_X86' in s]
    print(sec,rows)
    return rows
sec='.text.compare'
lib=section(out/'lib.o',sec)
print('lib negative',len(lib),lib.hex())
if not (len(lib)==133 and refs(out/'lib.o',sec)[-1][1]=='R_X86_64_GOTPCREL'):
    raise AssertionError()
sym,=[s for s in lines('objdump','-t',obj) if s.endswith(' compare')]
print(sym)
if not (int(sym.split()[4],16)==132 and int(sym.split()[0],16)==0):
    raise AssertionError()
raw=section(obj,sec)
print('compiler',raw.hex(),'target',target.hex())
if not (len(raw)==len(target)==132):
    raise AssertionError()
placed=bytearray(raw)
rel=[]
for (offset,kind,name),(pos,how,label,dest) in zip(refs(obj,sec),[
    (68,'PC32','.rodata.compare',table),(108,'GOTPCREL','memcmp',0x64dfb50),
    (128,'PLT32','Sequence',0x4e02ca0)],strict=True):
    if not (int(offset,16)==pos and kind=='R_X86_64_'+how and label in name):
        raise AssertionError()
    if not (name.endswith('-0x0000000000000004') and raw[pos:pos+4]==bytes(4)):
        raise AssertionError()
    struct.pack_into('<i',placed,pos,dest-base-pos-4)
    rel.append(dict(offset=pos,type=kind,symbol=name.split('-')[0],destination=dest,addend=-4))
def differences(a,b):
    return [j for j,(x,y) in enumerate(zip(a,b,strict=True)) if x!=y]
diff=differences(raw,target)
if not (placed==target and len(diff)==11):
    raise AssertionError()
jt=bytearray(section(obj,'.rodata.compare'))
if not (jt==bytes(24)):
    raise AssertionError()
for j,(offset,kind,name) in enumerate(refs(obj,'.rodata.compare')):
    pos=int(offset,16)
    symbol,addend=name.split('+')
    if not (pos==4*j and kind=='R_X86_64_PC32' and symbol==sec):
        raise AssertionError()
    struct.pack_into('<i',jt,pos,base+int(addend,16)-table-pos)
if not (j==5 and jt==data[table:table+24]):
    raise AssertionError()
print('table',jt.hex())
for expected,positions in [(placed,[0,*[r['offset'] for r in rel]]),(jt,range(0,24,4))]:
    for pos in positions:
        bad=expected.copy()
        bad[pos]^=1
        if not (differences(bad,expected)==[pos]):
            raise AssertionError()
        print('detected flip',len(expected),pos)
record=dict(component='l1-shared',dependency=None,target='node115',target_sha256=digest,
    start=base,end=end,size=len(raw),section=sec,label='compare',offset=0,
    inputs={f.name:sha(f.read_bytes()) for f in sorted(out.glob('*.rs'))},
    source_sha256=sha(raw),compiler_hex=raw.hex(),raw_equal=False,raw_differences=diff,
    raw_matching=len(raw)-len(diff),relocations=rel,placed_sha256=sha(placed),
    placed_matching=len(raw),table_va=table,table_hex=jt.hex())
(out/'candidate.json').write_text(json.dumps(record,indent=2)+'\n')
for name,b in [('compiler',raw),('placed',placed)]:
    (out/(name+'.hex')).write_text(b.hex()+'\n')
print('raw 121/132 placed 132/132 table 24/24')

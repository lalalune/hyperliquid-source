"""RE-012 role owner -> lru 0.16.3 Drop, offline ELF comparison."""
import hashlib, re, struct, subprocess, sys
from pathlib import Path

def run(*args):
    return subprocess.check_output(args, text=True)

def sha(b):
    return hashlib.sha256(b).hexdigest()

node = Path('artifacts/node/115/hl-node')
elf = node.read_bytes()
if not (__debug__ and sha(elf) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'):
    raise AssertionError()
print('RE-012 Linux x86-64 #115', sha(elf), sys.version.split()[0])
for tool in ['objdump','readelf','rustc','cargo']:
    print(run(tool,'--version').splitlines()[0])
base, end = 0x4ecece0, 0x4ecee4a
frames = run('readelf','-wf',node).splitlines()
for a,b in [(base,end),(0x5a8bec0,0x5a8c0e8)]:
    row, = [x for x in frames if f'pc={a:016x}..{b:016x}' in x]
    print(row)
edge = elf[0x5a8bec8-4096:0x5a8bed7-4096]
if not (edge[:11].hex() == '4c8dbbc00600004c89ffe8' and 0x5a8bed7+struct.unpack('<i',edge[-4:])[0]==base):
    raise AssertionError()
print('caller 0x5a8bec8',edge.hex())
target = elf[base-4096:end-4096]
print('target',sha(target),target.hex())
rel = run('readelf','-rW',node)
refs = {int(a,16):int(b,16) for a,b in re.findall(
    r'^([a-f0-9]+)\s+\S+\s+R_X86_64_RELATIVE\s+([a-f0-9]+)',rel,re.M)}
memset, = [x for x in rel.splitlines() if 'GLOB_DAT' in x and ' memset@' in x]
print(memset)
slots = {'memset':int(memset.split()[0],16)}
for key,va in [('_rjem_sdallocx',0x635de30),('panic_const_add_overflow',0x1681da0)]:
    slots[key], = [k for k,v in refs.items() if v==va and 0x64df458<=k<0x64ee158]
    print(key,hex(slots[key]),hex(va))

def verify(actual,expected):
    if not (actual==expected):
        raise AssertionError()
    for i in range(len(actual)):
        bad = bytearray(actual)
        bad[i] ^= 1
        if not (bad != expected):
            raise AssertionError()
    print('byte controls',len(actual))

def compare(root):
    found = []
    for path in Path(root).glob('target/x86_64-unknown-linux-gnu/release/deps/*bin*lib_hb16*.rcgu.o.rcgu.o'):
        sections = {s:(int(o,16),int(n,16)) for s,n,o in re.findall(
            r'^\s*\d+\s+(\S+)\s+(\w+)\s+\w+\s+\w+\s+(\w+)',run('objdump','-h',path),re.M)}
        for label in sections:
            if label.startswith('.text.') and 'lru..LruCache' in label and '4drop17h' in label:
                found.append((path,label,sections))
    (path,label,sections), = found
    obj = path.read_bytes()
    def data(name):
        off,size = sections[name]
        return obj[off:off+size]
    def reloc(name):
        return run('objdump','-r','-j',name,path).split('VALUE\n')[1].strip().splitlines()
    print(path.name,label,sha((Path(root)/'h/Cargo.lock').read_bytes()))
    raw = data(label)
    print('raw',len(raw),sha(raw),raw.hex())
    if not (len(raw)==len(target)):
        raise AssertionError()
    placed = bytearray(raw)
    offsets = []
    seen = {}
    for row in reloc(label):
        pos,kind,expr = row.split()
        i = int(pos,16)
        sym,op,num = re.fullmatch(r'(.+)([+-])(0x\w+)',expr).groups()
        add = int(op+num,16)
        if kind=='R_X86_64_GOTPCREL':
            dest, = [v for k,v in slots.items() if k in sym]
            if not (add==-4):
                raise AssertionError()
        else:
            if not (kind=='R_X86_64_PC32'):
                raise AssertionError()
            record = data(sym)
            if len(record)==32:
                dest,size = 0x649d610,16
                if not (add in (-4,12)):
                    raise AssertionError()
            else:
                if not (len(record)==24 and add==-4):
                    raise AssertionError()
                dest = {(2676,9):0x649eb50,(2692,9):0x649ebc8}[struct.unpack_from('<II',record,16)]
                size = 70
            if dest not in seen:
                seen[dest] = sym
                ref, = reloc(sym)
                zero,typ,addr = ref.split()
                if not (int(zero,16)==0 and typ=='R_X86_64_64'):
                    raise AssertionError()
                section,_,offset = addr.partition('+')
                start = int(offset or '0',16)
                literal = data(section)[start:start+size]
                ptr = refs[dest]
                print(hex(dest),record.hex(),ref,hex(ptr),literal.hex())
                if not (ptr==(0x450150 if size==16 else 0x449d98)):
                    raise AssertionError()
                verify(record,elf[dest-8192:dest-8192+len(record)])
                verify(literal,elf[ptr:ptr+size])
            if not (seen[dest]==sym):
                raise AssertionError()
        if not (raw[i:i+4]==bytes(4) and (not offsets or offsets[-1]+4<=i)):
            raise AssertionError()
        offsets.append(i)
        placed[i:i+4] = struct.pack('<i',dest+add-base-i)
        print(row,hex(dest),placed[i:i+4].hex())
    if not (len(offsets)==9 and len(seen)==3):
        raise AssertionError()
    print('raw equal',sum(a==b for a,b in zip(raw,target)),len(raw),'placed',sha(placed),placed.hex())
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    md.detail = True
    def groups(body):
        instructions = list(md.disasm(bytes(body),base))
        if not (sum(x.size for x in instructions)==len(body)):
            raise AssertionError()
        mid = [x for x in instructions if 0x4e<=x.address-base<0x5d]
        if not (len(mid)==4 and mid[0].address==base+0x4e and mid[-1].address+mid[-1].size==base+0x5d):
            raise AssertionError()
        if not (not any(x.group(capstone.CS_GRP_JUMP) and base+0x4e<x.operands[0].imm<base+0x5d for x in instructions)):
            raise AssertionError()
        pairs = []
        for pair in [mid[:2],mid[2:]]:
            reads,writes = set(),set()
            for x in pair:
                print(hex(x.address),x.bytes.hex(),x.mnemonic,x.op_str)
                r,w = x.regs_access()
                reads.update(map(x.reg_name,r))
                writes.update(map(x.reg_name,w))
            pairs.append((b''.join(x.bytes for x in pair),reads,writes))
        return pairs
    a,b = groups(target)
    if not ((a[1],a[2])==({'xmm0','eax'},{'eax'})):
        raise AssertionError()
    if not ((b[1],b[2])==({'rsp','r14'},{'r14','r13'})):
        raise AssertionError()
    if not (groups(placed)==[b,a]):
        raise AssertionError()
    diff = [i for i in range(len(raw)) if placed[i]!=target[i]]
    print('Capstone',capstone.__version__,'placed equal',len(raw)-len(diff),'differences',diff)
    def agrees(body):
        return (body[:0x4e]==target[:0x4e] and body[0x4e:0x5d]==b[0]+a[0]
                and body[0x5d:]==target[0x5d:])
    if not (agrees(placed)):
        raise AssertionError()
    for i in range(len(raw)):
        bad = placed.copy()
        bad[i] ^= 1
        if not (not agrees(bad)):
            raise AssertionError()
    print('schedule comparison byte controls',len(raw))
    for i in offsets:
        bad = placed.copy()
        struct.pack_into('<i',bad,i,struct.unpack_from('<i',bad,i)[0]+1)
        if not (not agrees(bad)):
            raise AssertionError()
    print('shifted references rejected',len(offsets))
    return raw

a,b = sys.argv[1:]
if not (Path(a).resolve()!=Path(b).resolve() and compare(a)==compare(b)):
    raise AssertionError()

"""Run from project root. Only independent Rust runs, never the target."""
import hashlib
import itertools
from pathlib import Path
import subprocess
import sys
import tempfile

import capstone

sys.path.insert(0, "tools")
from x86_115 import load_image, SHA256

assert __debug__ and SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
image = load_image()
packet = Path(__file__).parent
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
cs.detail = True


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read(va, length):
    offset = image.offset(va)
    return bytes(image.blob[offset:offset+length])


def body(start, end, ranges):
    assert image.exact_fde(start) == (start, end)
    data = read(start, end-start)
    print(hex(start), hex(end), len(data), digest(data))
    ins = {}
    for i in cs.disasm(data, start):
        ins[i.address] = i
        if any(a <= i.address < b for a, b in ranges):
            print(f"{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    assert i.address + i.size == end
    return ins


def rip(i):
    return i.address + i.size + i.disp


def run(*cmd, **kw):
    return subprocess.check_output(cmd, text=True, **kw)


print(SHA256, sys.version.split()[0], capstone.__version__, run("rustc", "-V").strip())
import struct
from decimal import Decimal, localcontext
print(run('objcopy','-V').splitlines()[0])
ins = {}
def trace(start,*ranges):
    end = image.exact_fde(start)[1]
    ins.update(body(start,end,ranges or [(start,end)]))


trace(0x50e24f0,(0x50e2536,0x50e2549))
trace(0x51cb290,(0x51cb299,0x51cb36f))
trace(0x50724d0,(0x5072505,0x507258f))
trace(0x51cbc40,(0x51cbc40,0x51cbc7d),(0x51cbfaf,0x51cc0c4),(0x51cc591,0x51cc5a4))
trace(0x5241950,(0x5241950,0x52419a1))
trace(0x509edf0,(0x509ee96,0x509eeaf))
trace(0x53d2ff0,(0x53d2ff0,0x53d3028),(0x53d39eb,0x53d3a47),
      (0x53d4058,0x53d409a),(0x53d4253,0x53d4271),(0x53d3fca,0x53d4001))
for start,end in [(0x5076270,0x5076335),(0x4fcd860,0x4fcd8f0),(0x5073b20,0x5073bfe),
                  (0x506ee10,0x506efc4),(0x4e1c250,0x4e1c2b0),(0x2eabb50,0x2eabc6f),
                  (0x507efc0,0x507f07f),(0x57cdcf0,0x57cdd77),(0x506bee0,0x506bfd8),
                  (0x509a2b0,0x509a3c0),(0x50a3510,0x50a363d)]:
    trace(start,(start,end))
for start in [0x57a6f10,0x44a61d0,0x1688740]:
    trace(start)
for pc,dest in [(0x50e253e,0x51cb290),(0x507258a,0x51cbc40),(0x509eeaa,0x53d2ff0),
                (0x53d4078,0x507efc0),(0x507f07a,0x57cdcf0),(0x53d4267,0x506bee0)]:
    assert ins[pc].operands[0].imm == dest


def entry(pc,n):
    table = rip(ins[pc])
    raw = read(table+4*n,4)
    dest = table+int.from_bytes(raw,'little',signed=True)
    print(hex(table),n,raw.hex(),hex(dest))
    return dest


assert entry(0x51cbc6d,3)==0x51cbfaf
assert entry(0x53d3018,17)==0x53d39eb
assert entry(0x53d3018,16)!=0x53d39eb
relative = image.relative()
for pc,dest in [(0x4e1c260,0x2eabb50),(0x57cdd05,0x44a61d0),(0x44a61ea,0x1688740),
                (0x50a3521,0x946dcc),(0x50a3528,0x946ecc)]:
    slot = rip(ins[pc])
    print(hex(slot),hex(relative[slot]))
    assert relative[slot]==dest


def data(pc,size):
    va = rip(ins[pc])
    value = read(va,size)
    print(hex(va),value.hex(),repr(value))
    return value


fields = [data(pc,ins[count].operands[1].imm) for pc,count in [
    (0x51cb2ce,0x51cb2da),(0x51cb2fb,0x51cb307),(0x51cb31d,0x51cb329),
    (0x51cbfed,0x51cbff4),(0x51cc067,0x51cc073),(0x51cc098,0x51cc0a4),
    (0x53d3a16,0x53d3a29),(0x53d3a1d,0x53d3a2e),(0x53d4067,0x53d4073),
    (0x53d4253,0x53d425f)]]
assert data(0x53d3fe9,1)==b'}'
alphabet = data(0x2eabb89,16)
escape = read(0x946dcc,256)
digits = read(0x946ecc,16)
print('escape',escape.hex(),digits)
descriptor = data(0x44a61f6,8)


def quoted(value, table=escape):
    result = bytearray(b'"')
    for b in value:
        token = table[b]
        if token == 117:
            result.extend(b'\\u00')
            result.extend([digits[b//16],digits[b%16]])
        elif token:
            result.extend([92,token])
        else:
            result.append(b)
    return bytes(result)+b'"'


def address(raw):
    return quoted(b'0x'+bytes(alphabet[c] for b in raw for c in divmod(b,16)))


def obj(*pairs):
    return b'{'+b','.join(quoted(k)+b':'+v for k,v in pairs)+b'}'


def model(i,bits,mutation=0):
    time,h,inner,ledger,users,delta,ty,name,amount,token = fields
    value = struct.unpack('>d',bytes.fromhex(bits))[0]
    with localcontext() as ctx:
        ctx.prec = 60
        x = Decimal.from_float(value).quantize(Decimal('1e-9' if mutation==1 else '1e-10'))
    text = format(x if x else abs(x),'f').rstrip('0')
    if text.endswith('.'):
        text += '0'
    label = ('a'+chr(i)+'λ/🚀').encode()
    table = bytearray(escape)
    if mutation==2:
        table[34]=0
    payload = obj((ty,name if mutation==3 else quoted(name)),(amount,quoted(text.encode())),
                  (token,quoted(label,table)))
    accounts = b'['+b','.join([address(bytes([i])*20)]*(i%3))+b']'
    record = obj((users,accounts),(delta,payload))
    context = address(bytes((i+j)%256 for j in range(32)))
    return obj((time,quoted(b'2026-01-02T03:04:05')),(h,context),(inner,obj((ledger,record))))


with tempfile.TemporaryDirectory() as tmp:
    path = Path('src/node115-claim-rewards')
    w = Path(tmp)
    for places in [9,10]:
        src = 'pub fn amount(x:f64)->String {format!("{x:.'+str(places)+'}")}'
        run('rustc','--edition=2024','--crate-type=lib','-O','--emit=obj','-','-o',w/'fmt.o',input=src)
        run('objcopy','-O','binary','-j','.rodata.cst8',w/'fmt.o',w/'desc')
        raw = (w/'desc').read_bytes()
        assert (raw==descriptor)==(places==10)
        print(src,raw.hex(),sum(a==b for a,b in zip(raw,descriptor)),'of 8')
    for flag in ['-Copt-level=0','-O']:
        opts = ['rustc','--edition=2024','-Coverflow-checks=yes',flag]
        lib = w/'libnode115_claim_rewards.rlib'
        run(*opts,'--crate-type=lib','--crate-name=node115_claim_rewards',path/'lib.rs','-o',lib)
        run(*opts,'--test',path/'tests/ledger.rs','--extern',f'node115_claim_rewards={lib}','-o',w/'test')
        rows = [r.split(' ',3) for r in run(w/'test','--nocapture').split('\n') if r.startswith('line ')]
        assert [int(r[1]) for r in rows]==list(range(256))
        for m in range(4):
            errors = sum(model(int(i),bits,m)!=line.encode() for _,i,bits,line in rows)
            print(flag,'mutation',m,'mismatches',errors,'of',len(rows))
            assert bool(m)==bool(errors)
        print('output',digest(''.join(r[3]+'\n' for r in rows).encode()))
        for i in [0,1,2,3,5,6,34,92,255]:
            print(*rows[i])

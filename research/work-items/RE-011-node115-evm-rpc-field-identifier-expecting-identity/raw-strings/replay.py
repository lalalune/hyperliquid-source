"""Static #115 string path and buffered visitor replay."""
import hashlib
from pathlib import Path
from subprocess import check_output
from tempfile import TemporaryDirectory
import capstone

assert __debug__
packet = Path(__file__).resolve().parent
src = Path("src/node115-evm-rpc-field-identifier-expecting")
target = Path("artifacts/node/115/hl-node")
sha = lambda x: hashlib.sha256(x).hexdigest()
b = target.read_bytes()
assert sha(b) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-011 #115",sha(b),"Capstone",capstone.__version__)
for f in (src/"error_body.rs",src/"keys.rs",src/"error_code.rs",src/"message.rs",src/"data.rs",src/"data_map.rs",src/"tests/data_map.rs",src/"raw_json.rs",src/"tests/raw_json.rs",src/"raw_array.rs",src/"tests/raw_array.rs",src/"raw_number.rs",src/"tests/raw_number.rs",src/"raw_string.rs",src/"tests/raw_string.rs",packet/"probe.rs"):
    print(f.relative_to(src) if f.is_relative_to(src) else f.name,sha(f.read_bytes()))
for tool in ("rustc","readelf"):
    print(check_output([tool,"--version"],text=True).splitlines()[0])
for row in check_output(["readelf","-SW",target],text=True).splitlines():
    if " .text " in row or " .rodata " in row:
        print(row)
        f = row.split()
        assert int(f[3],16)-int(f[4],16)==(4096 if ".text" in row else 0)
frames = [r for r in check_output(["readelf","-wf",target],text=True).splitlines() if " FDE " in r]
import struct
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
md.detail=True

def decode(start,end):
    row,=(r for r in frames if f'pc={start:016x}..{end:016x}' in r)
    raw=b[start-4096:end-4096]
    print(row,sha(raw))
    ins={i.address:i for i in md.disasm(raw,start)}
    assert sum(i.size for i in ins.values())==len(raw)
    return ins

def show(i):
    print(hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).rstrip())

import json
caller=decode(0x1700f00,0x17019de)
for a,i in caller.items():
    if 0x170111a<=a<=0x1701122 or 0x1701436<=a<0x170147d or 0x1701523<=a<0x1701580:
        show(i)
rels=check_output(['readelf','-Wr',target],text=True).splitlines()
for slot,addr in [(0x64e08f8,0x5c56b60),(0x64ec4f8,0x9466d0),(0x64ec500,0x9464d0)]:
    row,=(r for r in rels if r.startswith(f'{slot:016x} '))
    assert row.split()[2:]==['R_X86_64_RELATIVE',f'{addr:x}']
    print(row)
assert 0x170145d+caller[0x1701457].disp==0x64e08f8
ins={}
for bounds in [(0x5c56b60,0x5c56dcb),(0x5c567c0,0x5c56919),(0x5c55f50,0x5c5610a),
               (0x5c56110,0x5c565f6),(0x5c571d0,0x5c572a5),(0x5c566b0,0x5c566f6)]:
    group=decode(*bounds)
    for i in group.values():
        show(i)
    ins.update(group)
for base,size in [(0x946230,336),(0x9464d0,512),(0x9466d0,512)]:
    print(hex(base),b[base:base+size].hex())
esc={}
for ch,delta in enumerate(struct.unpack_from('<84i',b,0x946230),34):
    dest=0x946230+delta
    if dest in (0x5c560e1,0x5c560f6):
        assert (dest==0x5c560f6)==(ch==117)
        continue
    store,=(i for a,i in ins.items() if dest<=a<dest+27 and i.op_str.startswith('byte ptr [rax + r14],'))
    esc[ch]=store.operands[1].imm
assert len(esc)==8
print('dispatch',esc)
hi,lo=[struct.unpack_from('<256h',b,a) for a in (0x9466d0,0x9464d0)]
def quad(x):
    a,c,d,e=x
    return ((hi[a]|lo[c])<<8)|hi[d]|lo[e]

stream,expected=bytearray(),bytearray()
count=0
def case(token,result,wrapped=False):
    global count
    count+=1
    if wrapped:
        token=b'[null,['+token+b'],true]'
    stream.extend(struct.pack('<H',len(token))+token)
    if isinstance(result,tuple):
        t,pos=result
        expected.extend(struct.pack('<BH',t,pos+7*wrapped))
    else:
        data=result.encode()
        field=b'S'+struct.pack('<H',len(data))+data
        expected.extend(b'[e['+field+b']g]' if wrapped else field)

for ch in range(128):
    x=bytes([ch])
    case(b'"'+x+b'"',(16,2) if ch<32 else (22,3) if ch==34 else (4,3) if ch==92 else chr(ch))
    if ch!=117:
        case(b'"\\'+x+b'"',chr(esc[ch]) if ch in esc else (12,3),True)
    for k in range(4):
        digits=b'a'*k+x+b'0'*(3-k)
        v=quad(digits)
        case(b'"\\u'+digits+b'"',(12,7) if v<0 else (23,8) if 0xd800<=v<0xdc00 else (20,7) if 0xdc00<=v<0xe000 else chr(v))
for n in range(65536):
    digits=f'{n:04X}'.encode()
    assert quad(digits)==n
    token=b'"\\u'+digits
    case(token+b'"',(23,8) if 0xd800<=n<0xdc00 else (20,7) if 0xdc00<=n<0xe000 else chr(n),True)
    if 0xd800<=n<0xdc00:
        for low in (0,0xdbff,0xdc00,0xdc01,0xdfff,0xe000):
            pair=struct.pack('>HH',n,low)
            case(token+b'\\u%04x"'%low,pair.decode('utf-16be') if 0xdc00<=low<=0xdfff else (20,13))
for prefix in (b'"',b'"\\',b'"\\ud800',b'"\\ud800\\'):
    case(prefix,(4,len(prefix)))
for prefix in (b'"\\u',b'"\\ud800\\u'):
    for k in range(4):
        case(prefix+b'!'*k,(4,len(prefix)+k))
for k in range(129):
    run='é😀'*k
    case(b'"'+run.encode()+b'\\n'+run.encode()+b'"',run+'\n'+run,True)
print('inputs',sha(stream),'expected',sha(expected),'cases',count)
with TemporaryDirectory(dir='work') as tmp:
    exe=Path(tmp)/'probe'
    for level in ('0','3'):
        check_output(['rustc','--edition=2021','-Copt-level='+level,packet/'probe.rs','-o',exe])
        got=check_output([exe],input=stream)
        assert got==expected
        for label,start,end in [('quoted',0x5c56b60,0x5c56dcb),('unit',0x5c571d0,0x5c572a5)]:
            target_body=b[start-4096:end-4096]
            sym,=(r for r in check_output(['nm','-SC',exe],text=True).splitlines() if r.endswith(' probe::arrays::'+label))
            addr,size=[int(x,16) for x in sym.split()[:2]]
            sec,=(r.split() for r in check_output(['objdump','-h',exe],text=True).splitlines() if ' .text ' in r)
            off=addr-int(sec[3],16)+int(sec[5],16)
            code=exe.read_bytes()[off:off+size]
            assert len(code)==size
            print(json.dumps(dict(target=sha(b),address=hex(start),size=end-start,label='probe::arrays::'+label,dependency='shared serialization inferred',source_sha256=sha((src/'raw_string.rs').read_bytes()),opt=level,cases=count,actual=sha(got),raw_equal=target_body==code,compiler_hex=code.hex(),file_offset=off,compiler_size=size,compiler_sha256=sha(code),masks=[]), sort_keys=True))

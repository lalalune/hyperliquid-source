"""Static #115 RawValue diagnostics and buffered visitor replay."""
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
for f in (src/"error_body.rs",src/"keys.rs",src/"error_code.rs",src/"message.rs",src/"data.rs",src/"data_map.rs",src/"tests/data_map.rs",src/"raw_json.rs",src/"tests/raw_json.rs",src/"raw_array.rs",src/"tests/raw_array.rs",src/"raw_number.rs",src/"tests/raw_number.rs",src/"raw_string.rs",src/"tests/raw_string.rs",src/"raw_object.rs",src/"tests/raw_object.rs",src/"raw_expected.rs",packet/"probe.rs"):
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
ins={}
for lo,hi in [(0x17077c0,0x1707920),(0x17006b0,0x17009b7),(0x173ed60,0x173edb5),
              (0x17009c0,0x1700a07),(0x5c56920,0x5c569d8),(0x5c50d80,0x5c50de4),
              (0x16b4830,0x16b50f2),(0x1700f00,0x17019de),(0x1742270,0x1742403),
              (0x5c53f00,0x5c54718)]:
    for a,i in decode(lo,hi).items():
        ins[a]=i
        if lo==0x16b4830 and not 0x16b4aa6<=a<0x16b4b00:continue
        if lo==0x1700f00 and not (0x1701390<=a<0x1701436 or 0x170177b<=a<0x1701797 or 0x170187e<=a<0x170188e):continue
        show(i)
def imm(a):return ins[a].operands[-1].imm
def rip(a):return a+ins[a].size+ins[a].disp
for site,dest in [(0x16b4ab1,0x17077c0),(0x16b4ada,0x1700d90),(0x16b4aef,0x1742270),
                  (0x17078f0,0x17006b0),(0x17078fb,0x173ed60),(0x17009a1,0x173ed60),
                  (0x173ed74,0x17009c0),(0x17009d6,0x5c56920),(0x170090d,0x1700040),
                  (0x1700975,0x1700040),(0x1700996,0x16ffc80)]:
    assert imm(site)==dest
rels=check_output(['readelf','-rW',target],text=True).splitlines()
for site,dest in [(0x170094a,0x5c50d80),(0x17008ca,0x5c54bd0),(0x17422c8,0x5c54e90),(0x174233a,0x5c53f00)]:
    row,=(r for r in rels if r.startswith(f'{rip(site):016x} '))
    print(row)
    assert 'R_X86_64_RELATIVE' in row and int(row.split()[-1],16)==dest
assert rip(0x17008ca)==rip(0x5c50da1)==rip(0x5c50dbe)==rip(0x5c50dd9)
for va,n in [(rip(0x17422f6),23),(rip(0x5c53f1c),9),(rip(0x17006e7),132)]:
    print(hex(va),b[va:va+n].hex())
assert b[rip(0x5c53f1c):rip(0x5c53f1c)+9]==b' at line '
jt=rip(0x17006e7)
arms={91+i:jt+d for i,d in enumerate(struct.unpack_from('<33i',b,jt)) if jt+d!=0x1700952}
assert arms=={91:0x1700936,102:0x17006f8,110:0x170086b,116:0x17007f7,123:0x170092d}
stream,expected=bytearray(),bytearray()
count=0
def case(x,p,tag,payload=0,depth=0):
    global count
    count+=1
    pre=x[:p]
    coords=struct.pack('<HH',1+pre.count(b'\n'),len(pre.split(b'\n')[-1]))
    result=coords+struct.pack('<BHQ',tag,p,payload)
    for _ in range(depth):
        x=prefix+json.dumps(x.decode(), sort_keys=True).encode()
        result=coords+struct.pack('<BH',255,len(x))+result
        x+=b',bad'
    stream.extend(struct.pack('<H',len(x))+x)
    expected.extend(result)
prefix=b'{"$serde_json::private::RawValue":'
space=bytes(i for i in range(33) if imm(0x17077ec)>>i&1)
eof=128+imm(0x17008d5)
assert eof==128+imm(0x1707820)
wrong=128+imm(0x1700923)
other=128+imm(0x1700988)
from itertools import product
for lead in [b'',b'\n',b'\r\n  ',b'\t \r']:
    x=prefix+lead
    case(x,len(x),eof)
    for a in range(128):
        if a in space+b'"-0123456789' or a in arms:continue
        case(x+bytes([a]),len(x)+1,other)
    for head,sites,end in [(102,[0x1700717,0x1700738,0x1700759,0x170077a],0x1700785),
                           (110,[0x1700886,0x17008a3,0x17008bc],0x17008c3),
                           (116,[0x1700816,0x1700837,0x1700858],0x1700863)]:
        word=bytes([head]+list(map(imm,sites)))
        for j in range(1,len(word)):
            case(x+word[:j],len(x)+j,eof)
            for a in range(128):
                if a!=word[j]:case(x+word[:j]+bytes([a]),len(x)+j+1,wrong)
        for a in range(128):
            case(x+word+bytes([a]),len(x)+len(word),imm(end)&255,imm(end)>>8)
    for a,site in [(91,0x1700939),(123,0x1700930)]:
        for tail in product(range(128),repeat=2):
            case(x+bytes((a,*tail)),len(x),imm(site))
    for n in list(range(-128,129))+[-2**63,2**64-1]:
        v=x+str(n).encode()
        case(v+b'!',len(v),imm(0x5c50dd2 if n<0 else 0x5c50d9a),n%(2**64))
    for num in [b'-0',b'-1.25',b'1e3',b'18446744073709551616']:
        case(x+num+b'}',len(x+num),imm(0x5c50db7),struct.unpack('<Q',struct.pack('<d',float(num)))[0])
    for num,p,t in [(b'-',1,5),(b'-x',2,13),(b'01',2,13),(b'0.',2,5),(b'1e+',3,5),(b'1e!',3,13)]:
        case(x+num,len(x)+p,128+t)
    for depth in range(1,5):
        for token,tag in [(b'',5),(b'!',10),(b'[',2),(b'{"x"',3),(b'fa',5),(b'null!',22),
                          (b'["\xc3\xa9",]',21),(b'"\\q',12),(b'1e+',5)]:
            case(lead+token,len(lead+token),128+tag,depth=depth)
        case(lead+prefix+b'[!',len(lead+prefix),imm(0x1700939),depth=depth)
print('inputs',sha(stream),'expected',sha(expected),'cases',count)
with TemporaryDirectory(dir='work') as tmp:
    exe=Path(tmp)/'probe'
    for level in ('0','3'):
        check_output(['rustc','--edition=2021','-Copt-level='+level,packet/'probe.rs','-o',exe])
        got=check_output([exe],input=stream)
        assert got==expected
        for label,start,end in [('marker',0x17077c0,0x1707920)]:
            target_body=b[start-4096:end-4096]
            sym,=(r for r in check_output(['nm','-SC',exe],text=True).splitlines() if r.endswith(' probe::arrays::'+label))
            addr,size=[int(x,16) for x in sym.split()[:2]]
            sec,=(r.split() for r in check_output(['objdump','-h',exe],text=True).splitlines() if ' .text ' in r)
            off=addr-int(sec[3],16)+int(sec[5],16)
            code=exe.read_bytes()[off:off+size]
            assert len(code)==size
            print(json.dumps(dict(target=sha(b),address=hex(start),size=end-start,label='probe::arrays::'+label,dependency='shared serialization inferred',source_sha256=sha((src/'raw_object.rs').read_bytes()),opt=level,cases=count,actual=sha(got),raw_equal=target_body==code,compiler_hex=code.hex(),file_offset=off,compiler_size=size,compiler_sha256=sha(code),masks=[]), sort_keys=True))

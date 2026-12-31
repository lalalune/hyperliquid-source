"""Static #115 object path and buffered visitor replay."""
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
for f in (src/"error_body.rs",src/"keys.rs",src/"error_code.rs",src/"message.rs",src/"data.rs",src/"data_map.rs",src/"tests/data_map.rs",src/"raw_json.rs",src/"tests/raw_json.rs",src/"raw_array.rs",src/"tests/raw_array.rs",src/"raw_number.rs",src/"tests/raw_number.rs",src/"raw_string.rs",src/"tests/raw_string.rs",src/"raw_object.rs",src/"tests/raw_object.rs",packet/"probe.rs"):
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
for lo,hi in [(0x1700f00,0x17019de),(0x16b4830,0x16b50f2),(0x17053a0,0x1705503),
              (0x16c05a0,0x16c070e),(0x1705510,0x1705619),(0x1700a10,0x1700ac3),
              (0x17077c0,0x1707920),(0x1700d90,0x1700efd),(0x16ffc80,0x16ffce6),
              (0x172d810,0x172dfb5)]:
    for a,i in decode(lo,hi).items():
        ins[a]=i
        if lo==0x172d810 and not 0x172db20<=a<0x172dbd0:continue
        if lo==0x1700f00 and not (0x1700f94<=a<0x1700fb3 or 0x170134f<=a<0x1701436 or 0x170188e<=a<0x170189c):continue
        show(i)
def imm(a):return ins[a].operands[-1].imm
def rip(a):return a+ins[a].size+ins[a].disp
table=rip(0x1700fa2)
print(hex(table),b[table:table+132].hex())
assert table+struct.unpack_from('<i',b,table+4*(123-91))[0]==0x170134f
for dest,sites in [(0x16b4830,[0x1701390]),(0x1700a10,[0x17013b2]),
                   (0x17053a0,[0x16b4857,0x1705524]),(0x16c05a0,[0x16b48a0]),
                   (0x1705510,[0x16b4cd6]),(0x1700f00,[0x16b4b1e,0x16b4d73,0x1700ddd]),
                   (0x17077c0,[0x16b4ab1]),(0x1700d90,[0x16b4ada]),
                   (0x172d810,[0x16b4c6f,0x16b4e68])]:
    assert all(imm(i)==dest for i in sites)
assert rip(0x16c05d5)==rip(0x1705572)==rip(0x170786d)==0x64e08f8
assert rip(0x16c0622)==rip(0x16c0672) and rip(0x16c062a)==rip(0x16c067a)
a,b2=rip(0x16c062a),rip(0x16c0622)
print(hex(a),b[a:a+16].hex(),hex(b2),b[b2:b2+16].hex())
assert b[a+14:a+16]==b[b2:b2+2]
marker=(b[a:a+14]+b[b2:b2+16]).decode()
assert len(marker)==imm(0x16c060d)==imm(0x16c0661)==30
mask=imm(0x17053c2)
space=bytes(x for x in range(33) if mask>>x&1)
missing,key,sep,after,trailing,colon,extra=[imm(x) for x in
    (0x17053f6,0x170543f,0x17054d5,0x1705497,0x17054c2,0x16b4fa9,0x1700aa1)]
assert missing==imm(0x16b4917)==imm(0x16b4ecd)==imm(0x1700a5b)
assert colon==imm(0x16b4fb7)==imm(0x16b4fdb)
assert trailing==imm(0x1700a76) and key==imm(0x17054e3)
assert after==imm(0x1707820)
limit=imm(0x1700dd3)>>8
stream,expected=bytearray(),bytearray()
count=0
def emit(v):
    if v is None:return b'e'
    if type(v)==bool:return bytes([102+v])
    if type(v)==str:
        x=v.encode()
        return b'S'+struct.pack('<H',len(x))+x
    if type(v)==list:return b'['+b''.join(map(emit,v))+b']'
    if type(v)==dict:return b'{'+b''.join(emit(k)+emit(x) for k,x in v.items())+b'}'
    if type(v)==float:return b'\0'+struct.pack('<d',v)
    return struct.pack('<Bq',1 if v>=0 else 2,v)
def case(x,v):
    global count
    count+=1
    stream.extend(struct.pack('<H',len(x))+x)
    expected.extend(struct.pack('<BH',*v) if type(v)==tuple else emit(v))
def enc(v):return json.dumps(v,separators=(',',':'), sort_keys=True).encode()
from itertools import product
keys=['a','é','😀','', 'a"b','\n','\\']
vals=[True,False,None,42,-12,1.25,'é',[{},False],{'y':[1]}]
for x,y,z in product(keys,repeat=3):
    for v in vals:
        token=b'{'+enc(x)+b':true,'+enc(y)+b':null,'+enc(z)+b':'+enc(v)+b'}'
        case(token,{x:True,y:None,z:v})
        case(b'[ '+token+b' ]',[{x:True,y:None,z:v}])
for v in vals:
    case(enc({marker:enc(v).decode()}),v)
    case(enc({'x':None,marker:enc(v).decode()}),{'x':None,marker:enc(v).decode()})
    for k in range(len(marker)):
        other=marker[:k]+chr(ord(marker[k])^1)+marker[k+1:]
        case(enc({other:enc(v).decode()}),{other:enc(v).decode()})
# Corrupt each delimiter state with all one and two byte ASCII suffixes.
# Stop before a valid transition so the expectation concerns this state alone.
for prefix,valid,eof,wrong in [
        (b'{',b'"}',missing,key),(b'{"x"',b':',missing,colon),
        (b'{"x":true',b',}',missing,sep),(b'{"x":true,',b'"',after,key),
        (b'{"x":true,"y"',b':',missing,colon),
        (b'{'+enc(marker),b':',missing,colon),
        (enc({marker:'true'})[:-1],b'}',missing,extra)]:
    for n in range(3):
        for raw in product(range(128),repeat=n):
            tail=bytes(raw)
            token=tail.lstrip(space)
            if token and token[0] in valid:continue
            error=wrong if token else eof
            if (wrong==extra and token.startswith(b',')) or (eof==after and token.startswith(b'}')):
                error=trailing
            case(prefix+tail,(error,len(prefix)+n-len(token)+bool(token)))
for depth in range(limit+1):
    opening=b'{"k":'*depth
    if depth>=limit:
        case(opening,(24,5*(limit-1)+1))
    else:
        v=None
        for _ in range(depth):v={'k':v}
        case(opening+b'null'+b'}'*depth,v)
print('inputs',sha(stream),'expected',sha(expected),'cases',count)
with TemporaryDirectory(dir='work') as tmp:
    exe=Path(tmp)/'probe'
    for level in ('0','3'):
        check_output(['rustc','--edition=2021','-Copt-level='+level,packet/'probe.rs','-o',exe])
        got=check_output([exe],input=stream)
        assert got==expected
        for label,start,end in [('has_key',0x17053a0,0x1705503),('fields',0x16b4830,0x16b50f2)]:
            target_body=b[start-4096:end-4096]
            sym,=(r for r in check_output(['nm','-SC',exe],text=True).splitlines() if r.endswith(' probe::arrays::'+label))
            addr,size=[int(x,16) for x in sym.split()[:2]]
            sec,=(r.split() for r in check_output(['objdump','-h',exe],text=True).splitlines() if ' .text ' in r)
            off=addr-int(sec[3],16)+int(sec[5],16)
            code=exe.read_bytes()[off:off+size]
            assert len(code)==size
            print(json.dumps(dict(target=sha(b),address=hex(start),size=end-start,label='probe::arrays::'+label,dependency='shared serialization inferred',source_sha256=sha((src/'raw_object.rs').read_bytes()),opt=level,cases=count,actual=sha(got),raw_equal=target_body==code,compiler_hex=code.hex(),file_offset=off,compiler_size=size,compiler_sha256=sha(code),masks=[]), sort_keys=True))

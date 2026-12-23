"""Strict Unicode continuation from #115 DelayedAction. MIT."""
import struct
import sys
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'string-escapes'))
from compare import image, ins, imm, ref, slot, body, project, compare

assert imm(0x5c56105)==0x5c56110
body(0x5c56110)
assert imm(0x5c56130)==imm(0x5c56229)==0x5c571d0
body(0x5c571d0)

def table(call):
    address=slot(call)
    raw=image.read(address,512)
    print(hex(address),raw.hex())
    return struct.unpack('<256h',raw)

high,low=table(0x5c57219),table(0x5c57220)
def lane(a):
    raw=image.read(ref(a),16)
    print(hex(ref(a)),raw.hex())
    return int.from_bytes(raw[:4],'little')

mask,prefix=lane(0x5c5649d),lane(0x5c564a9)
assert imm(0x5c562ba)==imm(0x5c562f4)==imm(0x5c5725b)
assert imm(0x5c56388)==0x5c564e7 and imm(0x5c563d4)==0x5c564f6
eof='E'+str(imm(0x5c5725b))
invalid='E'+str(imm(0x5c57270))
surrogate='E'+str(imm(0x5c564c0))
marker='E'+str(imm(0x5c56508))

def unit(s):
    if len(s)<=imm(0x5c571e8):
        return eof
    x=((high[s[0]]|low[s[1]])<<imm(0x5c5723f))|high[s[2]]|low[s[3]]
    return invalid if x<0 else x

def decode(s,i,out,flip):
    a=unit(s[i:i+4])
    if isinstance(a,str):
        return a
    i+=4
    if a & imm(0x5c56150)==imm(0x5c56155):
        return surrogate
    if ((a+imm(0x5c56169))&65535)>=imm(0x5c56171):
        for address in (0x5c561de,0x5c5620a):
            if i==len(s):
                return eof
            if s[i]!=imm(address):
                return marker
            i+=1
        b=unit(s[i:i+4])
        if isinstance(b,str):
            return b
        if ((b+ins[0x5c5623f].operands[1].mem.disp)&65535)<=imm(0x5c5624a):
            return surrogate
        hi=((a+imm(0x5c56435))&65535)<<imm(0x5c56440)
        lo=(b+ins[0x5c56443].operands[1].mem.disp)&65535
        code=hi+lo+imm(0x5c56456)
        packed=((code>>18)|((code>>4)&0xff00)|(((hi|lo)<<10)&0xff0000)|(b<<24))
        out.extend(((packed&mask)|prefix^flip).to_bytes(4,'little'))
        return i+4
    if a<imm(0x5c5617f):
        out.append(a)
    else:
        if a<imm(0x5c56367):
            out.append((a>>6)|imm(0x5c56379))
        else:
            out.extend([(a>>12)|imm(0x5c5654c),((a>>6)&63)|imm(0x5c56555)])
        out.append((a&imm(0x5c56564))|imm(0x5c56568))
    return i

def oracle(s,flip):
    return project(s,unicode=lambda s,i,out:decode(s,i,out,flip))

cases=[]
for n in range(65536):
    digits=b'%04X'%n
    cases.append(b'"\\u'+digits+b'"')
    cases.append(b'"\\u'+digits+b'\\udfff!"')
    cases.append(b'"\\ud800\\u'+digits+b'"')
for p in (b'"\\u',b'"Z\\n\\uDBFF\\u'):
    for k in range(4):
        for b in range(256):
            t=p+b'0'*k+bytes([b])
            cases.extend([t,t+b'0'*(3-k)+b'\\t"X'])
for p in (b'"\\uD800',b'"\\uD800\\'):
    cases.append(p)
    cases.extend(p+bytes([b])+b'0000"' for b in range(256))
cases.extend([b'"\\u',b'"\\ud800\\u',b'"\\ud83d\\ude80\\u0061"',b'"\\uDBFF\\uDFFF"'])
for a in range(0xd800,0xdc00):
    cases.extend(b'"\\u%04x\\u%04x"'%(a,b) for b in range(0xdc00,0xe000))
compare(cases,oracle)

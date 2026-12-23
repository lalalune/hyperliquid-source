"""MIT. Compare the two #115 exponent readers and project their payloads."""
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'fraction-scale'))
from compare import body, image, ins, ref, slot, imm, scaled, compare, sign

a,b = 0x1d76760,0x5c515f0
assert imm(0x1d75ee4) == imm(0x1d76031) == a
assert imm(0x5c524b5) == b
body(a)
body(b)
assert slot(0x1d769b1) == slot(0x5c51841) == 0x5c525c0
body(0x5c525c0)
assert int.from_bytes(image.read(ref(0x5c5261b),8),'little') == sign
assert imm(0x1d76975) == imm(0x5c52633) == 14
assert ref(0x1d7687a) == ref(0x1d76050)
assert ref(0x1d76882) == ref(0x1d76058)
assert ref(0x1d768aa) == ref(0x1d7607f)
assert ref(0x1d76928) == ref(0x1d760f8)
assert slot(0x1d768ee) == 0x945558
size = image.fdes[a]-a
assert size == image.fdes[b]-b
left,right = image.read(a,size),image.read(b,size)
print('raw equal',sum(x==y for x,y in zip(left,right)), 'of',size)
for addr in sorted(i for i in ins if a <= i < a+size):
    x,y = ins[addr],ins[addr-a+b]
    assert x.size == y.size and x.mnemonic == y.mnemonic
    if x.bytes == y.bytes:
        continue
    offset = x.disp_offset or x.imm_offset
    assert offset and offset+4 == x.size and x.bytes[:offset] == y.bytes[:offset]
    if x.mnemonic == 'call' and 'rip' not in x.op_str:
        assert (imm(x.address),imm(y.address)) == (0x1d77b20,0x5c52670)
        print('distinct constructor targets',hex(x.address),hex(y.address))
    elif x.mnemonic == 'lea':
        for va in (ref(x.address),ref(y.address)):
            raw = image.read(va,24)
            length = int.from_bytes(raw[8:16],'little')
            print('panic location',hex(va),raw.hex(),hex(image.ptr(va)),length)
        assert image.read(ref(x.address)+8,16) == image.read(ref(y.address)+8,16)
        assert image.ptr(ref(x.address)) == image.ptr(ref(y.address))
    else:
        assert 'rip'  in x.op_str and ref(x.address) == ref(y.address)
        print('same RIP target',hex(x.address),hex(y.address),hex(ref(x.address)))

def project(s,flip):
    base,tail = s.lower().split(b'e',1)
    negative = base.startswith(b'-')
    whole,_,frac = base.lstrip(b'-').partition(b'.')
    while int(whole+frac) >= 1<<64:
        frac = frac[:-1]
    n = int(whole+frac)
    minus = tail.startswith(bytes([imm(0x1d7679e) ^ flip]))
    if minus or tail.startswith(bytes([imm(0x1d76798)])):
        tail = tail[1:]
    if not tail:
        return str(imm(0x1d7694c))
    power = 0
    for j,c in enumerate(tail):
        digit = (c+imm(0x1d767cb))%256
        if digit >= imm(0x1d767cf):
            if not j:
                return str(imm(0x1d769b7))
            break
        if power > imm(0x1d76804) and (power != imm(0x1d7680d) or digit > imm(0x1d7681a)):
            if not minus and n:
                return str(imm(0x5c52633))
            return f'FloatBits({sign if negative else 0})'
        power = 10*power+digit
    e = max(-2**31,(-power if minus else power)-len(frac))
    return scaled(n,e,negative)

cases = set()
for base in (b'1e',b'-0E',b'-2.50e',b'18446744073709551615.99E',b'0.00001e',b'1.7976931348623157e'):
    for prefix in (b'',b'+',b'-',b'2'):
        cases.add(base+prefix)
        cases.update(base+prefix+bytes([i]) for i in range(256))
    for e in list(range(-670,341))+[2147483646,2147483647,2147483648,2147483649,10**120]:
        for suffix in (str(e),str(-abs(e)),'+000'+str(abs(e))):
            cases.add(base+suffix.encode()+b']')
compare(cases,project)

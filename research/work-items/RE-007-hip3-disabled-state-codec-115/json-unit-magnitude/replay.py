"""Static number branch model. Only Rust reconstruction is executed."""
from pathlib import Path
import sys
here = Path(__file__).parent
sys.path.insert(0, str(here.parent / "json-unit-value"))
from replay import body, compare, img, fde

cases = [b"-"] + [b"-" + bytes([x]) for x in range(128)]
for sign in (b"", b"-"):
    for stem in (b"0", b"1", b"987654321", b"1844674407370955161", b"18446744073709551615"):
        cases.extend(sign + stem + bytes([x]) + b"99}" for x in range(128))
    cases.extend(sign + str(2**64 + i).encode() for i in range(-256, 257))

for caller, a in [(0x1d76fd0, 0x1d76380), (0x3ef2ab0, 0x3ef2440)]:
    outer = body(caller)
    for off in (0x25d, 0x2c5):
        assert outer[caller+off].mnemonic == "call" and outer[caller+off].op_str == hex(a)
    assert outer[caller+0x25b].op_str == "edx, edx"
    assert outer[caller+0x2c0].op_str == "edx, 1"
    code = {k-a: v for k,v in body(a).items()}
    def imm(k):
        return code[k].operands[-1].imm
    for k, dest in [(0x13,0x128),(0x2c,0x64),(0x40,0x112),(0x6c,0x16e),
                    (0xd3,0x10a),(0xd8,0xa0),(0xdd,0xe5),(0xe3,0xa0),(0x177,0x131)]:
        assert imm(k) == a + dest
    assert [k for k,i in code.items() if i.op_str.startswith("qword ptr [rsi + 0x28],")] == [0x25,0xa4]
    assert code[0xdf].mnemonic == "cmp" and code[0xe3].mnemonic == "jbe"
    assert code[0x8f].disp == 1 and code[0xab].operands[1].mem.scale == 4
    for k in (0x5a,0x11a,0x13c):
        print("direct", hex(imm(k)), hex(fde[imm(k)]))
    call = code[0xed]
    slot = call.address + call.size + call.disp
    assert slot == 0x64e1340
    record = img.relative_addends([slot])[slot]
    print("long helper", hex(slot), record, hex(fde[record[1]]))

    def model(s, consume=False, limit=0):
        i = int(s.startswith(b"-"))
        if i == len(s):
            return "current", imm(0x128), i
        first = s[i]
        i += 1
        if first == imm(0x29):
            if i < len(s) and (s[i]+imm(0x3c))%256 < imm(0x3e):
                return "peek", imm(0x46), i+consume
            return "short", 0, i
        if (first+code[0x64].disp)%256 >= imm(0x68):
            return "current", imm(0x16e), i
        value = (first + imm(0x7c))%256
        while i < len(s):
            digit = (s[i]+imm(0xcb))%256
            if digit >= imm(0xcf):
                break
            if value > imm(0x72) and (value != imm(0x72)+1 or digit > imm(0xdf)+limit):
                return "long", value, i+consume
            value = value*10+digit
            i += 1
        return "short", value, i

    results = [model(s) for s in cases]
    for mutation in [dict(consume=True), dict(limit=-1)]:
        errors = sum(model(s,**mutation)!=r for s,r in zip(cases,results))
        print(mutation, errors)
        assert errors
    expected = ["%d %s %d %d" % (int(s[0]!=45), *r) for s,r in zip(cases,results)]
    compare([s.hex() for s in cases], expected, here/"probe.rs", "dex-mag")

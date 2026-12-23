"""Recheck the captured-value controls alongside the local-name projection."""
from lookup import code, groups, img, md, records, show, slot

for a,b in [(0x162c890,0x162ced6),(0x164df60,0x1653a7f),(0x1674f30,0x167523d)]:
    img.fde(a,b)
    print("FDE",hex(a),hex(b))
    for i in md.disasm(img.read(a,b-a),a):
        code[i.address] = i
    assert i.address+i.size == b

for a,b in [(0x162cdfe,0x162ce57),(0x16311e3,0x1631296),(0x1651a06,0x1651a75),
            (0x167508d,0x1675094),(0x167516b,0x167516f)]:
    for pc in sorted(k for k in code if a<=k<b):
        show(pc)
for pc,callee in [(0x16311e3,0x162c890),(0x163124a,0x166abb0),(0x16343d1,0x164df60)]:
    print(img.writer(slot(code[pc]),callee))
for pc,op,target in [(0x162ce23,"je",0x162ce33),(0x162ce45,"je",0x162ce4f),
                     (0x1631224,"je",0x1631240),(0x1631265,"jb",0x163128d),
                     (0x1631290,"je",0x16316a0),(0x1651a10,"jb",0x16500ad),
                     (0x1651a1d,"jne",0x16500ad),(0x1651a70,"call",0x1674f30)]:
    assert (code[pc].mnemonic,code[pc].operands[0].imm)==(op,target)
assert code[0x16311e9].op_str=="ebp, eax"
assert code[0x162ce1d].operands[1].imm==0x2d2d
assert code[0x162ce33].operands[1].imm==2
assert code[0x162ce51].operands[1].imm==1
assert code[0x1631218].operands[1].imm==2
assert code[0x163125c].operands[1].imm==2
limit=code[0x1651a06].operands[1].imm
repeat=code[0x1651a16].operands[1].imm
allow=code[0x162cdfe].operands[1].imm << 8
assert (limit,repeat,allow)==(2,2,4096)
for row in records["options"]:
    if row["longName"] in groups["value"]:
        flags=int(row["initialFlags"],16)
        assert not flags & allow and (flags ^ allow) & allow
        def duplicate(n, settings, threshold):
            return n >= threshold and not settings & repeat
        assert [duplicate(n,flags,limit) for n in (1,2,3)]==[False,True,True]
        assert not duplicate(2,flags ^ repeat,limit)
        assert not duplicate(2,flags,limit+1)
        print(row["longName"],hex(flags),"allow flip, count 1/2/3, repeat flip, threshold+1 OK")
msg=img.relative(0x167508d,b"\x48\x8d\x35")
assert msg==0x43386c and code[0x167516b].operands[1].imm==13
fmt=img.read(msg,85)
assert b"was provided more than once" in fmt
print(hex(msg),repr(fmt))

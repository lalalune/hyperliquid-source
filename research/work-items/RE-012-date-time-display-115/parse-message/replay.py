"""Static ELF evidence and locally compiled differential oracle."""
import re
import runpy
import sys
from pathlib import Path

packet = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
ordinal = runpy.run_path(str(packet.parent / "ordinal-stamp/replay.py"))
from replay import body, references, image, rela, frames, replay

checked = ordinal["checked"]
caller = body(0x15711c0, 0x157131e)
checked(image[0x15701c0:0x157031e], "c9f12010bb3c9d0fda9c9f10a0852ee37e06837d5d3de61bcc025847c13700e4")
assert references(caller) == [(0x1571285,0x6405668),(0x157128c,0x6405818),(0x15712c4,0x64e1260)]
assert [i.op_str for i in caller if i.mnemonic=="call"] == ["0x1620be0","qword ptr [rip + 0x4f6ff96]","0x15b1080"]
assert "pc=0000000001620be0..0000000001621728" in frames
checked(image[0x161fbe0:0x1620728],"941b05e33c492a4953c4eb489ffc6bc30640798d6ed2e57f488179371569e513")
items = image[0x6403668:0x6403818]
checked(items,"b69465c2b9e69c94b4995b6b6192fa73d08b65dc051b2debd2e8e6d64e23d6a8")
for j in range(18):
    print(hex(0x6405668+24*j),items[24*j:24*j+24].hex())
for slot,dest in [(0x64e1260,0x1627e60),(0x64056a0,0x46c75f),(0x64056e8,0x46c75f),
                  (0x6405730,0x46c760),(0x6405778,0x46c761),(0x64057c0,0x46c761)]:
    row, = re.findall(rf"^{slot:016x} .*?R_X86_64_RELATIVE +{dest:x}$",rela,re.M)
    print(row)
assert image[0x46c75f:0x46c762]==b"-T:"
print("46c75f",image[0x46c75f:0x46c762].hex())
import struct
adapter=body(0x1571050,0x15711b9)
checked(image[0x1570050:0x15701b9],"0c26d0cf200b0d5ac808b3e63c858cc3f554cf8c6150d1ca00cac5b6f341a0a8")
assert references(adapter)==[(0x1571117,0x6405668),(0x157111e,0x6405818),(0x1571159,0x64e1260)]
assert [i.operands[0].imm for i in adapter if i.address in (0x157112f,0x15711a8)]==[0x1620be0,0x14a96c0]
body(0x14cac50,0x14cacde)
messages=[]
for a,z,t,h in [
    (0x14a96c0,0x14a97f6,0x45d8cc,"20e683390129cef23df0648263b231f08e287d3112912a79fd8880cfc9fc0341"),
    (0x15b1080,0x15b11af,0x468764,"19a8a3fc2ed18bce32b3086c4d0912f3678e6053da25ba909f932e9633b9f358"),
]:
    ins=body(a,z)
    checked(image[a-4096:z-4096],h)
    refs=dict(references(ins))
    assert t in refs.values() and 0x64df508 in refs.values()
    assert any(i.mnemonic=="call" and i.op_str=="0x14cac50" for i in ins)
    lookup={i.address:i for i in ins}
    def decode(data):
        rows=[]
        for index,rel in enumerate(struct.unpack("<7i",data)):
            mov=lookup[t+rel]
            assert mov.mnemonic=="mov"
            n=mov.operands[1].imm
            addr=refs[mov.address+mov.size]
            rows.append((addr,n,image[addr:addr+n]))
        return rows
    raw=image[t:t+28]
    rows=decode(raw)
    print(hex(t),raw.hex())
    for k,(addr,n,data) in enumerate(rows):
        print(k,hex(addr),n,data.hex(),data)
    assert len(set(rows))==7 and decode(raw[4:8]+raw[:4]+raw[8:])!=rows
    print("swapped range and conflict destinations detected")
    messages.append(rows)
assert messages[0]==messages[1]
row,=re.findall(r"^00000000064df508 .*memcpy@GLIBC_2.14 .*",rela,re.M)
print(row)
replay(packet, ("parsed_stamp","ordinal_stamp","civil_stamp","split_stamp","iso_stamp",
                "week_stamp","parsed_record","fixed_items","parse_message"))

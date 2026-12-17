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
replay(packet, ("parsed_stamp","ordinal_stamp","civil_stamp","split_stamp","iso_stamp",
                "week_stamp","parsed_record","fixed_items"))

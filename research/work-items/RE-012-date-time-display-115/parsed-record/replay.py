"""Authenticate both calendar paths and compare local Rust offline."""
from pathlib import Path
import sys
import runpy
import re

packet = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
ordinal = runpy.run_path(str(packet.parent / "ordinal-stamp/replay.py"))
from replay import body, image, references, replay, rela

ordinal["date"]()
checked = ordinal["checked"]
for a, z, digest in [
    (0x1627be0, 0x1627c66, "8731a5cf91c94d5a45e9aa6ff066a0bcde666c27db8dd7642a7d8b0e17300d08"),
    (0x1627c70, 0x1627d53, "c2cf5aa7d982d173fd75ab2baea7be741c0335a6da41099676f97234432c9e42"),
]:
    body(a, z)
    checked(image[a-4096:z-4096], digest)
checked(image[0x46c2a8:0x46c2a8+832], "94fc8462c489b45a7a7004d5e6894108982622f3c9382ef8424dd403029355b6")
row, = re.findall(r"^00000000064e0bc0 .*?R_X86_64_RELATIVE +162ab10$", rela, re.M)
print(row)
body(0x162ab10, 0x162ac38)
checked(image[0x1629b10:0x1629c38], "65001becf2380e1aa34c450b9d959abb875cf97297e6d0478bbcf9255449bd82")
row, = re.findall(r"^00000000064e1b50 .*?R_X86_64_RELATIVE +1628dd0$", rela, re.M)
print(row)
ctor = body(0x1628dd0, 0x1628f50)
checked(image[0x1627dd0:0x1627f50], "b3af1752a511c6afcf46a5b146f78f64ab09e404c84f6f3609e298e0847180ba")
assert dict(references(ctor))[0x1628dfe] == 0x46be3b
from replay import md
def slot(start, stop):
    return dict(references(md.disasm(image[start-4096:stop-4096],start)))[start]
assert slot(0x1627922,0x1627928) == 0x64e1b50
assert slot(0x162777d,0x1627783) == slot(0x1627c94,0x1627c9a) == 0x64e0bc0
week = body(0x1627320,0x162742e)
checked(image[0x1626320:0x162642e],"8450d6e9c176919d2da998e3588360872b0d949b5e5f7b3248f4334fe3563cd3")
assert references(week) == [(0x1627378,0x46be3b)]
for a in (0x162795e,0x162799e):
    call, = md.disasm(image[a-4096:a-4091],a)
    assert call.mnemonic == "call" and call.operands[0].imm == 0x1627320
replay(packet, ("parsed_stamp", "ordinal_stamp", "civil_stamp", "split_stamp", "iso_stamp","week_stamp","parsed_record"))

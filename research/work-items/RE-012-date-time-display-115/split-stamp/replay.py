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
assert image[0x162653d:0x1626543].hex() == "83fe460f43c8"
print("pivot comparison and unsigned cmovae verified")
replay(packet, ("parsed_stamp", "ordinal_stamp", "civil_stamp", "split_stamp"))

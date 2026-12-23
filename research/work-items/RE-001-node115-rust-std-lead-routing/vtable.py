"""Print the R_X86_64_RELATIVE addends of 8-byte slots in [start, end) of node 115 and the C string each one points at."""
import struct, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import route
data = route.BINARY.read_bytes()
secs = route.elf(data)
rela = secs[".rela.dyn"]
rel = dict()
for j in range(rela[5] // 24):
    off, info, add = struct.unpack_from("<QQq", data, rela[4] + 24 * j)
    if info & 0xffffffff == 8:
        rel[off] = add
def fileoff(va):
    for s in secs.values():
        if s[1] == 1 and s[3] <= va < s[3] + s[5]:
            return s[4] + va - s[3]
start, end = int(sys.argv[1], 16), int(sys.argv[2], 16)
for a in range(start, end, 8):
    raw, = struct.unpack_from("<Q", data, fileoff(a))
    add = rel.get(a)
    text = ""
    if add is not None and fileoff(add) is not None:
        o = fileoff(add)
        s = data[o:o + 64].split(b"\0")[0]
        if s.isascii() and len(s) >= 4:
            text = s.decode()
    print(hex(a), "relative" if add is not None else "raw", hex(add if add is not None else raw), text)

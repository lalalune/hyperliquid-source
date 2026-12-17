"""#115 reader -> user table -> two scalar HTTP responses."""
import collections
import contextlib
import io
import os
from pathlib import Path
import runpy
import struct
import subprocess

here = Path(__file__).resolve().parent
with contextlib.redirect_stdout(io.StringIO()):
    query = runpy.run_path(str(here.parent/"abstraction-queries/replay.py"))
    index = runpy.run_path(str(here.parent/"position-miss-index/replay.py"))
h = index["h"]
print(query["v"]["digest"])
for file in ("handler.rs","position.rs","position/cache.rs","position/account.rs"):
    print(file,h.sha((Path("src/info-api/src")/file).read_bytes()))
for a,b in [(0x2a8a600,0x2a8a76f),(0x26fe6d0,0x26fe80c),(0x2b6e540,0x2b6e6ab)]:
    ops = query["v"]["code"](a)
    end, sha = query["v"]["frames"][a]
    assert end == b
    print(hex(a),hex(end),sha)
    for i in ops:
        if a == 0x2a8a600 or i.mnemonic == "call":
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())

# Use the result table decoded from the ELF, never the Rust output log.
table = {}
for line in query["rows"]:
    flags,t,diff,kind,answer = line.split()
    if diff == "20":
        table.setdefault((int(flags),int(t)),[]).append(answer)
def cases():
    pack = struct.pack_into
    for i,(_,_,raw,_) in enumerate(index["cases"]()):
        assert len(raw) == 25000
        fault = i % 16
        tag = (i//16) % 5
        f = (i//80) % 4
        raw[256+0x7b8:256+0x7ba] = bytes([f&1,f>>1])
        pack("<Q",raw,11000+0xb00,256)
        raw[19000+96+68] = tag
        raw[14560] = 0
        if fault == 11:
            # Invalid constructor on a hit, even though selected bytes are valid.
            pack("<Q",raw,14500,1)
        if fault in (4,5,6):
            tag = 0
        stop = {7:"AccountIndex",9:"AccountIndex",10:"AccountIndex",
                11:"UserInitialization",12:"ContextSnapshot",13:"ContextSnapshot"}.get(fault)
        yield raw,stop or " ".join(table[f,tag])
        if fault:
            continue
        for mode in ("hit","miss","empty","invalid","ptr","guard","initialized"):
            d = raw.copy()
            pack("<QQ",d,256+0x14e0,19096,int(mode!="empty"))
            pack("<Q",d,14500,query["v"]["rel"][0x64fd9b0])
            pack("<I",d,14564,3)
            t = tag
            if mode in ("miss","initialized"):
                d[19096+72+(i//16)%20] ^= 1
                t = 0
            if mode == "empty":
                t = 0
            if mode == "initialized":
                pack("<I",d,14564,0)
                d[14560] = t = 2
            if mode == "guard":
                pack("<I",d,14564,1)
            if mode == "ptr":
                pack("<Q",d,11000+0xb00,0)
            if mode == "invalid":
                d[19096+68] = 5
            yield d,{"invalid":"ContextSnapshot","ptr":"ContextSnapshot",
                     "guard":"UserInitialization"}.get(mode," ".join(table[f,t]))

data,answers = zip(*cases())
blob = b"".join(data)
print("inputs",len(data),h.sha(blob),collections.Counter(answers))
for profile in ("debug","release"):
    exe = Path(os.environ["CARGO_TARGET_DIR"])/profile/"cases"
    out = subprocess.check_output([exe],input=blob)
    for i,(a,b) in enumerate(zip(answers,out.decode().splitlines(),strict=True)):
        assert a == b,(i,a,b)
    print(profile,len(answers),h.sha(out))

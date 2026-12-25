"""Nonce reserve_rehash in-place SSE conversion and short-table mirror."""
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from guard import edges, r, reserve

RANGES = [(114,168),(319,463)]
REFS = {331:(0x1be50,0x454f80),402:(0x1be50,0x454f80),436:(0xb92b8,0x64df568)}


def compare(a,b,s,v):
    mask = set()
    for off,(x,y) in REFS.items():
        assert r.entry.dest(a,s,off) == x and r.entry.dest(b,v,off) == y
        mask.update(range(off,off+4))
    changes = {i for lo,hi in RANGES for i in range(lo,hi) if a[i]!=b[i]}
    assert changes <= mask
    return len(changes)


def inspect(e,t,f):
    s,a,v,b = reserve(e,t,f)
    assert s == 0x2f160
    assert a[74:85] == b[74:85]
    print("capacity test",b[74:85].hex())
    assert b[83:85] == bytes.fromhex("761d")
    fields = list(r.fields(e,s,463))
    print(fields)
    assert fields == [(i,2,-4,".LCPI2_0",0x1be50,0) for i in (331,402)] + [
        (436,9,-4,"memmove",0,0)]
    def constant(x,y):
        assert x == y == bytes([128])*16
    x,y = e.read(0x1be50,16),t.read(0x454f80,16)
    constant(x,y)
    print("0x1be50",x.hex(),"0x454f80",y.hex())
    changes = compare(a,b,s,v)
    md = edges.cs.Cs(edges.cs.CS_ARCH_X86,edges.cs.CS_MODE_64)
    for start,data in [(s,a),(v,b)]:
        for lo,hi in RANGES:
            code = list(md.disasm(data[lo:hi],start+lo))
            assert sum(i.size for i in code) == hi-lo
            for i in code:
                print(hex(i.address),i.bytes.hex(), (i.mnemonic+" "+i.op_str).rstrip())
    print("compared raw-equal outside-fields",198,198-changes,198-12)
    rejected = 0
    for lo,hi in RANGES:
        for pos in range(lo,hi):
            bad = bytearray(b)
            bad[pos] ^= 1
            try:
                compare(a,bad,s,v)
            except AssertionError:
                rejected += 1
    for pos in range(16):
        bad = bytearray(y)
        bad[pos] ^= 1
        try:
            constant(x,bad)
        except AssertionError:
            rejected += 1
    assert rejected == 214
    print("target code and constant mutations rejected",rejected)
    for n in (4,8,16,32,64,128,256):
        groups = (n>>4)+int(n%16!=0)
        ctrl = bytearray(range(n)) + bytearray([255])*16
        for i in range(0,groups*16,16):
            for j in range(i,i+16):
                ctrl[j] = (255 if ctrl[j]>=128 else 0) | y[j-i]
        dst,count = (16,n) if n-1<15 else (n,16)
        ctrl[dst:dst+count] = ctrl[:count]
        expected = bytes([128])*min(n,128)+bytes([255])*max(0,n-128)
        assert ctrl == expected+bytes([255])*max(0,16-n)+expected[:16]
        print("model B groups destination length last16",n,groups,dst,count,ctrl[-16:].hex())


def run(folder,builds):
    edges.pair(*builds,inspect)
    for path,slot in [(folder/"one/out/release/nonce_lookup",0xb92b8),
                      (r.root/"artifacts/node/115/hl-node",0x64df568)]:
        lines = subprocess.check_output(["readelf","-Wr",path],text=True).splitlines()
        [line] = [l for l in lines if l.startswith(f"{slot:016x} ")]
        assert line.split()[2:] == ["R_X86_64_GLOB_DAT","0000000000000000",
                                     "memmove@GLIBC_2.2.5","+","0"]
        print(line)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=r.root/"work") as tmp:
        folder = Path(tmp)
        run(folder,[r.build(folder/n) for n in ("one","two")])

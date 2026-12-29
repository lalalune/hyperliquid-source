"""Replay the previous seeded builds and drive the inner insert handoff."""
import contextlib
import io
from pathlib import Path
import runpy
import tempfile

here = Path(__file__).resolve().parent
with contextlib.redirect_stdout(io.StringIO()) as earlier:
    prior = runpy.run_path(str(here.parent/"seeded-entry-i3918/replay.py"))
clean = lambda data: "\n".join(line.rstrip() for line in data.splitlines())+"\n"
assert clean(earlier.getvalue()) == (here.parent/"seeded-entry-i3918/offline.log").read_text(encoding="utf-8")
print("seeded entry replay identical")
run, node = prior["run"], prior["node"]
image = node.read_bytes()
digest = prior["r"]["digest"]
assert digest(image)==prior["r"]["pin"]
print("node115",digest(image))
for cmd in ["rustc","cargo","python3","readelf","objdump"]:
    print(run(cmd,"--version").splitlines()[0])
for a,b in [(0x5be3400,0x5be3b49),(0x5be1fd0,0x5be222b)]:
    line, = [x for x in prior["frames"] if f"pc={a:016x}..{b:016x}" in x]
    print(line)
for a,b in [(0x5be372b,0x5be3915),(0x5be3a13,0x5be3a31),(0x5be3ae9,0x5be3b3a)]:
    print(clean(run("objdump","-d","-Mintel","--insn-width=16",f"--start-address={hex(a)}",
                    f"--stop-address={hex(b)}",node)),end="")
for x in run("readelf","-lW",node).splitlines():
    if "LOAD" in x:
        print(x.rstrip())

def read(addr,size):
    return image[addr-4096:addr-4096+size]

for site, length, dest in [(0x5be37c8,5,0x5be1e70),(0x5be3a2c,5,0x5be1fd0),
                           (0x5be3857,7,0x64bf8d8),(0x5be3863,7,0x64bf8c8)]:
    assert site+length+int.from_bytes(read(site,length)[-4:],"little",signed=True)==dest
base=0x64bf8c8
template=image[base-8192:base-8192+32]
assert template==bytes(32)
line, = [x for x in prior["rels"] if x.startswith("00000000064bf8c") and x.split()[0].endswith("8")]
print(line)
assert line.split()[2]=="R_X86_64_RELATIVE"
sentinel=int(line.split()[-1],16)
assert image[sentinel:sentinel+16]==bytes([255])*16
print("template",template.hex(),"empty",hex(sentinel),image[sentinel:sentinel+16].hex())
bias=0x555500000000
header=(bias+sentinel).to_bytes(8,"little")+template[8:]
prefix=(0x123456789abcdef0).to_bytes(8,"little")[:4]
c1,c2=[int.from_bytes(read(i+2,8),"little") for i in (0x5be3818,0x5be3836)]
def mul(a,b):
    hi,lo=divmod(a*b,2**64)
    return hi^lo

tls=0xfedcba9876543210
vectors=""
for i in range(120):
    tls=mul(tls^c1,0x7fffaaaabbb0)
    tail=prefix+header+mul(tls,c2).to_bytes(8,"little")
    vectors+=f"{tls} {tail.hex()}\n"
print("first",vectors.splitlines()[0],"vectors sha256",digest(vectors.encode()))
for i in range(2):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        d=Path(tmp)
        (d/"vectors.txt").write_text(vectors, encoding="utf-8")
        harness=d/"handoff.rs"
        harness.write_bytes((here/"differential.rs").read_bytes())
        prior["build"](d,harness,[
            ("previous & 1","(previous & 1) | 1"),
            ("0x450150","0x450160"),
            ("0xa4093822299f31d0","0xa4093822299f31d1"),
            ("state.table_address.to_le_bytes()","state.stack_address.to_le_bytes()"),
            ("value: &record.old","value: &record.key")])

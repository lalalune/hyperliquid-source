"""#115 address reserve. Read target bytes, execute independent Rust only."""
import contextlib
import importlib.util
import io
from pathlib import Path
import runpy
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.dont_write_bytecode = True
here = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("removal", here.parent/"inner-remove-i3918/replay.py")
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)
va = 0x5be16e0
with contextlib.redirect_stdout(io.StringIO()) as log:
    target = r.target(va, va+1083, [(0x5be195a, 0x5be2e00), (0x5be177d, 0x5be0cb0),
                                   (0x5be1b0e, 0x5be10e0)])
print("\n".join(line.rstrip() for line in log.getvalue().splitlines()))
linked = Path("research/work-items/RE-002-node115-hashbrown-revm-context-link/linked-code.bin")
prior = linked.read_bytes()[5238:5238+1083]
assert r.digest(prior) == "452c6765cbaaea9be111a621435e2f23de2dfa6855530e5f88e8a87b2d234fbb"
print("prior RE-002", r.digest(prior))
r.controls(prior, target)
image = r.B.read_bytes()
tools = runpy.run_path("tools/foundation_lsda_call_site.py")
eh, = [s for s in tools["parse_sections"](image) if s["name"] == ".eh_frame"]
_, frames = tools["walk_eh_frame"](image[eh["offset"]:][:eh["size"]], eh["va"])
frame, = [f for f in frames if f["entry"] == va]
lsda = frame["lsda"]["value"]
assert lsda == 0x3fd004 and not frame["lsda"]["indirect"]
raw = image[lsda:lsda+32]
site, = [s for s in tools["decode_lsda"](raw, lsda, lsda)["call_sites"] if s["landing_pad"] != "0x0"]
assert (site["start_offset"], site["byte_length"], site["landing_pad"], site["action"]) == (629,10,"0x426",0)
print(hex(lsda), raw.hex(), site)
helper, = [f for f in frames if f["entry"] == 0x5be10e0 and f["end"] == 0x5be1131]
print("resize cleanup", helper["record_bytes_hex"])
print(r.run("objdump","-d","-Mintel","--insn-width=16","--start-address=0x5be10e0",
            "--stop-address=0x5be1131",r.B))
rels = r.run("readelf","-rW",r.B).splitlines()
for got, symbol in [(0x64e6d78,"5be16e0"), (0x64df480,"6355830"),
                    (0x64df4a0,"635de30"),(0x64df750,"memset@GLIBC_2.2.5 + 0")]:
    line, = [x for x in rels if x.startswith(f"{got:016x} ")]
    assert line.endswith(symbol)
    print(line)
malloc = Path("research/work-items/RE-002-node115-jemalloc-source-link/linked-code.bin")
data = malloc.read_bytes()[50066:50066+194]
assert r.digest(data) == "72c29274a75359df7c598d254d102cbab84f51d359256facb415bb90bffec5af"
assert image[0x6355830-4096:][:194] == data
print("_rjem_malloc",r.digest(data))


def immediate(addr):
    return int.from_bytes(target[addr-va:][:8], "little")


def expected(mask, live, extra, strict=False):
    # 0x5be1702..0x5be1805. Only slow-path requests with growth_left=0.
    total = live + extra
    if total >> 64:
        return 0
    cap = mask if mask < 8 else ((mask+1) & ~7) - ((mask+1) >> 3)
    if total <= (cap >> 1) - int(strict):
        return 1
    count = max(cap+1,total)
    if count < 15:
        n = 4 if count < 4 else 8+(count & 8)
    else:
        if count >> 61:
            return 0
        x = count << 3
        high = (x * immediate(0x5be1796)) >> 64
        q = (((x-high) >> 1) + high) >> 2
        bsr = (q-1).bit_length()-1
        bits = (2**64-1) >> (~bsr & 63)
        if bits > immediate(0x5be17c6):
            return 0
        n = bits+1
    size = (n << 6) + n + 16
    return 0 if size > immediate(0x5be17db)-17 else size


cases = set()
for power in range(2,57):
    n = 1 << power
    cap = n-1 if n <= 8 else n*7//8
    for live in (0,cap//2-1,cap//2,cap):
        for total in (cap//2,cap,2*cap,2**61,2**64-1):
            for delta in range(-2,3):
                extra = total+delta-live
                if 0 < extra < 2**64:
                    cases.add((n-1,live,extra))
    for delta in range(-2,3):
        cases.add((0,0,cap+delta))
cases.update((0,0,i) for i in range(1,4097))
cases = sorted(cases)
payload = "".join(f"{a} {b} {c}\n" for a,b,c in cases)
want = [expected(*c) for c in cases]
wrong = sum(expected(*c,strict=True) != v for c,v in zip(cases,want))
assert wrong > 0
print("half-open mutation rejected", wrong, "cases")
for i in range(2):
    with TemporaryDirectory(dir="work") as tmp:
        d = Path(tmp)
        args = ["rustc","--edition=2024","-O"]
        lib = d/"libmodel.rlib"
        r.run(*args,"--crate-type=lib","--crate-name=model",r.S.parent/"lib.rs","-o",lib)
        r.run(*args,"--extern",f"model={lib}",here/"differential.rs","-o",d/"diff")
        print(r.run(d/"diff").strip())
        out = subprocess.check_output([d/"diff","cases"],input=payload,text=True)
        assert list(map(int,out.splitlines())) == want
        print("plans",len(cases),"overflow",want.count(0),"compact",want.count(1),
              "output sha256", r.digest(out.encode()))

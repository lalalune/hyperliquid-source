"""Run from project root. Only independent Rust runs, never the target."""
import hashlib
import itertools
from pathlib import Path
import subprocess
import sys
import tempfile

import capstone

sys.path.insert(0, "tools")
from x86_115 import load_image, SHA256

assert __debug__ and SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
image = load_image()
packet = Path(__file__).parent
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
cs.detail = True


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read(va, length):
    offset = image.offset(va)
    return bytes(image.blob[offset:offset+length])


def body(start, end, ranges):
    assert image.exact_fde(start) == (start, end)
    data = read(start, end-start)
    print(hex(start), hex(end), len(data), digest(data))
    ins = {}
    for i in cs.disasm(data, start):
        ins[i.address] = i
        if any(a <= i.address < b for a, b in ranges):
            print(f"{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    assert i.address + i.size == end
    return ins


def rip(i):
    return i.address + i.size + i.disp


def run(*cmd, **kw):
    return subprocess.check_output(cmd, text=True, **kw)


print(SHA256, sys.version.split()[0], capstone.__version__, run("rustc", "-V").strip())
print(run("objdump", "-V").splitlines()[0])
handler = body(0x54e3030, 0x54e3736, [(0x54e3041,0x54e3061),(0x54e3428,0x54e35a3)])
assert digest(read(0x54e3030,1798)) == "b5e09b216fff91e08d1d0db7a79ab824c53393ef4521a529f879c240e3dad40f"
assert handler[0x54e34ad].operands[0].imm == 0x421dc00
body(0x421dc00,0x421dc00+1393,[])
assert digest(read(0x421dc00,1393)) == "6e6e92dc7dbca56de9498fc64913d92f88615f24528db2a251cd13df9ac6bd82"
slot = rip(handler[0x54e359d])
print(hex(slot),hex(image.relative()[slot]))
assert image.relative()[slot] == 0x51fb310
sink = body(0x51fb310,0x51fb49a,[(0x51fb3bb,0x51fb473)])
assert sink[0x51fb42d].operands[1].imm == 200
assert sink[0x51fb46e].operands[0].imm == 0x51ca4e0
push = body(0x51ca4e0,0x51ca7c4,[(0x51ca541,0x51ca56d)])
assert push[0x51ca54f].operands[1].imm == 248
tag = (handler[0x54e3563].operands[1].imm + handler[0x54e356d].operands[1].imm) % 2**64
ctx = Path("src/node115-event-context-id")
vectors = (ctx/"tests/cases.tsv").read_bytes()
print("RE-005 vectors",digest(vectors))
inputs, expected = [], []
for row in vectors.decode().splitlines()[1:]:
    _, _, mode, a, b, c, *_, result = row.split()
    a, b = int(a,16), int(b,16)
    if int(c,16):
        continue
    for t in (0,1,2,257,2**32-1):
        inputs.append(f"{t} {mode} {b} {a}")
        active = int(t == handler[0x54e348e].operands[1].imm)
        payload = bytes(range(20)).hex() + (result if active else "00"*32) + bytes(range(64,76)).hex()
        expected.append(f"{active} {tag} USDC {0x3ff4000000000000} {payload}")
assert inputs
for trial in range(2):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        w = Path(tmp)
        run("cargo","build","--offline","--locked","--release","--target-dir",w,
            "--manifest-path",ctx/"Cargo.toml","-q")
        flags = ["rustc","-O","-C","overflow-checks=yes","-L",f"dependency={w}/release/deps"]
        run(*flags,"--edition=2024","--crate-name=rewards","--crate-type=rlib",
            "src/node115-claim-rewards/lib.rs","-o",w/"librewards.rlib")
        run(*flags,"--edition=2021","--extern",f"context={w}/release/libnode115_event_context_id.rlib",
            "--extern",f"rewards={w}/librewards.rlib",packet/"probe.rs","-o",w/"probe")

        def check(lines):
            out = run(w/"probe",input="\n".join(lines)+"\n").splitlines()
            return sum(x != y for x,y in zip(out,expected,strict=True))

        errors = check(inputs)
        swapped = check([f"{t} {m} {a} {b}" for t,m,b,a in map(str.split,inputs)])
        narrowed = check([f"{int(t)&255} {m} {b} {a}" for t,m,b,a in map(str.split,inputs)])
        print(dict(build=trial+1,cases=len(inputs),errors=errors,swapped=swapped,narrowed=narrowed))
        assert errors == 0 and swapped and narrowed

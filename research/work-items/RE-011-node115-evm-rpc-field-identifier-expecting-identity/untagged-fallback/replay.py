"""Read the normal CFG and compare its call sequences to independent Rust."""
import hashlib
from pathlib import Path
from subprocess import check_output
from tempfile import TemporaryDirectory
import capstone

assert __debug__
packet = Path(__file__).resolve().parent
src = Path("src/node115-evm-rpc-field-identifier-expecting")
target = Path("artifacts/node/115/hl-node")
sha = lambda x: hashlib.sha256(x).hexdigest()
b = target.read_bytes()
assert sha(b) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-011 #115",sha(b),"Capstone",capstone.__version__)
for f in (src/"untagged.rs",packet/"trace.rs"):
    print(f.name,sha(f.read_bytes()))
for tool in ("rustc","readelf"):
    print(check_output([tool,"--version"],text=True).splitlines()[0])
for row in check_output(["readelf","-SW",target],text=True).splitlines():
    if " .text " in row or " .rodata " in row:
        print(row)
        f = row.split()
        assert int(f[3],16)-int(f[4],16)==(4096 if ".text" in row else 0)
frames = check_output(["readelf","-wf",target],text=True).splitlines()
start,end = 0x1751380,0x17514d6
calls = {0x1705d50:"capture",0x16fdba0:"S",0x16fdf90:"E",0x174d1d0:"D",
         0x17421f0:"M",0x174e8c0:"C"}
for a in [start,*calls]:
    row, = (r for r in frames if f"pc={a:016x}.." in r)
    print(row)
    if a==start:
        assert row.endswith(f"..{end:016x}")
md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
md.detail = True
raw = b[start-4096:end-4096]
print("FDE bytes",len(raw),sha(raw))
ins = {i.address:i for i in md.disasm(raw,start)}
assert sum(i.size for i in ins.values())==end-start
for i in ins.values():
    print(hex(i.address),i.bytes.hex(),(i.mnemonic+" "+i.op_str).rstrip())
assert ins[0x17513c0].op_str=="al, 0x16"
assert ins[0x1751413].op_str=="r14, 0x8000000000000001"
for pc in [0x175141d,0x175143b]:
    assert ins[pc].op_str=="qword ptr [rsp + 0x20], r14"
lea = ins[0x175144c]
addr = lea.address+lea.size+lea.disp
size = ins[0x1751453].operands[1].imm
literal = b[addr:addr+size].decode()
print(hex(addr),size,literal)

def path(mask, flip=None, message=literal):
    # Each bit means equality at the corresponding sentinel comparison.
    pc = start
    events = ""
    outcome = "P"
    for _ in range(len(ins)):
        i = ins[pc]
        pc += i.size
        if i.mnemonic=="ret":
            return f"{mask} {events} => {outcome}"
        if i.mnemonic=="call":
            event = calls[i.operands[0].imm]
            if event in ("S","E","M"):
                outcome = event
            if event!="capture":
                events += message if event=="M" else event
        elif i.mnemonic=="jne":
            bit = {0x17513c2:1,0x1751422:2,0x1751440:4}[i.address]
            if (not (mask & bit)) != (bit==flip):
                pc = i.operands[0].imm
        elif i.mnemonic=="jmp":
            pc = i.operands[0].imm
        else:
            assert not i.group(capstone.CS_GRP_JUMP)
    raise ValueError("no return")

def build(folder):
    lib = Path(folder)/"libfield.rlib"
    exe = Path(folder)/"trace"
    args = ["rustc","--edition=2021","-Copt-level=3","-Coverflow-checks=yes"]
    check_output([*args,"--crate-name=field","--crate-type=rlib",src/"untagged.rs","-o",lib])
    check_output([*args,packet/"trace.rs","--extern",f"field={lib}","-o",exe])
    return check_output([exe],text=True).splitlines()

expected = [path(m) for m in range(8)]
for _ in range(2):
    with TemporaryDirectory() as d:
        observed = build(d)
        print("Rust",observed)
        assert observed==expected
print("target CFG",expected)
for bit in (1,2,4):
    bad = [path(m,flip=bit) for m in range(8)]
    count = sum(a!=b for a,b in zip(observed,bad))
    assert count
    print("reversed branch",bit,"mismatches",count)
assert path(6,message=literal[:-1]+"X")!=observed[6]
print("mutated diagnostic rejected, 8/8 traces x 2 builds")

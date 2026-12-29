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
import json
import struct

root = Path("research/work-items")
ledger = root/"RE-004-i3908-p02b-event-writers"
drain = root/"RE-010-i3917-block-event-drain"
first = json.loads((ledger/"windows.json").read_text(encoding="utf-8"))
second = json.loads((drain/"census.json").read_text(encoding="utf-8"))
assert first["target_sha256"] == second["target_sha256"] == SHA256
caller = body(0x54e3030,0x54e3736,[(0x54e3579,0x54e35a3)])
relative = image.relative()
assert relative[rip(caller[0x54e359d])] == 0x51fb310
# Fixed link map in object relocation order. Direct entries denote code or
# data, GOT entries denote slots. No displacement is read from target .text.
copy, clock, resume = 0x64df508, 0x64e0990, 0x63f0a50
drop, cleanup = 0x51c15a0, 0x64df4c0
ledger_map = [copy,0x64df4a0,0x51c1890,clock,copy,0x51ca4e0,0x51b6c20,resume]
send_map = [0x64ebbd8,copy,0x4e3c5a0,clock,0x4593e0,0x64e0f70,0x64e0f78,
            0x64e0aa0,drop,0x4679d0,copy,0x4e3be20,drop,drop,cleanup,drop,
            drop,cleanup,drop,resume,cleanup]
slots = {0x64df4a0:0x635de30,clock:0x1629690,0x64ebbd8:0x5962a80,
         0x64e0f70:0x15ed960,0x64e0f78:0x162a9a0,0x64e0aa0:0x16290d0,
         cleanup:0x1680cab}
for line in run("readelf","-rW","artifacts/node/115/hl-node").splitlines():
    if line.startswith("00000000064df508 "):
        assert "memcpy@" in line
        print(line.rstrip())
        break
else:
    raise AssertionError("missing memcpy")
for slot, dest in slots.items():
    assert relative[slot] == dest
    a,b = image.exact_fde(dest)
    print(hex(slot),hex(a),hex(b),digest(read(a,b-a)))


def compare(folder,row,rels,bindings):
    a,b = row["start"], row["end"]
    body(a,b,[(a,b)])
    native = read(a,b-a)
    source = row.get("source",row)
    pos = source["offset"]
    raw = (folder/"bodies.bin").read_bytes()[pos:pos+b-a]
    assert digest(raw) == source["body_sha256"]
    assert digest(native) == row["target_body_sha256"]
    print("object",hex(a),digest(raw),raw.hex())
    placed = bytearray(raw)
    for rel, dest in zip(rels,bindings,strict=True):
        off = rel["offset"]
        kind = rel.get("kind",rel.get("type"))
        assert kind in (2,4,9) and rel["addend"] == -4
        assert (kind == 9) == (dest in slots or dest == copy)
        assert raw[off:off+4] == bytes(4)
        struct.pack_into("<i",placed,off,dest + rel["addend"] - (a+off))
        print(hex(off),kind,hex(dest),placed[off:off+4].hex())
    assert placed == native
    bad = bytearray(placed)
    struct.pack_into("<i",bad,rels[0]["offset"],bindings[0]+8-4-a-rels[0]["offset"])
    assert bad != native
    print(dict(start=hex(a),size=len(raw),raw_equal=sum(x==y for x,y in zip(raw,native)),
               placed_equal=len(placed),fields=len(rels),wrong_slot_rejected=True))


compare(ledger,first["windows"][0],first["relocations"][0],ledger_map)
send = second["windows"][1]
compare(drain,send,send["relocations"],send_map)
growth = body(0x5962a80,0x5962ae4,[(0x5962a80,0x5962ae4)])
assert growth[0x5962aac].operands[1].imm == 248
assert growth[0x5962aa6].operands[1].imm == 8
assert struct.unpack("<d",read(0x4593e0,8)) == (0.1,)
fallback = read(0x4679d0,12)
print("delay",read(0x4593e0,8).hex(),"fallback",fallback.hex())
sign = 1<<63
words = [0,1,sign-1,sign,sign+1,sign+2,2*sign-1]
cases = list(itertools.product(words,words,[0,1,256,2**31,2**32-1],range(2),range(2)))
inputs = "".join(" ".join(map(str,row))+"\n" for row in cases)


def oracle(outer,mode,time,delay,fail,mutant=""):
    # OF for 0 - outer; then test/cmovs and xor of the sign bit.
    result = (-outer) % (2*sign)
    disabled = bool((outer & result) & sign)
    tag = mode ^ sign if mode & sign else 1
    if mutant == "signed":
        disabled = bool(outer & sign)
    if mutant == "low":
        time &= 255
    if mutant == "plus_one" and mode == sign+1:
        tag = 2
    now,adjust = bytes(12),0
    if disabled:
        route,calls = "off",0
    elif tag == 0:
        route,calls,now = "single",1,bytes([1])*12
    elif tag == 1:
        route,calls = "push",1
    elif not time:
        route,calls = "skip",1
    else:
        route,calls,adjust = "group",2,delay
        now = fallback if delay and fail else bytes([2+delay])*12
    return f"{route} {calls} {adjust} {int(route=='push')} {now.hex()}"


expected = [oracle(*case) for case in cases]
for trial in range(2):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        w = Path(tmp)
        flags = ["rustc","-O","-C","overflow-checks=yes"]
        run(*flags,"--edition=2024","--crate-name=rewards","--crate-type=rlib",
            "src/node115-claim-rewards/lib.rs","-o",w/"librewards.rlib")
        run(*flags,"--edition=2021","--extern",f"rewards={w}/librewards.rlib",
            packet/"probe.rs","-o",w/"probe")
        out = run(w/"probe",input=inputs).splitlines()
        assert out == expected
        print(dict(build=trial+1,cases=len(out),errors=0))
        for mutation in ("signed","low","plus_one"):
            changed = sum(oracle(*c,mutation)!=x for c,x in zip(cases,out,strict=True))
            print(mutation,changed)
            assert changed

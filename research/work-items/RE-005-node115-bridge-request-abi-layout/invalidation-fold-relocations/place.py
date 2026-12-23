"""Apply rustc ELF relocations using independent slot lookups on #115."""
import hashlib
import json
from pathlib import Path
import struct
import sys

prior = Path(__file__).resolve().parents[2] / "RE-009-i3923-bridge-message-token-fold-115"
sys.path.insert(0, str(prior))
import verify

t = verify.Target()
print("node115", verify.TARGET_SHA)
base = 0x3d3a240
target = t.body(base)
assert len(target) == 287
for start, site, dest in [(0x4526230, 0x4526c36, 0x44e6c40),
                          (0x44e6c40, 0x44e6c88, 0x3da7c40),
                          (0x3da7c40, 0x3da7cf4, base)]:
    assert start <= site and site + 5 <= t.fde[start]
    raw = t.at(site, 5)[1]
    assert raw[0] == 232 and t.operand(site + 1) == dest
    print("FDE", hex(start), hex(t.fde[start]), hex(site), raw.hex(), "calls", hex(dest))
print("FDE", hex(base), hex(t.fde[base]), target.hex())
sections = {s["name"]: s for s in t.secs}


def section(name):
    s = sections[name]
    return t.data[s["offset"]:s["offset"] + s["size"]]


# Entry identities from the independent batch-8 conversion packet.
entries = {"_rjem_malloc": 0x6355830, "_rjem_sdallocx": 0x635de30,
           "_RNvNtCslNYArtu3iFV_5alloc5alloc18handle_alloc_error": 0x141e264}
got = sections[".got"]["address"]
slots = [(add, addr) for addr, kind, add in struct.iter_unpack("<QQq", section(".rela.dyn"))
         if kind == 8 and got <= addr < got + sections[".got"]["size"] and add in entries.values()]
bindings = {}
for name, addr in entries.items():
    bindings[name], = [slot for entry, slot in slots if entry == addr]
    print(name, hex(bindings[name]), "RELATIVE", hex(addr))

# Identify the stub via its JUMP_SLOT symbol, independently of the fold call.
dyn = section(".dynsym")
strings = section(".dynstr")
for slot, info, add in struct.iter_unpack("<QQq", section(".rela.plt")):
    off, = struct.unpack_from("<I", dyn, (info >> 32) * 24)
    if info & 0xffffffff == 7 and strings[off:].split(b"\0", 1)[0] == b"_Unwind_Resume":
        plt = sections[".plt"]["address"]
        stub, = [pc for pc in range(plt, plt + sections[".plt"]["size"], 16)
                 if t.at(pc, 2)[1] == b"\xff\x25" and t.operand(pc+2) == slot]
        bindings["_Unwind_Resume"] = stub
        print("_Unwind_Resume", hex(stub), t.at(stub, 6)[1].hex(), "JUMP_SLOT", hex(slot))


def diff(data):
    return [i for i, (a, b) in enumerate(zip(data, target, strict=True)) if a != b]


assert len(sys.argv) == 3
for path in sys.argv[1:]:
    symbol, raw, rels = json.loads(Path(path).read_text())
    body = bytes.fromhex(raw)
    print(symbol, raw, "raw mismatch", diff(body))
    assert len(rels) == 5 and len(diff(body)) == 20
    placed = bytearray(body)
    for r in rels:
        off, name = r["offset"], r["symbol"]
        assert r["width"] == 4 and r["kind"] == (4 if name == "_Unwind_Resume" else 9)
        assert r["addend"] == -4 and body[off:off+4] == bytes(4)
        disp = bindings[name] + r["addend"] - (base + off)
        struct.pack_into("<i", placed, off, disp)
        print(r, "destination", hex(bindings[name]), "disp", disp)
    print("placed", placed.hex(), hashlib.sha256(placed).hexdigest(), "mismatch", diff(placed))
    assert placed == target
    for r in rels:
        bad = placed.copy()
        off = r["offset"]
        wrong = "_rjem_sdallocx" if r["symbol"] == "_rjem_malloc" else "_rjem_malloc"
        struct.pack_into("<i", bad, off, bindings[wrong] - 4 - base - off)
        assert bad != target
        print("wrong binding", off, wrong, diff(bad))
    bad = placed.copy()
    bad[0x3d3a2b8 - base] ^= 1
    assert diff(bad) == [120]
    print("changed element tag mismatch", diff(bad))
    print("raw 267/287 placed 287/287 masks 0")

# SPDX-License-Identifier: MIT
"""Run from the repo root. Compare an independently built Rust writer to one #115 FDE."""
import hashlib
import json
import mmap
import os
from pathlib import Path
import re
from struct import iter_unpack, pack, unpack_from
import subprocess
import sys

import capstone as cs

if not __debug__:
    raise SystemExit("run with assertions enabled")
P = Path(__file__).resolve().parent
W = Path("work/i3913-pair-a").resolve()
W.mkdir(parents=True, exist_ok=True)
os.environ["TMPDIR"] = str(W)
NODE = Path("artifacts/node/115/hl-node")
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VA, END = 0x3c1dc70, 0x3c1df4e
CALL = dict(map=0x3d4f6d0, array=0x3d50270, key=0x41c6110,
            rates=0x419fe50, scalar=0x4199450, trial=0x3c1b380)
DATA = dict(r=0x7b9b44, FeeRateMapSerde=0x79d4bf, b=0x7b9b3b, t=0x7b9b60, s=0x7b9b41)
FLAGS = "--edition=2021 --crate-type=lib --crate-name=fee --emit=obj -O -Coverflow-checks=yes -Ccodegen-units=1".split()
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True


def sha(b):
    return hashlib.sha256(b).hexdigest()


def sections(b):
    assert b[:6] == b"\x7fELF\x02\x01" and unpack_from("<H", b, 18)[0] == 62
    pos, = unpack_from("<Q", b, 40)
    size, count, names = unpack_from("<HHH", b, 58)
    rows = [unpack_from("<IIQQQQIIQQ", b, pos + size*i) for i in range(count)]
    tab = rows[names][4]
    return {b[tab+r[0]:b.find(b'\0', tab+r[0])].decode(): (i, r[3], r[4], r[5])
            for i, r in enumerate(rows)}


def build(src, name):
    path = W / (name + ".o")
    subprocess.run(["rustc", "+1.95.0", *FLAGS, src, "-o", path], check=True)
    obj = path.read_bytes()
    assert unpack_from("<H", obj, 16)[0] == 1  # ET_REL
    sec = sections(obj)
    def read(s):
        _, _, off, size = sec[s]
        return obj[off:off+size]
    text, = (s for s in sec if s.startswith(".text._ZN3fee11write_state17h"))
    body = read(text)
    symbols = list(iter_unpack("<IBBHQQ", read(".symtab")))
    sym, = (s for s in symbols if s[1] & 15 == 2 and s[3] == sec[text][0])
    assert sym[4:] == (0, len(body))
    def relocations(section):
        for off, info, add in iter_unpack("<QQq", read(".rela"+section)):
            s = symbols[info >> 32]
            assert s[1] == 3 and s[4] == 0  # section symbol
            yield off, info & 0xffffffff, list(sec)[s[3]], add
    rel = []
    for off, kind, ref, add in relocations(text):
        assert add == -4 and body[off:off+4] == bytes(4)
        if kind == 4:
            label = re.fullmatch(r"\.text\._ZN3fee\d+([a-z]+)17h[0-9a-f]{16}E", ref)[1]
        else:
            assert kind == 2 and ref.startswith(".rodata.")
            label = read(ref).decode()
        rel.append((off, kind, label, add, ref))
    pc, = (r for r in relocations(".eh_frame") if r[2] == text)
    assert pc == (32, 2, text, 0)
    return obj, body, rel, read(".eh_frame")[:100]


stream = NODE.open("rb")
node = mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ)
assert sha(node) == DIGEST
sec = sections(node)
_, tv, to, ts = sec[".text"]
_, rv, ro, rs = sec[".rodata"]
_, hv, ho, hs = sec[".eh_frame_hdr"]
_, ev, eo, es = sec[".eh_frame"]
assert (rv, hv, ev) == (ro, ho, eo) and node[ho:ho+4].hex() == "011b033b"
frames = {}


def decode(start):
    # Binary search the header, then verify the actual CIE encoding, PC and extent.
    lo, hi = 0, unpack_from("<I", node, ho+8)[0]
    while lo < hi:
        mid = (lo+hi)//2
        v, f = unpack_from("<ii", node, ho+12+8*mid)
        if hv+v < start:
            lo = mid+1
        else:
            hi = mid
    v, f = unpack_from("<ii", node, ho+12+8*lo)
    f += hv
    length, delta, pc, size = unpack_from("<IIii", node, f)
    c = f+4-delta
    assert ev <= c < f and f+4+length <= ev+es
    assert node[c+8:c+17].hex() == "017a5200017810011b" or (
        node[c+8:c+19].hex() == "017a504c5200017810079b" and node[c+23:c+25] == b"\x1b\x1b")
    assert hv+v == start == f+8+pc and tv <= start < start+size <= tv+ts
    off = to+start-tv
    body = node[off:off+size]
    rows = {i.address:i for i in decoder.disasm(body, start)}
    assert sum(i.size for i in rows.values()) == size
    frames[hex(start)] = dict(fde=hex(f), cie=hex(c), end=hex(start+size),
                              file=hex(off), size=size, sha256=sha(body))
    return body, rows


def record(i):
    return f"{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip()


target, code = decode(VA)
assert len(target) == END-VA and code[END-1].mnemonic == "ret"
assert all(int(i.op_str,16) in code for i in code.values() if i.mnemonic.startswith("j"))
evidence = []
for start, site, dest in [(0x3c13960, 0x3c144f2, 0x4196d10), (0x4196d10, 0x41972ad, 0x3c1bd60), (0x3c1bd60, 0x3c1bf0b, VA)]:
    _, rows = decode(start)
    assert rows[site].mnemonic == "call" and int(rows[site].op_str,16) == dest
    evidence += [record(i) for a,i in rows.items() if site-48 <= a <= site+5]
    if dest == 0x4196d10:
        lea = rows[0x3c144c5]
        assert lea.address + lea.size + lea.disp == 0x7b9caf and node[0x7b9caf:0x7b9cba] == b"user_states"
        assert int(rows[0x3c144d4].op_str,16) == CALL["key"]
    if dest == VA:
        lea = rows[0x3c1bee3]
        assert lea.address + lea.size + lea.disp == 0x7bb502 and node[0x7bb502] == ord("F")
        assert int(rows[0x3c1bef2].op_str,16) == CALL["key"]
for fn, site in zip(CALL.values(), [0x3d4f6ef, 0x3d5028f, 0x41c612c, 0x419ff18, 0x419947a, 0x3c1b380]):
    _, rows = decode(fn)
    evidence.append(record(rows[site]))
    if fn == CALL["trial"]:
        evidence.extend(record(i) for i in rows.values() if i.mnemonic == "call")

source = P/"state.rs"
obj, raw, rels, unwind = build(source, "a")
assert (obj, raw, rels, unwind) == build(source, "b")
assert len(raw) == len(target) and len(rels) == 15 and raw != target
assert frames[hex(VA)]["fde"] == "0xe51650" and frames[hex(VA)]["cie"] == "0xca6ed8"
assert unwind[:24] == node[ev:ev+24] and unpack_from("<III",unwind,24) == (72,28,0)
assert unwind[36:] == node[0xe51650+12:0xe51650+76]


def place(body, fields):
    placed = bytearray(body)
    rows = []
    for off, kind, label, add, ref in fields:
        dest = (CALL if kind == 4 else DATA)[label]
        if kind == 2:
            assert rv <= dest < rv+rs and node[dest:dest+len(label)] == label.encode()
        disp = pack("<i", dest + add - VA - off)
        placed[off:off+4] = disp
        rows.append(dict(offset=off, width=4, kind="PLT32" if kind==4 else "PC32",
                         addend=add, symbol=ref, role=label, destination=hex(dest), placed=disp.hex()))
    return bytes(placed), rows


placed, fixups = place(raw, rels)
assert placed == target
# Independently decode every outgoing call and RIP reference. None may be omitted.
refs = {}
for i in code.values():
    if i.mnemonic == "call":
        assert i.bytes[0] == 0xe8
        refs[i.address+1-VA] = (4, int(i.op_str, 16))
    elif "rip" in i.op_str:
        assert i.mnemonic == "lea" and i.disp_size == 4
        refs[i.address+i.disp_offset-VA] = (2, i.address+i.size+i.disp)
assert len(refs) == 15 and list(refs.items()) == [
    (o, (k, (CALL if k == 4 else DATA)[name])) for o,k,name,_,_ in rels]
assert {d for k,d in refs.values() if k == 4} == set(CALL.values())
assert {d for k,d in refs.values() if k == 2} == set(DATA.values())

# Same-extent compiler control, semantically equivalent count with a different schedule.
src = source.read_text(encoding="utf-8")
a, b = src.index("    let fields"), src.index("    if w.named {")
cast = W/"cast.rs"
cast.write_text(src[:a] + """    let fields = (!empty(&v.rates)) as u32 + (v.b != 0.) as u32
        + v.trial.is_some() as u32 + (v.s != 0.) as u32;
""" + src[b:], encoding="utf-8")
_, alt, alt_rel, _ = build(cast, "cast")
assert [r[:4] for r in alt_rel] == [r[:4] for r in rels]
other, _ = place(alt, alt_rel)
diffs = [i for i,(x,y) in enumerate(zip(target, other)) if x != y]
assert len(other) == len(target) and diffs == list(range(0xa1, 0xa6)), diffs
for pos in range(len(target)*8):
    changed = bytearray(target)
    changed[pos//8] ^= 1 << (pos%8)
    assert placed != changed
wrong = rels.copy()
wrong[0] = (*rels[0][:2], "array", *rels[0][3:])
assert place(raw,wrong)[0] != target
wrong[0] = rels[0]
wrong[2] = (*rels[2][:2], "b", *rels[2][3:])
assert place(raw,wrong)[0] != target
# Compare the independent model to the concurrently registered ThinLTO body.
day = json.loads((P.parent / "RE-004-fees-user-parent/census.json").read_bytes())["records"][0]
assert (day["start"], day["end"]) == (VA, END)
assert bytes.fromhex(day["source_hex"]) == raw
assert bytes.fromhex(day["target_hex"]) == target
def relocation_key(field):
    return (field["offset"], field["width"], field["addend"], field["kind"], field["symbol_va"])
expected = sorted(relocation_key(r) for r in day["relocations"])
model = sorted((r["offset"], r["width"], r["addend"], {"PC32":2, "PLT32":4}[r["kind"]],
                int(r["destination"], 16)) for r in fixups)
assert expected == model and len(model) == 15
print("DayParent and sink model agree on every unlinked byte and all 15 fixups")
equal = sum(x == y for x,y in zip(target, raw))
result = dict(target_sha256=DIGEST, rust_sha256=sha(source.read_bytes()), flags=FLAGS,
              object_sha256=sha(obj), frames=frames, xrefs_and_helper_sites=evidence,
              start=hex(VA), end=hex(END), rust_body_sha256=sha(raw), rust_body_hex=raw.hex(),
              target_hex=target.hex(), instructions=[record(i) for i in code.values()],
              relocations=fixups, rust_unwind_hex=unwind.hex(), target_fde_hex=node[0xe51650:0xe51650+76].hex(),
              metrics=dict(bytes=len(raw), raw_equal=equal, placed_equal=len(placed), builds=2,
                           functions=1, raw_matches=0, placed_matches=1, unmatched=0),
              controls=dict(cast_raw_hex=alt.hex(), cast_source_sha256=sha(cast.read_bytes()),
                            cast_diffs=diffs, rejected_bits=len(target)*8,
                            rejected_swaps=["map to array", "r to b"]))
output = json.dumps(result, indent=2)+"\n"
if sys.argv[1:] == ["--write"]:
    (P/"records.json").write_text(output, encoding="utf-8")
else:
    assert len(sys.argv) == 1 and output == (P/"records.json").read_text(encoding="utf-8")
print(P.name, "Linux x86-64 #115", DIGEST)
print("identical ET_REL x2", sha(obj), "CIE and FDE instructions agree")
print(hex(VA), hex(END), len(code), "instructions", equal, "raw equal,", len(placed), "placed equal")
print(len(refs), "relocations,", len(frames), "FDEs checked")
print("rejected all", len(target)*8, "one-bit changes, map/array, r/b, cast offsets", diffs)

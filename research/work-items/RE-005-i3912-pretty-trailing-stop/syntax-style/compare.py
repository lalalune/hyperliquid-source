"""Static comparison of the backtrace selector reached from the allocation hook."""
from pathlib import Path
import sys
import struct
import json

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"syntax-hook"))
from replay import Image, SHA, ELFFile, section, decode, references, pc, digest

TARGET = (0x64fffc0, 0x5c81950, 0x5c74b90, 0x635de30, 0x64fffc0)


def compare(im, va, body, obj, symbols=None, verbose=True):
    raw, rows = obj
    placed = bytearray(raw)
    for (k,kind,add,label),expected in zip(rows,TARGET,strict=True):
        assert raw[k:k+4] == bytes(4) and add == -4
        dst = pc(body,va,k)
        bound = im.relative[dst] if kind == 9 else dst
        if symbols is not None:
            expected = symbols[label.removeprefix(".text.").removeprefix(".bss.")]
        assert bound == expected
        if kind == 2:
            sec = im.elf.get_section_by_name(".bss")
            assert sec["sh_addr"] <= bound < sec["sh_addr"]+sec["sh_size"]
        else:
            assert bound in im.frames
        if verbose:
            print(k,label,hex(dst),hex(bound))
        placed[k:k+4] = struct.pack("<i",dst+add-va-k)
    residual = [(i,x,y) for i,(x,y) in enumerate(zip(placed,body,strict=True)) if x!=y]
    assert residual == ([(91,181,149)] if symbols is None else [])
    if verbose:
        print("placed",placed.hex(),"residual",residual)


def registered(im,va):
    windows = json.loads(Path("research/byte-windows/dep-rust-std.json").read_text(encoding="utf-8"))["windows"]
    w, = [w for w in windows if w["start"] == va]
    src = w["source"]
    start = src["offset"]
    b = Path(src["path"]).read_bytes()[start:start+src["length"]]
    t = im.body(va)
    assert digest(b) == src["body_sha256"] and digest(t) == w["target_body_sha256"]
    r = w["relocations"]
    rows = json.loads(Path(r["path"]).read_text(encoding="utf-8"))
    for key in r["pointer"]:
        rows = rows[key]
    fields = {i for row in rows for i in range(row["offset"],row["offset"]+row["width"])}
    assert [row["offset"] for row in rows] == (
        [19,97,119,200] if va == 0x5c9af30 else [19,41,54,167,199,217,257,285])
    assert len(fields) == len(rows)*4
    diffs = {i for i,(x,y) in enumerate(zip(b,t,strict=True)) if x!=y}
    assert diffs <= fields
    print(w["id"],digest(b),len(b)-len(diffs),len(b),"differences",sorted(diffs),rows)
    return b


def lookup(im,va,body,source):
    dest = pc(body,va,97)
    callee = im.body(dest)
    assert body[89:96].hex() == ("488db550feffff" if source else "488d9550feffff")
    assert callee[11:14].hex() == ("4989f6" if source else "4989d6")
    assert callee[58:63].hex() == "4c89f7ff15"
    slot = pc(callee,dest,63)
    rel = im.elf.get_section_by_name(".rela.dyn")
    entry, = [r for r in rel.iter_relocations() if r["r_offset"] == slot]
    assert entry["r_info_type"] == 6 and entry["r_addend"] == 0
    assert im.elf.get_section(rel["sh_link"]).get_symbol(entry["r_info_sym"]).name == "getenv"
    print("lookup",hex(dest),im.frames[dest],digest(callee),callee.hex(),"getenv",hex(slot))
    if not source:
        assert registered(im,va)[89:96] == body[89:96]
        assert registered(im,dest)[11:14] == callee[11:14]


def run(im, hook, va, obj, symbols=None):
    b = im.body(hook)
    assert b[145:147] == b"\xff\x15" and im.relative[pc(b,hook,147)] == va
    table = pc(b,hook,157)
    arms = [table+d-hook for d in struct.unpack("<4i",im.read(table,16))]
    assert arms == [170,222,274,307]
    body = im.body(va)
    print("hook",hex(hook),b[145:170].hex(),hex(table),arms)
    print("selector",hex(va),im.frames[va],digest(body),body.hex(),im.unwind(va))
    compare(im,va,body,obj,symbols)
    lookup(im,va,body,symbols is not None)
    return body, im.unwind(va)


def build(path):
    folder = Path(path)/"ordinary"
    im = Image(folder/"tagged_arm_rmp")
    syms = {s.name:s["st_value"] for s in im.elf.get_section_by_name(".symtab").iter_symbols()}
    hook, = [v for n,v in syms.items() if n.endswith("24default_alloc_error_hook")]
    name, = [n for n in syms if n.endswith("19get_backtrace_style")]
    path, = folder.glob("tagged_arm_rmp.std-*.rcgu.o")
    with path.open("rb") as f:
        raw, rows = section(ELFFile(f),".text."+name)
    assert references(decode(raw)) == [k for k,*_ in rows] == [19,97,119,189,200]
    assert [r[1] for r in rows] == [2,4,4,9,2]
    print("object",raw.hex(),rows)
    return (raw,rows),run(im,hook,syms[name],(raw,rows),syms)


def decision_data(b):
    # Read the overlapping immediate stores in program order.
    key = bytearray(15)
    key[6:14] = b[46:54]
    key[:8] = b[63:71]
    key[14] = b[84]
    assert key == b"RUST_BACKTRACE\0"
    sentinel = int.from_bytes(b[36:44],"little")
    assert sentinel == 1 << 63
    assert b[162] == ord("0") and b[169:173] == b"full"
    assert (b[151],b[157]) == (4,1)
    # Project the two unsigned comparisons onto byte values. 0 means
    # successful compare/exchange, so the failure arm starts at 1.
    fast = {x:(x-1)&255 for x in range(256) if ((x-1)&255) < b[27]}
    assert fast == {1:0,2:1,3:2}
    shift, packed = b[214], int.from_bytes(b[216:220],"little")
    lost = {x:((packed >> ((x << shift)&31)) & 255) if x < b[209] else b[207]
            for x in range(1,256)}
    assert all(y == fast.get(x,3) for x,y in lost.items())
    assert [(b[i+2],b[i+4]) for i in (123,130,240)] == [(3,2),(3,2),(2,1)]
    assert b[175:180].hex() == "41b60131db"
    print("key",key,"sentinel",hex(sentinel),"fast",fast,"packed",hex(packed),
          "failed CAS 1..3",list(lost.values())[:3],"4..255",set(list(lost.values())[3:]))


assert len(sys.argv) == 3 and Path(sys.argv[1]).resolve() != Path(sys.argv[2]).resolve()
print(SHA)
obj, linked = build(sys.argv[1])
assert (obj,linked) == build(sys.argv[2])
node = Image(Path("artifacts/node/115/hl-node"),SHA)
va = 0x5c9af30
body, unwind = run(node,0x5c9ad9a,va,obj)
assert unwind == linked[1]
for i in decode(body):
    print(i.address,i.bytes.hex(),(i.mnemonic+" "+i.op_str).rstrip())
decision_data(body)
controls = [91,19,97,119,189,200,27,36,46,63,84,112,138,151,157,162,169,175,
            183,195,204,207,209,214,216,242,248]
for k in controls:
    edited = bytearray(body)
    edited[k] ^= 1
    try:
        compare(node,va,edited,obj,verbose=False)
    except (AssertionError,KeyError):
        print("rejected",hex(va+k))
    else:
        raise AssertionError(k)
print("PASS raw",sum(a==b for a,b in zip(linked[0],body,strict=True)),
      "placed equal",len(body)-1,"of",len(body),"controls",len(controls))

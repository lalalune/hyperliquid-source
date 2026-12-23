"""RE-006 #3915: compare two independently built rest instances and unwind records."""
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("run without -O")
BASE = Path("research/work-items/RE-006-node115-orderbook-ws-thinlto")
TRIPLE = "x86_64-unknown-linux-gnu"
OUT = Path("work/ob9").resolve()
PIN = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sha = lambda b: hashlib.sha256(b).hexdigest()
i32 = lambda b, o: struct.unpack_from("<i", b, o)[0]
pack = lambda n: struct.pack("<i", n)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def one(items):
    x, = items
    return x


def build():
    cmd = ["cargo", "+1.95.0", "build", "--manifest-path", str(BASE / "harness/Cargo.toml"),
           "--release", "--target", TRIPLE, "--offline", "--locked", "-j2"]
    print(" ".join(cmd))
    subprocess.run(cmd, env=dict(os.environ, RUSTFLAGS="-C save-temps", CARGO_TARGET_DIR=str(OUT)),
                   check=True, stdout=subprocess.DEVNULL)
    return one(p for p in (OUT / TRIPLE / "release/deps").glob("hl_re006_ob_bin-*.hl_re006_ob_l1-*.rcgu.o")
               if b"4rest17h" in p.read_bytes() and b".rela.text._ZN14hl_re006_ob_l16insert48" in p.read_bytes())


def rels(obj, section):
    table = obj.get_section_by_name(".rela" + section)
    syms = obj.get_section(table["sh_link"])
    for r in table.iter_relocations():
        s = syms.get_symbol(r["r_info_sym"])
        name = s.name or (obj.get_section(s["st_shndx"]).name if r["r_info_sym"] else "")
        yield r["r_offset"], r["r_info_type"], r["r_addend"], name


def decode(body, start):
    rows = {x.address: x for x in md.disasm(body, start)}
    assert sum(x.size for x in rows.values()) == len(body)
    for x in rows.values():
        if x.group(cs.CS_GRP_JUMP):
            if x.address == 0x455dfc2 and x.mnemonic == "jmp":
                continue
            if start == 0x590da50 and x.operands[0].type != cs.x86.X86_OP_IMM:
                print("peer indirect branch unresolved", hex(x.address), x.op_str)
                continue
            assert x.operands[0].imm in rows
    return rows


def rip(x):
    return x.address + x.size + one(o.mem.disp for o in x.operands
                                     if o.type == cs.x86.X86_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP)


def get(a, n):
    for lo, b in sections:
        if lo <= a and a + n <= lo + len(b):
            return b[a-lo:a-lo+n]
    raise ValueError(hex(a))


def frame(a):
    # Binary search the pcrel/sdata4, udata4, datarel/sdata4 unwind index.
    h, tab = header
    assert tab[:4] == bytes.fromhex("011b033b")
    l, r = 0, i32(tab, 8)
    while l < r:
        mid = (l + r) // 2
        if h + i32(tab, 12 + mid*8) < a:
            l = mid + 1
        else:
            r = mid
    assert h + i32(tab, 12 + l*8) == a
    p = h + i32(tab, 16 + l*8)
    f = get(p, 4 + i32(get(p, 4), 0))
    assert p + 8 + i32(f, 8) == a
    return p, f


def peer(a):
    p, f = frame(a)
    print("peer", hex(a), "FDE", hex(p), "size", i32(f, 12))
    return decode(get(a, i32(f, 12)), a)


def location(path, line, col):
    tail = struct.pack("<QII", len(path), line, col)
    dr = elf.get_section_by_name(".data.rel.ro")
    return sorted(a for a, v in pointers.items() if dr["sh_addr"] <= a <= dr["sh_addr"] + dr.data_size - 24
               and get(a+8, 16) == tail and get(v, len(path)) == path)


def dependencies():
    # Use the registered function ranges, separately checking their FDEs.
    markers = {0x455df30: "VecDeque", 0x1680c30: "unwrap_failed", 0x51322d0: "TryFromIntError",
               0x4dce580: "Priority range constructor", 0x4e188f0: "level priority range",
               0x4dbe910: "L1Map::insert", 0x5957f70: "drop_in_place",
               0x4dc42f0: "128-byte value", 0x4dc52b0: "128-byte value",
               0x4da5f90: "Entry::or_default", 0x4da7010: "Entry::or_default"}
    with open("docs/PROGRESS.md") as src:
        for row in src:
            m = re.search(r"`0x([\da-f]+)\.\.0x([\da-f]+)`", row)
            if m:
                lo, hi = int(m[1], 16), int(m[2], 16)
                if hi-lo == 970 and "128-byte value: 80 plain bytes" in row and "global (non-internalized)" in row:
                    entries.append(lo)
                if hi-lo == 599 and "foundation L1Map Entry::or_default" in row and "layout witnesses" in row:
                    defaults.append(lo)
            if m and (a := int(m[1], 16)) in markers:
                assert markers.pop(a) in row and i32(frame(a)[1], 12) == int(m[2], 16)-a
                print("registered", m[0])
    assert not markers
    print("entry layout candidates", *map(hex, entries))
    entries.sort(key=lambda e: min(abs(e-d) for d in defaults))
    assert len(entries) == 4 and abs(entries[1]-min(defaults)) < abs(entries[2]-min(defaults))
    del entries[2:]
    assert len(entries) == len(defaults) == 2
    got = elf.get_section_by_name(".got")
    def slot(addr):
        return one(k for k, v in pointers.items() if v == addr and
                   got["sh_addr"] <= k < got["sh_addr"] + got.data_size)
    removal = peer(0x58e1400)
    refresh = removal[0x58e1a59]
    assert refresh.mnemonic == "call" and refresh.operands[0].imm == 0x518e690
    assert i32(frame(refresh.operands[0].imm)[1], 12) == 2473
    lit, vt, loc = [rip(removal[a]) for a in (0x58e1e36, 0x58e1e3d, 0x58e1e44)]
    assert get(vt, 24) == struct.pack("<QQQ", 0, 0, 1) and pointers[vt+24] == 0x51322d0
    assert loc in location(b"l1/src/book/level.rs", 32, 54)
    assert rip(removal[0x58e1e55]) == slot(0x1680c30)
    parent = peer(0x590da50)
    path = b"l1/src/book/book/impl_insert_order.rs"
    sites = location(path, 537, 45)
    adjacent = rip(parent[0x590e743])
    assert adjacent in location(path, 593, 43)
    assert rip(parent[0x59114a8]) == adjacent+24 and adjacent+24 in location(path, 597, 54)
    insert = one(v for v in sites if v+24 == adjacent)
    print("location candidates", *map(hex, sites), "peer next", hex(adjacent))
    print("removal peer refresh/literal/vtable/location", *map(hex, (refresh.operands[0].imm, lit, vt, loc)))
    memcpy = one(r[0] for r in dyn if r[1] == 6 and r[3] == "memcpy")
    grow = peer(0x455df30)
    assert rip(grow[0x455dfc2]) == memcpy and pointers[rip(grow[0x455df3b])] == 0x43bbe20
    print("grow_one", hex(pointers[rip(grow[0x455df3b])]), "tail memcpy", hex(memcpy))
    for x in list(grow.values())[:12]:
        print(hex(x.address), x.mnemonic, x.op_str)
    plt = elf.get_section_by_name(".plt")
    resume = plt["sh_addr"] + 16 * (1 + one(i for i, r in enumerate(rels(elf, ".plt"))
                                             if r[3] == "_Unwind_Resume" and r[1] == 7))
    assert rip(next(md.disasm(get(resume, 6), resume))) == one(r[0] for r in rels(elf, ".plt")
                                                               if r[3] == "_Unwind_Resume")
    return [("5range", 0x4dce580), ("4next", 0x4e188f0), ("7refresh", refresh.operands[0].imm),
            ("memcpy", memcpy), (".10", insert), ("PriorityMap6insert", 0x4dbe910),
            ("4grow", slot(0x455df30)), (".17", lit), (".16", vt), (".9", loc),
            ("unwrap_failed", slot(0x1680c30)), ("drop_in_place", 0x5957f70), ("_Unwind_Resume", resume)]


def check(expected, observed):
    if expected != observed:
        raise ValueError("comparison failed")


def reject(name, expected, bad):
    try:
        check(expected, bad)
    except ValueError:
        print("rejected", name)
        return
    raise AssertionError(name)


def lsda_rows(blob):
    assert blob[:3] == b"\xff\xff\x01" and not any(blob[4+blob[3]:])
    it = iter(blob[4:4+blob[3]])
    def leb():
        n = shift = 0
        while True:
            b = next(it)
            n |= (b & 127) << shift
            if b < 128:
                return n
            shift += 7
    rows = [tuple(leb() for _ in range(4)) for _ in range(4)]
    assert not list(it)
    return rows


def instance(symbol, common):
    sec = ".text." + symbol
    body = obj.get_section_by_name(sec).data()
    rr = sorted(rels(obj, sec))
    link = one(set(n for _, _, _, n in rr if "4link17" in n))
    link_bytes = obj.get_section_by_name(".text." + link).data()
    link_va = one(a for a in links if windows[a]["source"]["body_sha256"] == sha(link_bytes))
    rank = links.index(link_va)
    a = starts[rank]
    assert sha(body) == windows[a]["source"]["body_sha256"] and len(body) == 663
    assert peer(link_va)[link_va+0x41e].operands[0].imm == 0x5957f70
    mapping = common + [("4link17", link_va), ("5entry", sorted(entries)[rank]),
                        ("10or_default", sorted(defaults)[rank])]
    print(hex(a), symbol, "link", hex(link_va), sha(link_bytes))
    print("object text", body.hex())
    fields = {}
    assert len(rr) == 18
    for o, kind, add, name in rr:
        dest = one(v for k, v in mapping if (name.endswith(k) if k.startswith(".") else k in name))
        assert kind in (2, 4, 9) and add == -4 and i32(body, o) == 0
        if name.startswith(".rodata"):
            assert get(dest, 43) == obj.get_section_by_name(name).data()
        fields[o] = pack(dest + add - (a + o))
        print(hex(o), {2:"PC32", 4:"PLT32", 9:"GOTPCREL"}[kind], add, name, "=>", hex(dest), fields[o].hex())
    ls = ".gcc_except_table." + symbol
    table = obj.get_section_by_name(ls).data()
    eh = obj.get_section_by_name(".eh_frame").data()
    er = list(rels(obj, ".eh_frame"))
    off = one(o for o, k, d, n in er if n == sec and (k, d) == (2, 0)) - 8
    assert (off+17, 2, 0, ls) in er
    f = eh[off:off+4+i32(eh, off)]
    c = off+4-i32(f, 4)
    assert eh[c:c+19] == get(cie, 19) and eh[c+23:c+32] == get(cie+23, 9)
    assert len(f) == 148 and f[16] == 4 and len(table) == 28
    pos = after - (2-rank)*len(f)
    lp = next_lsda - (2-rank)*len(table)
    print("object FDE", f.hex(), "PC32 +0 @8 text @17 LSDA", table.hex())
    print("predict FDE", hex(pos), "CIE", hex(cie), "LSDA", hex(lp))
    expected = f[:4] + pack(pos+4-cie) + pack(a-pos-8) + f[12:17] + pack(lp-pos-17) + f[21:]
    return a, body, fields, pos, expected, lp, table, link_va


def compare(a, body, fields, pos, expected, lp, table, link_va):
    p, actual = frame(a)
    assert p == pos
    check(expected, actual)
    check(table, get(lp, len(table)))
    raw = get(a, len(body))
    assert sha(raw) == windows[a]["target_body_sha256"]
    rows = decode(raw, a)
    diffs = [i for i, (b, t) in enumerate(zip(body, raw)) if b != t]
    print("raw diff offsets", *map(hex, diffs))
    print("target", raw.hex())
    print("LSDA start length pad action", lsda_rows(table))
    end = 0
    for o, predicted in fields.items():
        check(body[end:o], raw[end:o])
        check(predicted, raw[o:o+4])
        end = o+4
    check(body[end:], raw[end:])
    assert len(diffs) == 62
    for addr, x in rows.items():
        if x.mnemonic == "call":
            pad = one(pad for s, n, pad, act in lsda_rows(table) if s <= addr-a < s+n and act == 0)
            assert pad == (0x280 if addr-a in (0x71, 0x7b, 0x99, 0xde, 0xe8, 0x278) else 0)
            assert not pad or a+pad in rows
            print(hex(addr), x.mnemonic, x.op_str, "cleanup", hex(pad))
        elif 0x1f0 <= addr-a <= 0x212 or addr-a >= 0x280:
            print(hex(addr), x.mnemonic, x.op_str)
    assert rows[a+0x1fb].mnemonic == "jne" and rows[a+0x1fb].operands[0].imm == a+0x212
    assert pointers[rip(rows[a+0x204])] == 0x455df30
    reject("wrong event link", raw[0x142:0x146], pack(sum(links)-link_va-a-0x146))
    reject("wrong map instance", raw[0x72:0x76], pack(sorted(entries)[1-starts.index(a)]-a-0x76))
    reject("shift LSDA pointer", actual[17:21], pack(lp+4-pos-17))
    # Redirect the no-cleanup range covering grow to the existing landing pad.
    bad = table[:3] + bytes([table[3]+1]) + table[4:14] + table[7:9] + table[15:-1]
    assert len(bad) == len(table)
    assert one(p for s, n, p, _ in lsda_rows(bad) if s <= 0x204 < s+n) == 0x280
    print("corrupt LSDA", bad.hex())
    reject("spurious cleanup across growth", table, bad)
    print(hex(a), "601/663 unplaced, 663/663 field comparison, FDE 148/148 LSDA 28/28")


print("RE-006 #3915", PIN, "capstone", cs.__version__, "pyelftools", elftools.__version__)
rustc = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
assert rustc.startswith("rustc 1.95.0 ")
print(rustc)
path = build()
target = Path("artifacts/node/115/hl-node")
assert sha(target.read_bytes()) == PIN
elf = ELFFile(target.open("rb"))
obj = ELFFile(path.open("rb"))
sections = [(s["sh_addr"], s.data()) for s in elf.iter_sections() if s.name in
            (".text", ".rodata", ".data.rel.ro", ".plt", ".eh_frame", ".gcc_except_table")]
hdr = elf.get_section_by_name(".eh_frame_hdr")
header = hdr["sh_addr"], hdr.data()
dyn = list(rels(elf, ".dyn"))
pointers = {a:v for a, k, v, _ in dyn if k == 8}
windows = {w["start"]: w for w in json.loads((BASE / "windows.json").read_text())["windows"]}
links = [0x58df360, 0x58df790]
starts = [0x5911890, 0x5911b30]
after, nf = frame(0x5911dd0)
cie = after+4-i32(nf, 4)
next_lsda = after+17+i32(nf, 17)
entries, defaults = [], []
common = dependencies()
plans = [instance(s.name[6:], common) for s in obj.iter_sections()
         if s.name.startswith(".text.") and "4rest17" in s.name]
assert sorted(p[0] for p in plans) == starts
for plan in sorted(plans):
    compare(*plan)

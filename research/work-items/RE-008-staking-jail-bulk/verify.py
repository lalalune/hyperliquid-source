"""RE-008 #3928. Static comparison of the jailed signer tree builder in node #115."""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(Path("research/work-items/RE-008-staking-epoch-bytes").resolve()))
from check import sha, state, unwind, visitors, writers

START, END = 0x1d089d0, 0x1d090d3
CHAIN = (
    (0x182ac30, 0x1830022, 0x182baee, 0x1c37fa0),
    (0x1c37fa0, 0x1c39fcb, 0x1c381db, 0x1aa9830),
    (0x1aa9830, 0x1aaa8a6, 0x1aa9a38, 0x1b2e650),
    (0x1b2e650, 0x1b2ee69, 0x1b2e785, 0x27a89a0),
    (0x27a89a0, 0x27a8d3e, 0x27a8b1a, 0x2da40b0),
    (0x2da40b0, 0x2da4372, 0x2da4245, 0x23aa850),
    (0x23aa850, 0x23aaa02, 0x23aa912, START),
)
DIRECT = {
    0x257: ("10dying_next", 0x2447f90),
    0x57c: ("4Drop4drop", 0x282a290),
    0x608: ("15bulk_steal_left", 0x1cbfe00),
    0x6c8: ("SetValZST", 0x246e3a0),
    0x6e0: ("SetValZST", 0x246e3a0),
    0x6ef: ("DedupSortedIter", 0x1c5b2c0),
    0x6f7: ("_Unwind_Resume", 0x63f0a50),
}
GOT = {
    "_rjem_malloc": (0x64df480, 0x6355830),
    "_rjem_sdallocx": (0x64df4a0, 0x635de30),
    "handle_alloc_error": (0x64df490, 0x141e251),
    "5panic": (0x64df730, 0x1680e60),
    "unwrap_failed": (0x64df830, 0x1680c10),
    "panic_in_cleanup": (0x64df4c0, 0x1680cab),
}
DATA = {
    START: {0x635: 0x5cd6a8, 0x63c: 0x641fa70, 0x672: 0x4585c0, 0x679: 0x641fae8, 0x69f: 0x641fb00},
    0x2447f90: {0x38f: 0x642fba8, 0x39e: 0x642fc20},
    0x1cbfe00: {0x1e6: 0x5cd806, 0x1ed: 0x641fbf0, 0x2ac: 0x5cd855, 0x2b3: 0x641fbc0,
                0x2c5: 0x5cd888, 0x2cc: 0x641fbd8, 0x2de: 0x5cd7a9, 0x2e5: 0x641fb48},
}


def lookup(t, obj, sym, addr, x, row):
    dest = DATA[addr][x]
    i, pos, _ = obj.referent(sym, 0)
    data = obj.bytes(i)[pos:]
    assert data == t.read(dest, len(data))
    if not obj.relocs.get(i):
        assert data and obj.sections[i].name.startswith(".rodata")
        row.update(message=data.decode())
    else:
        k, ref, add = obj.relocs[i][pos]
        j, pos, _ = obj.referent(ref, add)
        pointer, size, line, column = struct.unpack("<QQII", data)
        assert (k, pointer, size) == (1, 0, 95 if addr == 0x2447f90 else 91)
        path = obj.bytes(j)[pos:pos+size]
        assert path == t.read(t.rel[dest], size) and path.endswith(b"collections/btree/navigate.rs" if size == 95 else b"collections/btree/node.rs")
        row.update(file=path.decode(), line=line, column=column, file_va=hex(t.rel[dest]))
    return dest


def indirect(t, name, row):
    if name in ("memcpy", "memmove"):
        dst = {"memcpy": 0x64df508, "memmove": 0x64df568}[name]
        off, size = t.sec[".rela.dyn"][1:3]
        (_, info, add), = [r for r in struct.iter_unpack("<QQq", t.raw[off:off+size]) if r[0] == dst]
        assert (info & 0xffffffff, add) == (6, 0)
        string, = struct.unpack_from("<I", t.raw, t.sec[".dynsym"][1]+24*(info >> 32))
        assert t.read(t.sec[".dynstr"][0]+string, len(name)+1) == name.encode()+b"\0"
        row.update(dynamic_symbol=info >> 32)
    else:
        (dst, va), = [v for suffix, v in GOT.items() if name.endswith(suffix)]
        assert t.rel[dst] == va
        row.update(pointee=hex(va))
    return dst


def objects(folder):
    out = {}
    for file in sorted(folder.glob("probe.probe.*.rcgu.o")):
        obj = state.Obj(file)
        for f in obj.funcs:
            out[f[0]] = obj, f
    root, = [n for n in out if "5Round" in n and "9bulk_push" in n and "7CSigner" in n]
    return out, root


def frame(t, a, obj, section):
    if a == START:
        return unwind(t, a, obj, section)
    if a != 0x1c5b2c0:
        return visitors.unwind(t, a, obj, section)
    fde = 0x10a654c
    native = t.read(fde, 52)
    assert visitors.rel(t, fde+8)-4 == a and native[:4] == struct.pack("<I", 48)
    eh, = [j for j, s in enumerate(obj.sections) if s.name == ".eh_frame"]
    x, = [x for x, (k, s, d) in obj.relocs[eh].items()
          if k == 2 and s["st_shndx"] == section and d == 0]
    src = obj.bytes(eh)[x-8:x+48]
    assert src[:4] == struct.pack("<I", 52) and src[12:17] == native[12:17] == struct.pack("<IB", 189, 4)
    assert src[21:] == native[21:] + bytes(4)
    k, sym, add = obj.relocs[eh][x+9]
    j = sym["st_shndx"]
    assert k == 2 and sym["st_value"] + add == 0 and not obj.relocs.get(j)
    lsda = visitors.rel(t, fde+17)-4
    table = obj.bytes(j)
    assert table and t.read(lsda, len(table)) == table
    return dict(fde=hex(fde), cfi=native[21:].hex(), extra_nops=4, lsda=hex(lsda), table=table.hex())


def symbol(obj, sym):
    return sym.name or obj.sections[sym["st_shndx"]].name.removeprefix(".text.")


def compare(t, a, pair, bindings, blob):
    obj, (name, code, fields, sec, pos) = pair
    native = t.read(a, t.fde[a]-a)
    rows = writers.masks(fields, code)
    match = visitors.matches
    assert pos == 0 and match(code, native, rows)
    ops = writers.tracker.instructions(t, a)
    assert [q.address+q.size-4-a for q in ops.values() if q.bytes[0] == 232 or "rip" in q.op_str] == [
        x for x, *_ in fields]
    placed = bytearray(code)
    for j, (x, kind, sym, add) in enumerate(fields):
        row = rows[j]
        label = symbol(obj, sym)
        if kind == 2:
            dst = lookup(t, obj, sym, a, x, row)
        elif kind == 4:
            dst = bindings[label]
        else:
            assert kind == 9
            dst = indirect(t, label, row)
        struct.pack_into("<i", placed, x, dst+add-a-x)
        row.update(symbol=label, destination=hex(dst))
        assert not match(code, native, rows[:j]+rows[j+1:])
    assert placed == native and not match(code[:-1], native, rows)
    for delta in [-1, 1]:
        assert not match(code, t.read(a+delta, len(code)), rows)
    assert not match(bytes([code[0]^1])+code[1:], native, rows)
    raw = sum(x == y for x, y in zip(code, native, strict=True))
    rec = dict(start=a, end=t.fde[a], symbol=name, source_offset=len(blob), source_body_sha256=sha(code),
               target_body_sha256=sha(native), placed_sha256=sha(placed), relocations=rows,
               raw_equal=raw, unmasked=len(code)-4*len(rows), unwind=frame(t, a, obj, sec))
    blob.extend(code)
    return rec


def build(t, folder):
    funcs, root = objects(folder/"8")
    obj, (_, code, fields, _, _) = funcs[root]
    assert Counter(k for _, k, *_ in fields) == {2: 5, 4: 7, 9: 12}
    bound = {root: START}
    for x, k, sym, _ in fields:
        if k == 4:
            tag, dst = DIRECT[x]
            name = symbol(obj, sym)
            assert tag in name and bound.setdefault(name, dst) == dst
    assert len(bound) == 7 and t.read(bound["_Unwind_Resume"], 2) == b"\xff\x25"
    blob, helpers = bytearray(), bytearray()
    rec = compare(t, START, funcs[root], bound, blob)
    rec["helpers"] = [compare(t, a, funcs[n], bound, helpers) for n, a in bound.items()
                      if n not in (root, "_Unwind_Resume")]
    hits = [a for a in t.bylen[len(code)] if visitors.matches(code, t.read(a, len(code)), rec["relocations"])]
    assert hits == [START, 0x4d058c0] and rec["end"] == END and t.read(END, 1) == b"\xcc"
    rec.update(hits=hits, candidates=len(t.bylen[len(code)]))
    native = t.read(START, len(code))
    wrong = bytearray(native)
    struct.pack_into("<i", wrong, 0x257, 0x246e3a0-START-0x25b)
    assert wrong != native and visitors.matches(code, wrong, rec["relocations"])
    assert not visitors.matches(code, t.read(START, 0x334)+b"\x00"+native[0x335:], rec["relocations"])
    control, name = objects(folder/"7")
    negative = control[name][1][1]
    assert name == root and len(negative) == 1614
    return dict(target_sha256=state.SHA, records=[rec], control=negative.hex()), blob, helpers


def provenance(t):
    packet = Path("research/work-items/RE-008-staking-cstaking-map/census.json").read_bytes()
    assert sha(packet) == "0d43dbaf6d9f5c21893ee3e27b2260c50f6a95bf64295ca39d7492f162d872e2"
    parent = json.loads(packet)["records"][0]
    arm, = [r for r in parent["keys"] if r["key"] == "jailed_signers"]
    assert parent["start"] + arm["reader"] == CHAIN[0][2]
    chain = []
    for start, end, site, dst in CHAIN:
        op = writers.tracker.instructions(t, start)[site]
        assert t.fde[start] == end and op.bytes[0] == 232 and int(op.op_str, 16) == dst
        chain.append([hex(start), hex(end), hex(site), op.bytes.hex(), hex(dst)])
    reader = writers.tracker.instructions(t, 0x27a89a0)
    assert reader[0x27a89b4].op_str == "ebx, 0x8000"
    assert t.read(visitors.rel(t, 0x27a8a07), 5) == b"Round"
    assert reader[0x27a8a87].op_str == "0x19365f0"
    value = writers.tracker.instructions(t, 0x19365f0)
    assert value[0x1936872].op_str.endswith(", 0x14") and value[0x193688d].op_str == "0x1a03ff0"
    ops = writers.tracker.instructions(t, START)
    checks = {0x1f3: "rdx, qword ptr [rsp + 0x68]", 0x1f8: "0x1d08c69", 0x2b9: "rax, 0xb",
              0x334: "edi, 0x1d0", 0x388: "edi, 0x170", 0x3c0: "edi, 0x1d0",
              0x5f6: "rax, 5", 0x5fa: "0x1d08f70", 0x5fc: "esi, 5", 0x601: "rsi, rax"}
    assert all(ops[START+x].op_str == text for x, text in checks.items())
    assert (ops[START+0x1f8].mnemonic, ops[START+0x5fa].mnemonic) == ("jne", "jae")
    return chain


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=2, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    t = state.Target()
    report, blob, helpers = build(t, args.builds[0])
    assert (report, blob, helpers) == build(t, args.builds[1])
    report["chain"] = provenance(t)
    print("RE-008 #3928 Linux x86-64 node #115", state.SHA)
    print("Two builds agree. Seven CGUs 1614 bytes. Eight CGUs 1795 bytes.")
    rec, = report["records"]
    for r in [rec, *rec["helpers"]]:
        print(hex(r["start"]), r["raw_equal"], "raw", r["unmasked"], "unmasked",
              r["end"]-r["start"], "placed", r["unwind"]["fde"], "extra CFI nops",
              r["unwind"].get("extra_nops", 0))
    print("Wrong call placement, shifts, truncation, missing masks and allocation change rejected.")
    for filename, data in [("census.json", (json.dumps(report, indent=2, sort_keys=True)+"\n").encode()),
                           ("bodies.bin", blob), ("helpers.bin", helpers)]:
        if args.write:
            (HERE/filename).write_bytes(data)
        assert (HERE/filename).read_bytes() == data
        print(filename, sha(data))

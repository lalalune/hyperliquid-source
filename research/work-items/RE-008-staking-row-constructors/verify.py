"""RE-008 #3928. Static CStaking map construction, Linux x86-64 node 115."""
import argparse
import capstone
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
BASE = Path("research/work-items/RE-008-staking-sorted-rows")
spec = importlib.util.spec_from_file_location("rows", BASE / "verify.py")
rows = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rows)
v, sha = rows.visitors, rows.sha

# Ordered direct Rust callees from the existing reader-chain packet.
NAMES = {
    rows.QUEUE: ("9shrink_to", "25insertion_sort_shift_left", "4Drop4drop",
                 "9from_iter", "drop_in_place", "drop_in_place"),
    rows.USERS: ("4Drop4drop", "9from_iter", "9shrink_to", "25insertion_sort_shift_left",
                 "drop_in_place", "drop_in_place", "drop_in_place"),
}
GOT = {rows.FREE: 0x635de30, rows.PANIC: 0x1680cab, 0x64e81b0: 0x36f3160, 0x64e8408: 0x36f1850}


def cie(t, fde, obj, sec):
    # The FDE references the common zPLR record with a backwards distance.
    addr = fde+4-int.from_bytes(t.read(fde+4, 4), "little")
    assert addr == 0x103d604
    native = t.read(addr, 32)
    eh, = [j for j, s in enumerate(obj.sections) if s.name == ".eh_frame"]
    x, = [x for x, (k, s, d) in obj.relocs[eh].items()
          if k == 2 and s["st_shndx"] == sec and d == 0]
    data = obj.bytes(eh)
    p = x-4-struct.unpack_from("<I", data, x-4)[0]
    built = data[p:p+32]
    assert built[:4] == struct.pack("<I", 28) and built[19:23] == bytes(4)
    assert built[:19]+native[19:23]+built[23:] == native
    off, = [off for off in obj.relocs[eh] if p <= off < p+32]
    k, sym, add = obj.relocs[eh][off]
    assert (off-p, k, sym.name, add) == (19, 2, "DW.ref.rust_eh_personality", 0)
    (off, (k, sym, add)), = obj.relocs[sym["st_shndx"]].items()
    assert (off, k, sym.name, add) == (0, 1, "rust_eh_personality", 0)
    slot = v.rel(t, addr+19)-4
    assert slot == 0x64efa28 and t.rel[slot] == 0x5cad7b0
    return dict(address=hex(addr), native=native.hex(), built=built.hex(),
                slot=hex(slot), personality=hex(t.rel[slot]))


def helper(t, seen, dst, pair):
    obj, (symbol, code, fields, sec, pos) = pair
    assert pos == 0 and dst not in seen
    native = t.read(dst, t.fde[dst]-dst)
    masks = rows.masks(fields, code)
    equal = v.matches(code, native, masks)
    record = dict(symbol=symbol, source_bytes=len(code), target_bytes=len(native),
                  source_sha256=sha(code), target_sha256=sha(native), fields=masks, equal=equal)
    if equal:
        record["unwind"] = v.unwind(t, dst, obj, sec)
        record["raw_equal"] = sum(x == y for x, y in zip(code, native, strict=True))
        for item, (x, k, s, _) in zip(masks, fields, strict=True):
            target = v.rel(t, dst+x)
            item.update(name=s.name or obj.sections[s["st_shndx"]].name, destination=hex(target))
            if k == 9 and target in t.rel:
                item["pointee"] = hex(t.rel[target])
    else:
        record["differences"] = [i for i, (x, y) in enumerate(zip(code, native))
                                 if x != y and not any(r["offset"] <= i < r["offset"]+4 for r in masks)]
    if dst == 0x2470ac0:
        assert not equal and len(native) == len(code) == 845 and len(record["differences"]) == 14
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        pairs = []
        for x in (0x43, 0x1f4):
            def moves(body):
                return [(i.mnemonic, i.op_str) for i in md.disasm(body[x:x+8], x)]
            assert moves(native) == [("mov", "rdi, rbx"), ("mov", "eax, 0")]
            assert moves(code) == moves(native)[::-1]
            pairs.append([x, native[x:x+8].hex(), code[x:x+8].hex()])
        record["reordered_moves"] = pairs
    if dst == 0x2303500:
        other = 0x277a530
        assert t.fde[other] == other+44 == other+len(code)
        assert equal and not v.matches(code, t.read(other, 44), masks)
    seen[dst] = record, code


def compare(t, functions, a, baseline, control, seen, blob):
    obj, (symbol, code, fields, sec, pos) = rows.root(functions, a)
    native = t.read(a, t.fde[a]-a)
    q = a == rows.QUEUE
    assert pos == 0 and len(code) == len(native) == (415 if q else 587)
    assert t.read(t.fde[a], 1) == b"\xcc"
    assert len(fields) == (10 if q else 15)
    masks = rows.masks(fields, code)
    assert v.matches(code, native, masks)
    bad = code[:-1]
    assert not v.matches(bad, native, masks)
    assert not v.matches(bytes([code[0]^1])+code[1:], native, masks)
    assert not v.matches(baseline, native, masks) and not v.matches(control, native, masks)
    assert baseline == control and len(control) == (453 if q else 589)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    ins = {op.address: op for op in md.disasm(native, a)}
    assert sum(op.size for op in ins.values()) == len(code)
    checks = [(i.address-a, i.op_str) for i in ins.values() if i.mnemonic == "cmp"]
    assert {s for _, s in checks} >= {"r12, 2", "r12, 0x15", "r12, 0x40"}
    if q:
        assert [ins[a+x].op_str for x in (0xcc, 0xd4, 0xdb)] == ["0x2d9e3a8"]*3
    else:
        assert ins[a+0x74].op_str == "edx, 0xffff" and ins[a+0xdd].op_str == "rbp"
        assert ins[a+0xc8].mnemonic == "neg" and ins[a+0xcb].mnemonic == "jo"
    direct = iter(zip(rows.DIRECT[a], NAMES[a], strict=True))
    placed = bytearray(code)
    slots, edges = [], []
    for i, (x, k, sym, _) in enumerate(fields):
        assert not v.matches(code, native, masks[:i]+masks[i+1:])
        op, = [op for op in ins.values() if op.address+op.size == a+x+4]
        pair = rows.resolve(functions, obj, sym)
        name = sym.name or pair[1][0]
        if k == 4:
            assert op.bytes[0] == 232 and op.imm_offset == 1 and op.imm_size == 4
            if name == "_Unwind_Resume":
                dst = rows.RESUME
            else:
                dst, key = next(direct)
                assert pair and key in name
                helper(t, seen, dst, pair)
        else:
            assert k == 9 and "rip" in op.op_str and op.disp_size == 4
            assert op.mnemonic in ("call", "mov") and op.address+op.disp_offset == a+x
            if name == "_rjem_sdallocx":
                dst = rows.FREE
            elif "panic_in_cleanup" in name:
                dst = rows.PANIC
            else:
                assert "14driftsort_main" in name and pair and pair[1][0] == name
                dst = 0x64e81b0 if q else 0x64e8408
            assert t.rel[dst] == GOT[dst]
            slots.append(dst)
        assert v.rel(t, a+x) == dst
        struct.pack_into("<i", placed, x, dst-(a+x+4))
        edges.append([x, name, hex(dst), hex(GOT[dst]) if k == 9 else None, op.bytes.hex()])
    assert next(direct, None) is None and slots == rows.SLOTS[a] and placed == native
    for x, *_ in fields:
        placed[x] ^= 1
        assert placed != native
        placed[x] ^= 1
    frame = v.unwind(t, a, obj, sec)
    frame["cie"] = cie(t, int(frame["fde"], 16), obj, sec)
    offset = len(blob)
    blob.extend(code)
    return dict(start=a, end=t.fde[a], symbol=symbol, path=rows.edges(t, a), checks=checks,
                source_offset=offset, source_length=len(code), source_body_sha256=sha(code),
                target_body_sha256=sha(native), placed_sha256=sha(placed), edges=edges,
                relocations=masks, unwind=frame, nonfield=len(code)-4*len(fields),
                raw_equal=sum(x == y for x, y in zip(code, native, strict=True)),
                baseline_sha256=sha(baseline), control_sha256=sha(control), control_length=len(control))


def build(t, folder):
    before = rows.objects(folder)
    control = rows.objects(folder / "control")
    functions = rows.objects(folder / "matched")
    blob, helpers, seen, records = bytearray(), bytearray(), {}, []
    for a in rows.PATHS:
        baseline = rows.root(before, a)[1][1]
        negative = rows.root(control, a)[1][1]
        records.append(compare(t, functions, a, baseline, negative, seen, blob))
    assert blob and b"".join(rows.root(before, a)[1][1] for a in rows.PATHS) == (BASE/"bodies.bin").read_bytes()
    assert len(seen) == 13 and [a for a, (r, _) in seen.items() if not r["equal"]] == [0x2470ac0]
    direct = {}
    for a, (row, code) in sorted(seen.items()):
        row["offset"] = len(helpers)
        helpers.extend(code)
        direct[hex(a)] = row
    # A second reader invokes the same constructor but has two row-drop sites.
    reader = rows.tracker.instructions(t, 0x2813ce0)
    sites = []
    for site, dst in [(0x2813eb2, rows.USERS), (0x2813f2c, 0x2303500), (0x2813f69, 0x277a530)]:
        op = reader[site]
        assert op.bytes[0] == 232 and int(op.op_str, 16) == dst
        sites.append([hex(site), op.bytes.hex(), hex(dst)])
    return dict(sha256=rows.state.SHA, records=records, helpers=direct, reader=sites), blob, helpers


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("first", type=Path)
    parser.add_argument("second", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    assert args.first.resolve() != args.second.resolve()
    target = rows.state.Target()
    report, bodies, helpers = build(target, args.first)
    assert (report, bodies, helpers) == build(target, args.second)
    print(report["sha256"], "two builds agree")
    for r in report["records"]:
        print(hex(r["start"]), "bytes", r["source_length"], "raw", r["raw_equal"],
              "outside", r["nonfield"], "fields", len(r["relocations"]), "control", r["control_length"])
    for addr, r in report["helpers"].items():
        print(addr, r["source_bytes"], r["target_bytes"], r["equal"], r.get("raw_equal", r.get("differences")))
    for name, data in [("census.json", (json.dumps(report, separators=(",", ":"), sort_keys=True)+"\n").encode()),
                       ("bodies.bin", bodies), ("helpers.bin", helpers)]:
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        assert path.read_bytes() == data
        print(name, sha(data))

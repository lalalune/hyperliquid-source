"""RE-011 #3918. Node 115 block vector clones. MIT."""
import argparse
import json
from pathlib import Path
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / "research/work-items"
shared = runpy.run_path(str(ITEMS / "RE-011-evm-pretty-4212780/census.py"))
elf, sha, rel = shared["elf"], shared["sha"], shared["rel"]
WINDOW_PREFIX = "node115-evm-block-vector-clone-"
START, DROP = 0x3da2320, 0x3d95260
TX = 0x3da0cd0
LEAVES = {
    0x3da08c0: "Vec", 0x4350673: "OnceLock", 0x3d93690: "TxEip4844",
    0x3d93750: "SignedAuthorization", 0x3d93600: "TxEip2930", 0x3d93570: "TxEip1559",
    0x3d8e5d0: "AccessListItem", 0x3d87c80: "TransactionSigned",
}
DATA = {0x7be2dc, 0x7be301, 0x7be329, 0x647a7b8, 0x647a7d0}
GOT = {
    0x64df730: (0x1680e60, "5panic"),
    0x64df6b8: (0x1680e80, "9panic_fmt"),
    0x64df498: (0x141e264, "raw_vec12handle_error"),
    0x64df480: (0x6355830, "_rjem_malloc"),
    0x64df4a0: (0x635de30, "_rjem_sdallocx"),
    0x64df4c0: (0x1680cab, "panic_in_cleanup"),
}
EDGES = {
    START: [0x64df498, 0x64df480, 0x64df508, 0x64df508, 0x64df498,
            DROP, 0x63f0a50, 0x64df4c0],
    DROP: [0x64df4a0, 0x64df4a0, 0x63f0a50, 0x64df4c0],
}


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    source, ev = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, (at, name) in enumerate([(START, "Header"), (TX, "TransactionSigned")]):
        r = records[i]
        assert r["start"] == at
        windows.append(dict(
            id=WINDOW_PREFIX+f"{at:x}", target="node115", component="evm",
            dependency="rust-core", label=f"EVM block Vec<{name}>::clone ({at:#x})",
            start=at, end=r["end"], target_body_sha256=r["target_sha"],
            source=dict(path=source, encoding="binary", offset=r["source_offset"],
                        length=r["end"]-at, body_sha256=r["source_body_sha256"]),
            source_kind="sysroot and published-crate rebuild", evidence=ev,
            boundary_basis="Complete #115 FDE, call from 0x430aad0, Rust 1.95.0 post-ThinLTO STT_FUNC, CFI and LSDA",
            relocations=dict(path=ev, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={source: bodies_sha, ev: census_sha})


def candidate(path):
    objects = [elf.Obj(p) for p in sorted(path.glob("probe.probe.*.o"))]
    clones = [(o, f) for o in objects for f in o.funcs
              if "alloc..vec..Vec" in f[0] and "5clone17h" in f[0]]
    access, headers, tx = sorted(clones, key=lambda pair: len(pair[1][1]))
    return objects, headers, tx


def check_data(t, o, sec, d, symbol):
    j = symbol["st_shndx"]
    raw = o.bytes(j)
    assert symbol["st_value"] == 0
    out = dict(address=d, object_hex=raw.hex(), target_hex=t.read(d, len(raw)).hex())
    if d == 0x7be2dc:
        assert raw == bytes(20) and sorted(o.relocs[j]) == list(range(0, 20, 4))
        out["arms"] = []
        for x, (k, sym, add) in sorted(o.relocs[j].items()):
            assert k == 2 and sym["st_shndx"] == sec and sym["st_value"] == 0
            dst = TX + add-x
            assert TX <= dst < t.fde[TX] and d+struct.unpack("<i", t.read(d+x, 4))[0] == dst
            out["arms"].append(dict(offset=x, addend=add, target=dst))
    else:
        assert raw == t.read(d, len(raw))
        if d in (0x647a7b8, 0x647a7d0):
            assert len(raw) == 24 and list(o.relocs[j]) == [0]
            kind, sym, add = o.relocs[j][0]
            assert kind == 1
            length = int.from_bytes(raw[8:16], "little")
            start = sym["st_value"] + add
            path = o.bytes(sym["st_shndx"])[start:start+length]
            assert len(path) == length and t.read(t.rel[d], length) == path
            out.update(path=path.decode(), path_va=t.rel[d])
    return out


def check(t, a, o, f, objects):
    sym, b, fields, sec, pos = f
    assert pos == 0 and b == o.bytes(sec)
    end = t.fde[a]
    target = t.read(a, end-a)
    diff, mask = shared["compare"](b, target, fields)
    fields = sorted(fields)
    edges = [rel(t, a+x) for x, *_ in fields]
    if a == TX:
        assert len(edges) == 74
        assert set(edges) == set(LEAVES) | DATA | set(GOT) | {0x64df508, 0x63f0a50}
    else:
        assert edges == EDGES[a]
    data, helpers, bindings = {}, {}, {}
    rels = []
    for (x, k, s, add), d in zip(fields, edges):
        name = shared["old"]["symbol_key"](o, s)
        assert k == (2 if d in DATA else 4 if d in LEAVES or d in (DROP, 0x63f0a50) else 9)
        assert bindings.setdefault(d, name) == name
        if d in DATA:
            if d not in data:
                data[d] = check_data(t, o, sec, d, s)
        elif d in LEAVES:
            assert LEAVES[d] in name
            _, fn = shared["old"]["fn_at"](objects, o, s)
            n = t.fde[d]-d
            changed, _ = shared["compare"](fn[1], t.read(d, n), fn[2])
            helpers[d] = dict(address=d, symbol=fn[0], length=n, raw_unequal=changed,
                              body_sha256=sha(fn[1]), target_sha=sha(t.read(d, n)))
        elif d in GOT:
            dest, suffix = GOT[d]
            assert t.rel[d] == dest and dest in t.fde and name.endswith(suffix)
        elif d == DROP:
            assert "drop_in_place" in name and "probe..Header" in name
        elif d == 0x64df508:
            assert name == "memcpy" and shared["imported"](".rela.dyn", 6, d, name)
        else:
            assert name == "_Unwind_Resume" and t.read(d, 2) == b"\xff\x25"
            assert rel(t, d+2) == 0x64ee178 and shared["imported"](".rela.plt", 7, 0x64ee178, name)
        rels.append(dict(offset=x, width=4, kind=k, addend=add, target=d, object_symbol=name))
    assert len(set(edges)) == len({f["object_symbol"] for f in rels})
    unwind = shared["frames"]["unwind"](t, a, o, sec)
    assert unwind["table"]
    for wrong in (b[:-1], b+b"\0", t.read(a+1, len(b)), bytes([b[0]^1])+b[1:]):
        assert not shared["frames"]["matches"](wrong, target, rels)
    for r in rels:
        assert not shared["frames"]["matches"](b, target, [x for x in rels if x != r])
    return dict(start=a, end=end, symbol=sym, raw_unequal=diff, unmasked_equal=len(b)-len(mask),
                source_body_sha256=sha(b), target_sha=sha(target), target_hex=target.hex(),
                relocations=rels, unwind=unwind, data=list(data.values()), helpers=list(helpers.values()))


def inspect(t, objects, headers, tx):
    o, f = headers
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    links = [(0x4212780, 0x42127a2, 0x430aad0), (0x4212b50, 0x4212b6d, 0x430aad0),
             (0x430aad0, 0x430b0e2, TX), (0x430aad0, 0x430b0f3, START)]
    for owner, site, dest in links:
        assert owner <= site <= t.fde[owner]-5
        ins = list(md.disasm(t.read(owner, site+5-owner), owner))
        assert ins[-1].address == site and ins[-1].bytes[0] == 0xe8 and rel(t, site+1) == dest
        if dest in (START, TX):
            assert ins[-3].op_str == ("rsi, [r14 + 0x348]" if dest == START else "rsi, [r14 + 0x330]")
    main = check(t, START, o, f, objects)
    signed = check(t, TX, *tx, objects)
    field, = [s for x, _, s, _ in f[2] if rel(t, START+x) == DROP]
    owner, drop = shared["old"]["fn_at"](objects, o, field)
    cleanup = check(t, DROP, owner, drop, objects)
    main["source_offset"] = 0
    signed["source_offset"] = len(f[1])
    cleanup["source_offset"] = len(f[1])+len(tx[1][1])
    return dict(target_sha256=elf.SHA, callers=links, got=GOT, records=[main, signed, cleanup]), f[1]+tx[1][1]+drop[1]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    t = elf.Target()
    args_good = candidate(args.build / "original")
    doc, bodies = inspect(t, *args_good)
    points = {site+1 for owner, site, dest in doc["callers"]}
    for row in doc["records"]:
        a, end = row["start"], row["end"]
        points.update([a, end-1, int(row["unwind"]["fde"], 16)+12, int(row["unwind"]["lsda"], 16)])
        points.update(a+r["offset"] for r in row["relocations"])
        points.update(x["address"] for x in row["helpers"]+row["data"])
        points.update(x["path_va"] for x in row["data"] if "path_va" in x)
        points.update(0x7be2dc+x for x in range(0, 20, 4))
        print(hex(a), hex(end), "raw", end-a-len(row["raw_unequal"]), "/", end-a,
              "unmasked equal", row["unmasked_equal"], "fields", len(row["relocations"]),
              "LSDA", len(row["unwind"]["table"])//2)
    original = t.read
    for va in sorted(points):
        def corrupt(at, size):
            raw = bytearray(original(at, size))
            if at <= va < at+size:
                raw[va-at] ^= 1
            return bytes(raw)
        t.read = corrupt
        try:
            inspect(t, *args_good)
        except (AssertionError, ValueError):
            pass
        else:
            raise AssertionError(hex(va))
        finally:
            t.read = original
    print(len(points), "target mutations rejected, also short, long, shifted, opcode and individual mask omissions")
    bad = candidate(args.build / "reversed")
    for i, a in enumerate((START, TX), 1):
        wrong = bad[i][1]
        assert wrong[1] != args_good[i][1][1]
        try:
            shared["compare"](wrong[1], t.read(a, t.fde[a]-a), wrong[2])
        except ValueError as exc:
            print("reversed vtable rejected", len(wrong[1]), sha(wrong[1]), exc)
        else:
            raise AssertionError("accepted reversed vtable")
    print("target", elf.SHA)
    for name, raw in [("bodies.bin", bodies), ("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())]:
        if args.write:
            (HERE/name).write_bytes(raw)
        assert (HERE/name).read_bytes() == raw
        print(name, sha(raw))


if __name__ == "__main__":
    main()

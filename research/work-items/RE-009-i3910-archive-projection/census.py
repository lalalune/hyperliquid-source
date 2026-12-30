"""RE-009 #3910. Collect the archive scan into the same allocation without heights."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import sys

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "tools"))
source = ROOT / "research/work-items/RE-009-i3910-archive-system-drop/census.py"
spec = importlib.util.spec_from_file_location("system_drop", source)
system = importlib.util.module_from_spec(spec)
spec.loader.exec_module(system)
old = system.old
from check import SHA, addresses, one, require, sha, word
from visitor import compare, data, function, read, secs

WINDOW_PREFIX = "node115-storage-archive-projection-"
PROJECT, ITER, GUARD, ROW = 0x231bc30, 0x28262a0, 0x2304b90, 0x2781840
DYN, RESUME = addresses(data, secs)
SLOTS = {
    0x64df568: ("glob", "memmove"),
    0x64df4a0: ("relative", 0x635de30),
    0x64df588: ("relative", 0x635a7a0),
    0x64df490: ("relative", 0x141e251),
    0x64df4c0: ("relative", 0x1680cab),
}


def place(body, refs, va, bindings):
    out = bytearray(body)
    for off, (sym, kind, add) in refs.items():
        dest = bindings[sym]
        require(add == -4 and kind == (9 if dest in SLOTS else 4), "RELA")
        struct.pack_into("<i", out, off, dest + add - va - off)
    return bytes(out)


def check(folder, sym, addr, size, bindings, edges):
    path = folder / "test.scan.rcgu.o"
    require(old.symbols(path)[sym] == size, "STT_FUNC")
    refs, target, raw = compare(folder, sym, addr, size)
    _, _, fde, lsda = function(folder, sym)
    pos = old.FDE[addr]
    cie = old.check_cie(path, sym, pos, DYN)
    require(len(lsda) == (52 if addr == PROJECT else 28), "exception extent")
    require(len(refs) == (12 if addr == PROJECT else 6), "field count")
    fields = []
    for off, (name, kind, add) in sorted(refs.items()):
        dest = bindings[name]
        if kind == 4:
            edges.append(system.edge(addr, size, addr+off-1, dest))
        fields.append(dict(offset=off, width=4, symbol=name, type=kind,
                           addend=add, destination=hex(dest)))
    mask = {i+j for i in refs for j in range(4)}
    hits = [a for a in old.FDE if old.extent(a) == size and
            all(i in mask or x == y for i, (x, y) in enumerate(zip(raw, read(a, size))))]
    print("FDE hits", list(map(hex, hits)))
    require(addr in hits and (addr != PROJECT or hits == [PROJECT]), "body hits")
    placed = place(raw, refs, addr, bindings)
    require(placed == target, "placement")
    for i in range(size):
        bad = bytearray(placed)
        bad[i] ^= 1
        require(bad != target, "corrupt byte")
    for off in refs:
        bad = bytearray(placed)
        struct.pack_into("<i", bad, off, word(bad, off)+1)
        require(bad != target, "shifted field")
    return dict(start=addr, end=addr+size, symbol=sym, raw=raw.hex(),
                source_body_sha256=sha(raw), target_sha256=sha(target),
                raw_equal=sum(x == y for x, y in zip(raw, target)),
                placed_sha256=sha(placed), relocations=fields, masked_hits=hits,
                fde=hex(pos), cfi=fde[21:].hex(), lsda=hex(pos+17+word(read(pos+17, 4), 0)),
                lsda_hex=lsda.hex(), **cie)


def capacities():
    # Read both strides and the unsigned mul-high reciprocal from #115.
    stride = word(read(PROJECT+0x25, 4), 0)
    size = word(read(PROJECT+0x6f, 4), 0)
    shift = read(PROJECT+0x31, 1)[0]
    mul = int.from_bytes(read(PROJECT+0x34, 8), "little")
    require((stride, size, shift, mul) == (1000, 992, 5, 0x842108421084211),
            "capacity operands")
    cases = []
    for capacity in (0, 1, 123, 124, 125, ((1 << 63)-1)//stride):
        total = capacity * stride
        out = ((total >> shift) * mul) >> 64
        require(out * size <= total < (out+1) * size, "capacity rounding")
        cases.append([capacity, out, total-out*size])
    require(cases[2:5] == [[123, 123, 984], [124, 125, 0], [125, 126, 8]],
            "first positive exact fit")
    print("input capacity, output capacity, excess bytes", cases)
    return cases


def evidence(build):
    folder = build / "exported"
    require(RESUME == 0x63f0a50 and all(DYN[k] == v for k, v in SLOTS.items()), "GOT/PLT")
    edges = [system.edge(0x2698000, 1484, 0x26984c4, PROJECT)]
    symbols = old.symbols(folder/"test.scan.rcgu.o")
    sym = one(k for k in symbols if "7project" in k and "drop" not in k)
    raw, refs, _, _ = function(folder, sym)
    bindings = {"memmove": 0x64df568, "_rjem_sdallocx": 0x64df4a0,
                "_rjem_realloc": 0x64df588, "_Unwind_Resume": RESUME}
    for off, role, dest in [(0x111, "rows16BlockAndReceipts", ROW),
                            (0x194, "3Map", ITER), (0x1e8, "InPlaceDstDataSrcBufDrop", GUARD),
                            (0x1b4, "handle_alloc_error", 0x64df490),
                            (0x1db, "panic_in_cleanup", 0x64df4c0)]:
        name = refs[off][0]
        require(role in name, "compiler role")
        bindings[name] = dest
    require(set(bindings) == {v[0] for v in refs.values()}, "symbol coverage")
    record = check(folder, sym, PROJECT, 514, bindings, edges)
    record["source_offset"] = 0
    iterator, guard = (refs[i][0].removeprefix(".text.") for i in (0x194, 0x1e8))
    # The guard drops projected outputs. Its row binding cannot be shared
    # with the iterator, which drops the row field of unconsumed inputs.
    row_ref = refs[0x111][0]
    split = {**bindings, row_ref: 0x230e6e0}
    helpers = [check(folder, iterator, ITER, 194, bindings, edges),
               check(folder, guard, GUARD, 190, split, edges)]
    for name, va, wrong in [(guard, GUARD, bindings), (iterator, ITER, split)]:
        body, fields, _, _ = function(folder, name)
        require(place(body, fields, va, wrong) != read(va, len(body)), "shared binding")
    require(old.extent(0x230e6e0) == 555, "projected row extent")
    for off, wrong in [(0x111, 0x26b51d0), (0x194, 0x2827640), (0x1e8, ITER)]:
        require(place(raw, refs, PROJECT, {**bindings, refs[off][0]: wrong})
                != read(PROJECT, 514), "wrong drop")
    row = refs[0x111][0].removeprefix(".text.")
    require(symbols[row] == 238 and old.extent(ROW) == 696, "row gap")
    neg = build / "direct"
    sizes = old.symbols(neg/"test.scan.rcgu.o")
    alt = one(k for k in sizes if "7project" in k and "drop" not in k)
    short, fields, _, _ = function(neg, alt)
    print("direct", len(short), "row", symbols[row], "vs", old.extent(ROW))
    require(len(short) == sizes[alt] == 498, "direct call negative")
    print("PASS 898 byte flips, 24 field shifts, 3 wrong bindings, 2 shared bindings rejected, helpers excluded")
    return dict(target_sha256=SHA, records=[record], helpers=helpers, edges=edges, slots=SLOTS,
                capacities=capacities(), caller=read(0x269848a, 66).hex(), row_gap=dict(symbol=row, size=symbols[row],
                input_size=old.extent(ROW), output_size=old.extent(0x230e6e0)), direct=dict(symbol=alt, raw=short.hex(), fields=fields)), raw


def main(args):
    print("RE-009 #3910 Linux x86-64 node #115", SHA)
    doc,raw = evidence(args.build)
    for file,buf in [("bodies.bin",raw),("census.json",(json.dumps(doc,indent=2)+"\n").encode())]:
        if args.write:
            (HERE/file).write_bytes(buf)
        require((HERE/file).read_bytes() == buf,file)
    if args.register:
        register_storage()


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(ROOT).as_posix()
    b, c = prefix+"/bodies.bin", prefix+"/census.json"
    windows = []
    for r in records:
        start, end = r['start'], r['end']
        label = 'Vec in-place archive projection from height pairs to rows'
        windows.append(dict(id=WINDOW_PREFIX+format(start, "x"), label=label,
                            component="storage", dependency="rust-alloc", target="node115",
                            start=start, end=end, evidence=c, target_body_sha256=r["target_sha256"],
                            source_kind="rustc 1.95.0 alloc with archive row model",
                            boundary_basis="Complete ELF FDE, STT_FUNC, xrefs, CIE and CFI",
                            source=dict(path=b, encoding="binary", offset=0,
                                        length=end-start, body_sha256=r["source_body_sha256"]),
                            relocations=dict(path=c, pointer=["records",len(windows),"relocations"])))
    return dict(windows=windows, evidence_sha256={b: bodies_sha, c: census_sha})


def register_storage():
    sys.path.insert(0, str(ROOT / "tools"))
    from register_census_delta import ROOT as registry_root, register
    require(registry_root == ROOT, "registry root")
    index = ROOT/"research/byte-windows.json"
    shard = ROOT/"research/byte-windows/fp-storage.json"
    old = index.read_bytes()
    require(shard.relative_to(ROOT).as_posix() in json.loads(old)["shards"], "storage shard")
    register(HERE)
    doc, storage = json.loads(index.read_bytes()), json.loads(shard.read_bytes())
    new = [w for w in doc["windows"] if w["id"].startswith(WINDOW_PREFIX)]
    require(len(new) == 1, "registered rows")
    storage["windows"].extend(new)
    doc["windows"] = [w for w in doc["windows"] if w not in new]
    shard.write_text(json.dumps(storage, separators=(",", ":"))+"\n", encoding="utf-8")
    fmt = dict(indent=2) if old.startswith(b"{\n") else dict(separators=(",", ":"))
    index.write_text(json.dumps(doc, ensure_ascii=False, **fmt)+"\n", encoding="utf-8")


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('build', type=Path)
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--register', action='store_true')
    main(ap.parse_args())

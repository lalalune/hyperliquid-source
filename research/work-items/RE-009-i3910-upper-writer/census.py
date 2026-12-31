"""Compare the buffered writer selected by two storage root release paths."""
import argparse
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    "drops", HERE.parent / "RE-009-i3910-upper-root-drops/census.py")
drops = importlib.util.module_from_spec(spec)
spec.loader.exec_module(drops)
lower, v, check = drops.lower, drops.v, drops.check
WINDOW_PREFIX = "node115-storage-upper-writer-582c300"
START, SIZE = 0x582c300, 260


def callers(src, target, writer, name):
    edges = []
    for start, n, offset in [(0x4e51090, 300, 30), (0x5b269c0, 316, 61)]:
        (_, va, _, _), = [s for s in drops.symbols(src) if "SnapshotRoot" in s[0]
                       and "drop_in_place" in s[0] and s[2] == n]
        check(src.frames[va]["end"] == va+n and target.frames[start]["end"] == start+n,
              "parent extents")
        check((offset, 4, name, writer) in lower.fields(src, va, n), "parent PLT32")
        for image, pc, expected in [(src, va, writer), (target, start, START)]:
            site = pc + offset - 1
            raw = image.read(".text", site, 5)
            check(raw[0] == 0xe8 and v.rel32(raw, site, 1) == expected, "parent call")
        edges.append(dict(start=start, source=va, call=start+offset-1))
    return edges


def rebuild(src, target):
    (name, va, n, _), = [s for s in drops.symbols(src) if "bufwriter..BufWriter$LT$W$GT$" in s[0]]
    check(n == SIZE, "writer extent")
    edges = callers(src, target, va, name)
    raw = src.read(".text", va, n)
    # Resolve by role against the separate lower writer, before reading target code.
    bindings = {role: (slot, dest) for _, slot, dest, role in lower.WRITER_FIELDS}
    fields = []
    for offset, kind, symbol, value in lower.fields(src, va, n):
        addr = v.rel32(raw, va, offset)
        if kind == 2:
            match = lower.literal(src, addr)
            role = Path(match[0]).name
            check(addr == value and role in ("bufwriter.rs", "index.rs"), "Location")
            slot, dest = bindings[role]
            check(dest is None and lower.literal(target, slot) == match, "target Location")
            dest = match
        else:
            role, = [r for r in bindings if r in symbol]
            slot, dest = bindings[role]
            check(kind == (4 if role == "_Unwind_Resume" else 9), "relocation type")
            match = lower.destination(src, addr, role)
            check(match == (dest if isinstance(dest, str) else value), "compiler destination")
            check(lower.destination(target, slot, role) == dest, "ELF binding")
        fields.append(dict(offset=offset, type=kind, addend=-4, symbol=symbol, name=role,
                           source_address=addr, source_value=match,
                           target_address=slot, target_value=dest))
    check(len(fields) == 9, "reference count")
    addresses = {f["name"]: f["target_address"] for f in fields}
    placed = drops.place(START, raw, fields, addresses)
    native = target.read(".text", START, n)
    result = v.compare(raw, native, fields)
    check(result["relocation_qualified"] and placed == native, "placement")
    fde = target.frames[START]
    check(fde["cie"] == 0x103d604 and target.got[0x64efa28] == 0x5cad7b0, "personality")
    unwind = lower.metadata(src, va, n)
    check(unwind == lower.metadata(target, START, n), "unwind")
    for delta in (-1, 1):
        check(target.read(".text", START+delta, n) != placed, "shift")
    for f in fields:
        wrong = dict(addresses)
        wrong[f["name"]] += 1
        check(drops.place(START, raw, [f], wrong)[f["offset"]:f["offset"]+4] !=
              native[f["offset"]:f["offset"]+4], "slot control")
    for i in range(n):
        corrupt = bytearray(placed)
        corrupt[i] ^= 1
        check(corrupt != native, "bit control")
    print(f"0x{START:x}..0x{START+n:x} raw {result['raw_equal_bytes']}/{n}, "
          f"outside fields {n-4*len(fields)}/{n-4*len(fields)}, placed {n}/{n}")
    print(f"FDE {fde['fde']:#x} LSDA {fde['lsda']:#x} CFI and LSDA agree")
    print("PASS two callers, two bounds, nine field mutations and 260 bit flips")
    return dict(start=START, end=START+n, target_sha256=v.sha(native), source_offset=0,
                source_body_sha256=v.sha(placed), symbol=name, source_va=va, raw=raw.hex(),
                fields=fields, before=result, callers=edges, unwind=unwind,
                fde=fde["fde"], lsda=fde["lsda"]), placed


def build_delta(records, bodies_sha, census_sha):
    row, = records
    check(row["source_body_sha256"] == bodies_sha, "placed body")
    p = HERE.relative_to(ROOT).as_posix()
    b, c = p+"/bodies.bin", p+"/census.json"
    w = dict(id=WINDOW_PREFIX, component="storage", target="node115", dependency="rust-std",
             start=START, end=START+SIZE, label="Storage upper BLAKE3 BufWriter drop (0x582c300)",
             source_kind="Rust drop glue, rustc 1.95.0, placed .rela.text references",
             evidence=c, target_body_sha256=row["target_sha256"],
             boundary_basis="Complete FDE, STT_FUNC, two root callers, CFI and LSDA",
             source=dict(path=b, offset=0, length=SIZE, encoding="binary", body_sha256=bodies_sha))
    return dict(windows=[w], evidence_sha256={b: bodies_sha, c: census_sha})


def register_storage():
    from register_census_delta import register
    index = ROOT/"research/byte-windows.json"
    shard = ROOT/"research/byte-windows/fp-storage.json"
    check(str(shard.relative_to(ROOT)) in json.loads(index.read_bytes())["shards"], "shard")
    register(HERE)
    doc = json.loads(index.read_bytes())
    row, = [w for w in doc["windows"] if w["id"] == WINDOW_PREFIX]
    doc["windows"].remove(row)
    storage = json.loads(shard.read_bytes())
    storage["windows"].append(row)
    shard.write_text(json.dumps(storage, separators=(",", ":"), sort_keys=True)+"\n")
    index.write_text(json.dumps(doc, separators=(",", ":"), ensure_ascii=False, sort_keys=True)+"\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("suffix", choices=("a", "b"))
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    print("RE-009 #3910 Linux x86-64 node #115", v.SHA)
    row, code = rebuild(v.Image(ROOT/f"work/upper-writer-{args.suffix}"),
                        v.Image(ROOT/"artifacts/node/115/hl-node", target=True))
    doc = dict(target_sha256=v.SHA, records=[row])
    for name, content in [("bodies.bin", code), ("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())]:
        if args.write:
            (HERE/name).write_bytes(content)
        check((HERE/name).read_bytes() == content, name)
    if args.register:
        register_storage()

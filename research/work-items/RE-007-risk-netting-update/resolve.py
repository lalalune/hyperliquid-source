"""Close the margin lookup edge in the connected netting build."""
import struct
import subprocess
from pathlib import Path

from compare import elf, frame, need, uw
from connected import COUNT, DEFAULT, compile_graph, generate

RESOLVE, SEARCH = 0x3c43150, 0x4556c50
TABLES = 0x64fb8f0
HERE = Path(__file__).parent


def source(root):
    src = generate(root)
    model = root / "assets.rs"
    text = model.read_text()
    start = text.index("#[repr(C)]\n#[derive(Clone, Copy)]\npub struct MarginTierMapStub")
    text = text[:start] + text[text.index("#[repr(C)]\npub struct MarginTable64"):]
    text = text[:text.index("static BUILTIN_MARGIN_TABLES")] + (HERE / "tables.rs").read_text() + text[text.index("#[repr(u8)]"):]
    text = text.replace("MarginTierMapStub", "Map<u64, MarginTier>")
    text = text[:text.index("#[repr(C)]\npub struct MarginTableTierView")] + text[text.index("#[derive(Clone, Copy)]\npub enum Leverage"):]
    text = text[:text.index("static DUMMY_TIERS")] + "pub use perp_margin_table_3c43150 as margin_table_tier_lookup;\n" + text[text.index("/// `PerpMeta::default_leverage`"):]
    model.write_text(text.replace(" pad19: [u8", " pub pad19: [u8"))
    return src


def build(folder, command, allocator):
    graph = compile_graph(folder, command, allocator)
    all_defs = {}
    for obj in sorted(folder.glob("*.o")):
        for name, (code, fields) in elf.functions(obj.read_bytes()).items():
            all_defs.setdefault(name, []).append((code, fields, obj))
    for caller, index, target in [
        (DEFAULT, 0, RESOLVE), (RESOLVE, 2, SEARCH),
        (0x3cd25c0, 2, 0x455cb20), (COUNT, 0, 0x3ccaf90), (0x3ccaf90, 2, 0x45547e0),
    ]:
        r = graph[caller][2][index]
        need(r["kind"] == (9 if target == RESOLVE else 4), "call kind")
        sym = r["symbol"].removeprefix(".text.")
        (code, fields, obj), = all_defs[sym]
        graph[target] = sym, code, fields, frame(obj, sym), obj
    return {va: data[:-1] for va, data in graph.items()}


def place(va, code, fields, bindings, shared):
    placed = bytearray(code)
    for r, addr in zip(fields, bindings, strict=True):
        offset, sym = r["offset"], r["symbol"]
        addend = 8188 if va == RESOLVE and offset in (27, 359) else -4
        need(r["width"] == 4 and r["kind"] in (2, 4, 9) and r["addend"] == addend, "operand")
        need(code[offset:offset+4] == bytes(4) and shared.setdefault(sym, addr) == addr, "shared reference")
        if addr == TABLES:
            need("BUILTIN_MARGIN_TABLES" in sym and r["kind"] == 2, "table reference")
        struct.pack_into("<i", placed, offset, addr + addend - va - offset)
    return placed


def check(t, graph, destinations):
    node = uw.load_target()
    sec = t.secs[".rela.dyn"]
    dyn = {o: v for o, k, v in struct.iter_unpack("<QQq", elf.rodata(t, sec["addr"], sec["size"])) if k == 8}
    for slot, dest in [(0x64e6dc0, RESOLVE), (TABLES, 0x38dfb50), (0x64df9f0, 0x5c87d50)]:
        need(dyn[slot] == dest, "dynamic reference")
        print("RELATIVE", hex(slot), hex(dest))
    for pc, prefix, dest in [(0x420ae0c, b"\xff\x15", 0x64e6dc0), (0x3c4322c, b"\xe8", SEARCH)]:
        raw = t.read(pc, len(prefix)+4)
        need(raw.startswith(prefix) and pc+len(raw)+struct.unpack("<i", raw[-4:])[0] == dest, "call")
        print("target call", hex(pc), raw.hex(), hex(dest))
    sites = dict(destinations)
    sites[RESOLVE] = [TABLES, TABLES, SEARCH, TABLES, TABLES, 0x646ea10, 0x646ea38, 0x64df9f0, 0x64768c0, 0x64df830]
    sites[SEARCH] = []
    shared = {}
    for va, (_, code, fields, f) in graph.items():
        raw = t.read(va, t.fde_extent(va))
        g = node.frame(va)
        need(f["range"] == len(code) and g["range"] == len(raw), "extent")
        diff = sorted(k for k in f if k != "start" and f[k] != g[k])
        print(hex(va), "source", len(code), elf.sha(code), "target", len(raw), elf.sha(raw), "fields", len(fields), "frame differences", diff)
        if va not in sites:
            if len(code) == len(raw):
                metrics = elf.bp.compare(code, raw, elf.strip(fields))
                need(not metrics["relocation_qualified"] and not metrics["raw_equal"], "negative control")
                print("same length mismatch", metrics)
            continue
        bound = sites[va]
        need(not diff and place(va, code, fields, bound, shared) == raw, "placement or frame")
        print("object", code.hex())
        print("CFA", f["cfa"].hex())
        for r, addr in zip(fields, bound, strict=True):
            print(hex(va), r["offset"], r["kind"], r["addend"], hex(addr))
        for j in range(len(code)):
            bad = bytearray(code)
            bad[j] ^= 1
            try:
                same = place(va, bad, fields, bound, shared) == raw
            except ValueError:
                continue
            need(not same, "mutation")
        need(all(t.read(va+d, len(raw)) != raw for d in (-1, 1)), "shift")
        print("raw equal", sum(x == y for x, y in zip(code, raw)), "placed and edits rejected", len(code))
    need(sites.keys() <= graph.keys(), "missing controls")
    # Perturb the binding of the search and the state offset independently.
    _, code, fields, _ = graph[RESOLVE]
    wrong = sites[RESOLVE].copy()
    wrong[2] = 0x455cb20
    raw = t.read(RESOLVE, 420)
    need(place(RESOLVE, code, fields, wrong, {}) != raw, "wrong specialization")
    bad = [dict(r, addend=-4) if r["offset"] == 27 else r for r in fields]
    try:
        place(RESOLVE, code, bad, sites[RESOLVE], {})
    except ValueError:
        pass
    else:
        raise ValueError("accepted table base for state")
    print("wrong search and missing state displacement rejected")
    print("joint", len(sites), "bodies", sum(len(graph[k][1]) for k in sites), "bytes",
          sum(len(r) for r in sites.values()), "fields")


def resolve(t, root, deps, rust, destinations):
    folder = root / "resolve"
    src = source(folder)
    flags = ["--crate-type=lib", "-Ccodegen-units=11", "--emit=obj"]
    print("table build twice", *rust[:-1], "<tmp>/resolve/store.rs <locked dependencies>", *flags)
    cmd = rust[:-1] + [src] + deps + flags
    allocator = (root / "first/allocator.rs").resolve()
    graph = build(folder / "one", cmd, allocator)
    need(graph == build(folder / "two", cmd, allocator), "table rebuild")
    check(t, graph, destinations)
    binary = folder / "fixture"
    with src.open("a") as stream:
        stream.write((HERE / "resolved_fixture.rs").read_text())
    print("table fixture", *rust[:-1], "<tmp>/resolve/store.rs <locked dependencies> --cfg replay -o <tmp>/fixture")
    subprocess.run(rust[:-1] + [src] + deps + ["--cfg", "replay", "-o", binary], check=True)
    print(subprocess.check_output([binary], text=True).strip())

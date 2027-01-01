"""RE-001 #3929. Compare two builds with the whole node 115 h2 client poll FDE."""
import argparse
import csv
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WINDOW_PREFIX = "node115-h2-writer-poll-"
sys.path[:0] = [str(ROOT/"tools"), str(ROOT/"research/work-items/RE-002-node115-json-l1map-pair-seq")]
from compare import Target, SHA, require
from byte_progress import compare
import unwind_compare_115 as unwind

SPECS = {0x16ea7c0: (15975, "h2..client..Connection", "h2 client Connection Future::poll", [
    0x17121c0, 0x455700, 0x170ebf0, 0x640b2c0, 0x64e0c18, 0x64df748, 0x64e0c28, 0x640b2c0,
    0x64df748, 0x64df748, 0x1761760, 0x1711f80, 0x1761800, 0x47d1b4, 0x64df748, 0x64e0c40,
    0x1712fe0, 0x64e0758, 0x64e0c40, 0x64e0c40, 0x64df760, 0x64e0c40, 0x5cffa10, 0x1712ce0,
    0x64df850, 0x455700, 0x16c0710, 0x64df508, 0x47d1c4, 0x64df748, 0x17100d0, 0x64df508,
    0x64df748, 0x170fae0, 0x64e0c78, 0x64e0c78, 0x64df760, 0x64e0c78, 0x47d235, 0x640b078,
    0x5d004c0, 0x64e0c40, 0x64df768, 0x64e0758, 0x64e0c78, 0x64df768, 0x64df748, 0x16ef630,
    0x64df748, 0x64e0c80, 0x64e0c80, 0x64df760, 0x64e0c80, 0x47d264, 0x640b078, 0x640b138,
    0x5d004c0, 0x64df508, 0x64df748, 0x64df508, 0x170ed00, 0x64df748, 0x170f6d0, 0x64df508,
    0x64df748, 0x64df508, 0x170d720, 0x64df748, 0x64e0c88, 0x170ebf0, 0x170eaa0, 0x640b2c0,
    0x64df748, 0x170d280, 0x64df748, 0x170bf70, 0x16efad0, 0x64e0c90, 0x64e0c90, 0x64df760,
    0x64e0c90, 0x47d282, 0x640b078, 0x640b1a8, 0x5d004c0, 0x64e0c98, 0x64e0c98, 0x64df760,
    0x64e0c98, 0x47d271, 0x640b078, 0x640b170, 0x5d004c0, 0x64e0ca0, 0x64df760, 0x64e0ca0,
    0x47d2c4, 0x640b078, 0x640b268, 0x5d004c0, 0x64e0ca8, 0x64e0ca8, 0x64df760, 0x64e0ca8,
    0x47d24f, 0x640b078, 0x640b0c8, 0x5d004c0, 0x64e0cb0, 0x64e0cb0, 0x64df760, 0x64e0cb0,
    0x47d258, 0x640b078, 0x640b100, 0x5d004c0, 0x64e0cb8, 0x64e0cb8, 0x64df760, 0x64e0cb8,
    0x47d28f, 0x640b078, 0x640b1e0, 0x5d004c0, 0x64e0cc0, 0x64e0cc0, 0x64df760, 0x64e0cc0,
    0x47d2b9, 0x640b078, 0x640b230, 0x5d004c0, 0x64e0cc8, 0x64df760, 0x64e0cc8, 0x47d2d6,
    0x640b078, 0x640b2a0, 0x5d004c0, 0x1711b00, 0x64e0758, 0x64e0c90, 0x64df768, 0x64e0c80,
    0x64df768, 0x64e0c98, 0x64df768, 0x64e0ca0, 0x64df768, 0x64e0ca0, 0x64e0ca8, 0x64df768,
    0x64e0cb0, 0x64df768, 0x64e0cb8, 0x64df768, 0x64e0cc0, 0x64df768, 0x64e0cc8, 0x64df768,
    0x64e0cc8, 0x64df850, 0x64e0c30, 0x64e0c30, 0x64df760, 0x64e0c30, 0x640b428, 0x5d004c0,
    0x64e0c38, 0x64e0c38, 0x64df760, 0x64e0c38, 0x47d34c, 0x640b078, 0x5d004c0, 0x64e0c30,
    0x64df768, 0x64e0c38, 0x64df768, 0x64e0758, 0x17115a0, 0x1710c10, 0x455700, 0x170ebf0,
    0x640b2c0, 0x64e0c18, 0x640b2c0, 0x455700, 0x47d1e8, 0x64df748, 0x170c820, 0x64df748,
    0x64e0ce8, 0x64e0ce8, 0x64df760, 0x64e0ce8, 0x47d2f1, 0x640b078, 0x640b358, 0x5d004c0,
    0x64e0cf0, 0x64df760, 0x64e0cf0, 0x47d2e5, 0x640b078, 0x640b300, 0x640b320, 0x5d004c0,
    0x64df748, 0x170cde0, 0x170ebf0, 0x64e0c18, 0x64e0cf8, 0x64e0cf8, 0x64df760, 0x64e0cf8,
    0x47d313, 0x640b078, 0x5d004c0, 0x64df4a0, 0x64e0cf0, 0x64df768, 0x64e0cf0, 0x64e0cf8,
    0x64df768, 0x64e0ce8, 0x64df768, 0x64e0c28, 0x64df760, 0x5cffa10, 0x640b2c0, 0x64e0758,
    0x64e0c28, 0x64df768, 0x64e0758, 0x640b2c0, 0x640b2c0, 0x64df748, 0x64e0d08, 0x64df760,
    0x47d32c, 0x640b078, 0x640b3a8, 0x5d004c0, 0x47d241, 0x640b4a8, 0x640b098, 0x64df6a0,
    0x64df480, 0x64df508, 0x170cde0, 0x64df850, 0x64df850, 0x64e05b8, 0x640b060, 0x47d213,
    0x64df770, 0x640b410, 0x47d298, 0x640b200, 0x64e0d10, 0x640b448, 0x47d213, 0x64df770,
    0x640b288, 0x47d213, 0x640b0b0, 0x64df770, 0x47d213, 0x640b0e8, 0x64df770, 0x47d213,
    0x640b218, 0x64df770, 0x47d213, 0x640b158, 0x64df770, 0x640b120, 0x640b190, 0x640b1c8,
    0x640b250, 0x17a5040, 0x438b78, 0x6419970, 0x64df6b8, 0x47d213, 0x640b2e8, 0x64df770,
    0x640b340, 0x47d213, 0x64df770, 0x640b378, 0x47d213, 0x640b390, 0x64df770, 0x64e0d08,
    0x64df768, 0x64df498, 0x16e70e0, 0x64df4c0, 0x16e6a30, 0x64df4c0, 0x16e70e0, 0x64df4c0,
    0x16e70e0, 0x64df4c0, 0x64df4c0, 0x640b2c0, 0x64df4a0, 0x16e70e0, 0x64df4c0, 0x16e69b0,
    0x64df4c0, 0x16e6a30, 0x64df4c0, 0x16e6de0, 0x16e6de0, 0x64df4c0, 0x16e69b0, 0x16e69b0,
    0x63f0a50, 0x64df4c0,
    ], 5)}
IMPORTS = {0x64df508: "memcpy"}
GOT = {
    0x64df480: (0x6355830, "_rjem_malloc"),
    0x64df498: (0x141e264, "handle_error"),
    0x64df4a0: (0x635de30, "_rjem_sdallocx"),
    0x64df4c0: (0x1680cab, "panic_in_cleanup"),
    0x64df6a0: (0x1680c30, "unwrap_failed"),
    0x64df6b8: (0x1680e80, "panic_fmt"),
    0x64df748: (0x64fee60, "MAX_LEVEL"),
    0x64df760: (0x5cffdc0, "__is_enabled"),
    0x64df768: (0x5d000d0, "DefaultCallsite"),
    0x64df770: (0x1680bd0, "expect_failed"),
    0x64df850: (0x5cffff0, "drop_slow"),
    0x64e05b8: (0x5cf57b0, "Error3new"),
    0x64e0758: (0x17a25c0, "4from"),
    0x64e0c18: (0x17a3610, "go_away_now"),
    0x64e0c28: (0x64f1cc0, "__CALLSITE"),
    0x64e0c30: (0x64f1c90, "__CALLSITE"),
    0x64e0c38: (0x64f1ca8, "__CALLSITE"),
    0x64e0c40: (0x64f1c60, "__CALLSITE"),
    0x64e0c78: (0x64f1b28, "__CALLSITE"),
    0x64e0c80: (0x64f1b58, "__CALLSITE"),
    0x64e0c88: (0x17a5b10, "recv_ping"),
    0x64e0c90: (0x64f1ba0, "__CALLSITE"),
    0x64e0c98: (0x64f1b70, "__CALLSITE"),
    0x64e0ca0: (0x64f1bb8, "__CALLSITE"),
    0x64e0ca8: (0x64f1b88, "__CALLSITE"),
    0x64e0cb0: (0x64f1be8, "__CALLSITE"),
    0x64e0cb8: (0x64f1bd0, "__CALLSITE"),
    0x64e0cc0: (0x64f1b40, "__CALLSITE"),
    0x64e0cc8: (0x64f1b10, "__CALLSITE"),
    0x64e0ce8: (0x64f1c48, "__CALLSITE"),
    0x64e0cf0: (0x64f1c18, "__CALLSITE"),
    0x64e0cf8: (0x64f1c30, "__CALLSITE"),
    0x64e0d08: (0x64f1c00, "__CALLSITE"),
    0x64e0d10: (0x5c75b60, "begin_panic"),
}


def sha(b):
    return sha256(b).hexdigest()


def dest(b, a, i):
    return a+i+4+struct.unpack_from("<i", b, i)[0]


def context(t):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    calls = []
    for start, end, pc, opcode, to in [
            (0x17550f0, 0x175531f, 0x175510c, b"\xe8", 0x16ea7c0),
            (0x17550f0, 0x175531f, 0x175513a, b"\xe8", 0x16ea7c0),
            (0x16ea7c0, 0x16ee627, 0x16eab1a, b"\xe8", 0x1761760),
            (0x1761760, 0x17617fe, 0x176176a, b"\xe8", 0x1760d70),
    ]:
        b = t.read(pc, len(opcode)+4)
        require(t.fde[start] == end and start <= pc <= end-len(b), "caller bounds")
        require(b.startswith(opcode) and dest(b, pc, len(opcode)) == to, "xref")
        instructions = decoder.disasm_lite(t.read(start, end-start), start)
        require(any(addr == pc and op == "call" and size == 5 for addr, size, op, _ in instructions), "call boundary")
        calls.append(dict(start=start, end=end, pc=pc, instruction=b.hex(), destination=to))
    return calls


def data(t, obj, idx, to, objects, addend):
    name = obj.symbol(idx)
    if to == 0x17a5040:
        require(to in t.fde and "StreamId" in name and "Debug" in name, "formatter")
        return dict(end=t.fde[to], kind="StreamId Debug address only")
    if not obj.syms[idx][2]:
        candidates = [(o, i) for o in objects for i, r in enumerate(o.syms)
                      if r[2] and r[4] and o.text(r[0]) == name]
        require(len(candidates) == 1, ("definition", hex(to), name))
        obj, idx = candidates[0]
    _, _, sc, off, n = obj.syms[idx]
    if to == 0x455700:
        require(not n and name.startswith(".LCPI"), "vector constant")
        n = 16
    if not n:
        require(not off, "section symbol")
        n = len(obj.section(sc))
    b = obj.section(sc)[off:off+n]
    require(n and len(b) == n, "data extent")
    base = to-(addend+4)
    require(base <= to < base+n, "PC32 data offset")
    rel = {i-off: r for i, r in obj.relocations(sc).items() if off <= i < off+n}
    if not rel:
        require(t.read(base, n) == b, ("literal", hex(to), b.hex()))
        return dict(base=base, literal=b.hex())
    if n == 24 and list(rel) == [0]:
        kind, sym, add = rel[0]
        _, _, s, x, _ = obj.syms[sym]
        source_len, = struct.unpack_from("<Q", b, 8)
        require(s and 0 <= x+add <= len(obj.section(s))-source_len, "file name extent")
        source = obj.section(s)[x+add:x+add+source_len]
        length, line, col = struct.unpack("<QII", t.read(to+8, 16))
        typ, j, path = t.rela[to]
        target = t.read(path, length)
        require((kind, typ, j) == (1, 8, 0), "Location pointers")
        suffix, = [x for x in (b"h2/src/proto/connection.rs", b"h2/src/proto/go_away.rs")
                   if target.endswith(x)]
        require(source.endswith(suffix), ("path", hex(to)))
        require(b[16:] == t.read(to+16, 8), "source line and column")
        return dict(suffix=suffix.decode(), target_path_va=path, target_length=length,
                    line=line, column=col, compiled_line_column=list(struct.unpack("<II", b[16:])))
    if base == 0x47d1b4:
        require(n == 68 and sorted(rel) == list(range(0, 68, 4)) and not any(b), "three tables")
        entries = []
        for i, (kind, sym, add) in sorted(rel.items()):
            target = 0x16ea7c0 + add - i + (0 if i < 16 else 16 if i < 52 else 52)
            require(kind == 2 and "client..Connection" in obj.symbol(sym), "table symbol")
            value, = struct.unpack("<i", t.read(base+i, 4))
            require(base+i+value == 0x16ea7c0+add and 0x16ea7c0 <= target < 0x16ee627, "case")
            entries.append(dict(offset=i, addend=add, displacement=value, target=target))
        return dict(base=base, cases=entries)
    expected = {
        0x640b078: [0x5d00090],
        0x640b0c8: [0x175d9a0],
        0x640b100: [0x175d820],
        0x640b138: [0x175da60],
        0x640b170: [0x175da20],
        0x640b1a8: [0x175d840],
        0x640b1e0: [0x175d9c0],
        0x640b230: [0x175da40],
        0x640b268: [0x175d8c0],
        0x640b2a0: [0x175d980],
        0x640b2c0: [0x16e7880, 0x161be20, 0x161bd80, 0x16e78a0, 0x16e7870],
        0x640b300: [0x175d940],
        0x640b320: [0x175d960],
        0x640b358: [0x175d920],
        0x640b3a8: [0x175da00],
        0x640b428: [0x175d8e0],
        0x640b4a8: [0x16e4ba0],
    }[to]
    require(t.read(to, n) == b and n == (40 if to == 0x640b2c0 else 32), ("vtable", hex(to), n))
    require(sorted(rel) == ([0, 8, 16, 24, 32] if n == 40 else [24]), "vtable fields")
    methods = []
    for i, va in zip(sorted(rel), expected, strict=True):
        k, j, add = rel[i]
        require((k, add) == (1, 0) and t.rela[to+i] == (8, 0, va) and va in t.fde, "method")
        methods.append(dict(offset=i, name=obj.symbol(j), target=va))
    return dict(size=n, methods=methods)


def inspect(t, image, a, objects, candidate, offset):
    p, o, symbol, sc = candidate
    n, _, _, expected, _ = SPECS[a]
    require(t.fde[a] == a+n, "extent")
    code, spans = o.body(sc, 0, n)
    raw = t.read(a, n)
    masks, refs = [], []
    for i, (kind, idx, addend) in sorted(o.relocations(sc).items()):
        to = dest(raw, a, i)
        name = o.symbol(idx)
        require(addend == ({2093: 12, 10051: 48}.get(i, -4)) and kind in (2, 4, 9), "RELA")
        binding = dict(offset=i, symbol=name, destination=to)
        if kind == 2:
            binding["data"] = data(t, o, idx, to, objects, addend)
        elif kind == 4:
            require((to == 0x63f0a50 and name == "_Unwind_Resume") or to in t.fde, "direct target")
        elif to in IMPORTS:
            k, j, add = t.rela[to]
            require((k, add) == (6, 0) and IMPORTS[to] == name == t.dyn(j), "dynamic import")
        else:
            helper, marker = GOT[to]
            require(t.rela[to] == (8, 0, helper) and marker in name, "GOT")
            require(helper in t.fde or marker in ("MAX_LEVEL", "__CALLSITE"), "function or static")
            binding["target"] = helper
        refs.append(binding)
        masks.append(dict(offset=i, width=4, kind=kind, addend=addend))
    require(spans == tuple((r["offset"], 4) for r in refs) and [r["destination"] for r in refs] == expected,
            "operand sequence")
    metrics = compare(code, raw, masks)
    require(metrics["relocation_qualified"], "comparison")
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    instructions = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm_lite(raw, a))
    starts = {pc for pc, _, _, _ in instructions}
    require(len(starts) == 2708 and sum(size for _, size, _, _ in instructions) == n, "decode")
    tables = [r["data"]["cases"] for r in refs if "cases" in r.get("data", {})]
    require(len(tables) == 3 and tables[0] == tables[1] == tables[2]
            and all(row["target"] in starts for row in tables[0]), "branch boundaries")
    require("FramedWrite" in refs[10]["symbol"] and "shutdown" in refs[10]["symbol"]
            and masks[10]["offset"] == 859 and masks[10]["kind"] == 4, "direct writer call")
    require(sha(t.read(0x1761760, 158)) ==
            "41b47c7175a6c251aed392d6b46fa37612ca7089ec3c8a99f137bcc16849f78f", "shutdown target")
    fields = {i for start, width in spans for i in range(start, start+width)}
    require(len(fields) == 1288 and code[858] == 0xe8 and expected[10] == 0x1761760, "shutdown")
    require(raw[693:698].hex() == "498d442448", "writer offset")
    for i in (0, 693, 858, 863, n-5):
        require(i not in fields, "stable byte")
        bad = bytearray(raw)
        bad[i] ^= 1
        require(not compare(code, bad, masks)["relocation_qualified"], "opcode control")
    for j, (i, _) in enumerate(spans):
        bad = bytearray(raw)
        bad[i] ^= 1
        require(compare(code, bad, masks)["relocation_qualified"] and
                dest(bad, a, i) != expected[j], "redirect control")
    f, g = o.frame(sc, 0), image.frame(a)
    require(unwind.cause(f, g) == "equal", "frame")
    require(unwind.cause(dict(f, range=n-1), g) == "range", "FDE")
    return dict(start=a, end=a+n, symbol=symbol, cgu=p.name, source_offset=offset,
                compiler_hex=code.hex(), target_hex=raw.hex(), source_body_sha256=sha(code),
                target_body_sha256=sha(raw), relocations=masks, references=refs, comparison=metrics,
                compiler_cfa=f["cfa"].hex(), cie=g["cie"].hex(), cfa=g["cfa"].hex(), lsda=(g["lsda"] or b"").hex())


def analyze(d, t, image):
    rows = []
    offset = 0
    deps = d/"release/deps"
    groups = {}
    for path in deps.glob("hl_hf_probe-*.hl_hf_probe.*.rcgu.o"):
        if path.read_bytes().startswith(b"\x7fELF"):
            groups.setdefault(path.name.split(".")[0], []).append(path)
    for a, (n, marker, _, _, units) in SPECS.items():
        prefix, = [k for k, paths in groups.items() if len(paths) == 2*units]
        paths = groups[prefix].copy()
        paths.extend(deps.glob(prefix+".h2-*.rcgu.o"))
        objects = {p: unwind.Object(p.read_bytes()) for p in paths}
        hits = [(p, o, names[0], s) for p, o in objects.items() for names, s, x, size in o.functions()
                if x == 0 and size == n and marker in names[0]]
        require(len(hits) == 1, ("candidates", hex(a), len(hits)))
        rows.append(inspect(t, image, a, objects.values(), hits[0], offset))
        offset += n
    return rows


def build_delta(records, bodies_sha, census_sha):
    src = (HERE/"bodies.bin").relative_to(ROOT).as_posix()
    ev = (HERE/"census.json").relative_to(ROOT).as_posix()
    require([r["start"] for r in records] == list(SPECS), "set")
    windows = []
    for i, r in enumerate(records):
        a = r["start"]
        require(r["comparison"]["relocation_qualified"], "comparison")
        if len(r["source_body_sha256"]) != 64 or any(c not in "0123456789abcdef" for c in r["source_body_sha256"]):
            raise ValueError("malformed source sha256")
        windows.append(dict(id=WINDOW_PREFIX+f"{a:x}", target="node115", component="foundation",
                            dependency="vendored-crates", source_kind="Rust ThinLTO object",
                            label=f"{SPECS[a][2]} ({a:#x})",
                            boundary_basis="Whole FDE, STT_FUNC and unwind comparison with caller xrefs",
                            start=a, end=r["end"], target_body_sha256=r["target_body_sha256"], evidence=ev,
                            source=dict(path=src, encoding="binary", offset=r["source_offset"],
                                        length=r["end"]-a, body_sha256=r["source_body_sha256"]),
                            relocations=dict(path=ev, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={src: bodies_sha, ev: census_sha})


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("first", type=Path)
    ap.add_argument("second", type=Path)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    require(not args.first.samefile(args.second), "different builds")
    t = Target()
    image = unwind.Image(t.b, unwind.TARGET_NAMES)
    ledger = HERE.parent/"RE-001-node115-fde-residual-ledger-s3/residual.tsv"
    with ledger.open() as stream:
        next(stream)
        members = {int(start, 16): int(end, 16) for start, end, _, _, _, attr
                   in csv.reader(stream, delimiter="\t") if attr == ""}
    require(all(members[a] == t.fde[a] for a in SPECS), "empty S3 attribution")
    require(not (args.first/"release").samefile(args.second/"release"), "different targets")
    rows = analyze(args.first, t, image)
    require(rows == analyze(args.second, t, image), "two builds")
    doc = dict(target_sha256=SHA, records=rows, callers=context(t))
    print("RE-001 node115", SHA, "two builds identical")
    print(len(doc["callers"]), "call sites, complete FDEs, opcode flips, all field redirects and shortened FDE controls passed")
    print("VA bytes raw-equal stable-equal fields")
    for r in rows:
        m = r["comparison"]
        print(hex(r["start"]), m["bytes"], m["raw_equal_bytes"], m["equal_non_relocation_bytes"], len(r["references"]))
    for name, data in [("bodies.bin", b"".join(bytes.fromhex(r["compiler_hex"]) for r in rows)),
                       ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, name)
        print(name, sha(data))

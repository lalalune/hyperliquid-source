"""Static storage root cleanup comparisons for Linux x86-64 node #115."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / "RE-009-i3910-a-root-release"))
import verify_root as lower

v, check = lower.v, lower.check
WINDOW_PREFIX = "node115-storage-upper-root-drop-"
BUILDER = (0x4e34320, 0x4e34ce0)
ROW = 0x5b26420


def unique_ref(image, length, offset, dest):
    hit, = [a for a, f in image.frames.items() if f["end"] == a + length and
            v.rel32(image.read(".text", a, length), a, offset) == dest]
    return hit


def builder_edge(t, off):
    calls = {}
    for a in BUILDER:
        check(t.frames[a]["end"] == a + 2491, "builder extent")
        site = a + off - 1
        raw = t.read(".text", site, 5)
        check(raw[0] == 0xe8, "not a direct call")
        calls[site] = v.rel32(raw, site, 1)
    dest, = set(calls.values())
    return dest, list(calls)


def identify(t):
    # The two 74-pointer builders project to the same three cleanup edges.
    root, calls = builder_edge(t, 2310)
    again, more = builder_edge(t, 2473)
    reduction, cleanup = builder_edge(t, 2458)
    check(root == again == 0x4e51090 and reduction == 0x4e51aa0, "builder calls")
    writer = unique_ref(t, 260, 0x37, 0x64df510)
    child = unique_ref(t, 316, 0x3d, writer)
    check(writer == 0x582c300 and child == 0x5b269c0, "writer family")
    # Cross-check every external reference of this shorter writer variant
    # against the independently identified slots and Locations of the lower one.
    body = t.read(".text", writer, 260)
    links = []
    prior = json.loads((lower.HERE / "records.json").read_bytes())["writer"]["links"]
    for off, i in [(0x37, 0), (0x75, 7), (0x83, 8), (0xaa, 1), (0xc9, 5),
                   (0xd8, 6), (0xf2, 11), (0xfa, 12), (0x100, 13)]:
        addr = v.rel32(body, writer, off)
        link = prior[i]
        check(addr == link["target_address"], "writer reference")
        name = link["role"]
        resolved = (lower.literal(t, addr) if name.endswith(".rs") else
                    lower.destination(t, addr, name))
        check(resolved == link["target_value"], "writer binding")
        links.append(dict(offset=off, role=name, address=addr, result=resolved))
    check(body[0x59:0x5b] == b"\xff\xd5", "call through rbp")
    previous = HERE.parent / "RE-009-node115-abci-reduction-placement"
    rows = json.loads((previous / "records.json").read_bytes())["rows"]
    row = min((r for r in rows if r["role"] == "row"), key=lambda r: abs(r["start"]-reduction))
    check(row["start"] == ROW and t.frames[ROW]["end"] == ROW + 209, "nearest row")
    linked = (previous / "linked.bin").read_bytes()
    check(t.read(".text", ROW, 209) == linked[row["offset"]:row["offset"]+209], "row body")
    return (dict(root=root, child=child, reduction=reduction),
            dict(root_calls=calls + more, reduction_calls=cleanup,
                 writer=dict(start=writer, end=writer+260, sha256=v.sha(body), links=links)))


def symbols(img):
    return [s for i in range(img.sections[".symtab"]["size"] // 24)
            if (s := img.symbol(i))[3] == 2]


def extract(src, role):
    syms = symbols(src)
    sym, = [s for s in syms if "drop_in_place" in s[0] and
            (("ReductionNode" in s[0]) if role == "reduction" else
             ("SnapshotRoot" in s[0] and ("option..Option" in s[0]) == (role == "child")))]
    label, va, size, _ = sym
    body = src.read(".text", va, size)
    fields = []
    for off, kind, name, value in lower.fields(src, va, size):
        if "bufwriter..BufWriter" in name:
            helper, = [s for s in syms if s[0] == name]
            check(helper[2] == 350, "compiled writer")
            dest = "writer"
        elif "option..Option" in name and "SnapshotRoot" in name:
            dest = "child"
        elif "abci_hash..ReductionRow" in name:
            dest = "row"
        elif name.endswith("16panic_in_cleanup"):
            dest = "panic_in_cleanup"
        else:
            dest = name
        check(kind == (9 if dest in ("_rjem_sdallocx", "panic_in_cleanup") else 4), name)
        addr = v.rel32(body, va, off)
        resolved = src.resolve(addr, dest) if kind == 9 or dest == "_Unwind_Resume" else addr
        check(resolved == (dest if dest == "_Unwind_Resume" else value), "source binding")
        fields.append(dict(offset=off, type=kind, addend=-4, name=dest, symbol=name,
                           source_address=addr, source_value=resolved))
    return dict(symbol=label, source_va=va, raw=body.hex(), fields=fields,
                unwind=lower.metadata(src, va, size))


def lower_writer(src, t):
    name, va, n, _ = (next(s for s in symbols(src) if "bufwriter..BufWriter$LT$W$GT$" in s[0]))
    check(n == 348, "lower writer extent")
    raw = src.read(".text", va, n)
    fields = []
    sites = [(a-va, info, add) for a, info, add in src.relas(".rela.text") if va <= a < va+n]
    addresses = {}
    for (off, info, add), (pos, slot, dest, role) in zip(sites, lower.WRITER_FIELDS, strict=True):
        label, value, _, typ = src.symbol(info >> 32)
        kind = info & 0xffffffff
        check(off == pos and kind == (2 if dest is None else 4 if role.startswith(
              ("drop_in_place", "_Unwind")) else 9), "writer field")
        addr = v.rel32(raw, va, off)
        # Two local symbols are expressed relative to the linked section.
        bias = add + 4 if typ == 3 else 0
        check(add-bias == -4, "symbol offset")
        if typ == 3:
            check(addr == value+bias and off in (0xd0, 0xdf), "section reference")
            if off == 0xdf:
                label, = [s[0] for s in symbols(src) if s[1] == addr]
        if dest is None:
            check(addr == value+bias, "source data reference")
            resolved = lower.literal(src, addr)
            check(lower.literal(t, slot) == resolved, "literal mismatch")
        else:
            check(role in label, "writer symbol")
            resolved = lower.destination(src, addr, role)
            check(resolved == (dest if isinstance(dest, str) else value+bias), "source binding")
            check(lower.destination(t, slot, role) == dest, "target binding")
        addresses[role] = slot
        fields.append(dict(offset=off, type=kind, addend=add, section_bias=bias,
                           name=role, symbol=label, source_address=addr,
                           source_value=resolved, target_address=slot, target_value=dest))
    check(len(fields) == 14, "writer field count")
    return dict(symbol=name, source_va=va, raw=raw.hex(), fields=fields,
                unwind=lower.metadata(src, va, n)), addresses


def place(start, raw, fields, addresses):
    blob = bytearray(raw)
    for field in fields:
        off = field["offset"]
        val = addresses[field["name"]] + field["addend"] - field.get("section_bias", 0) - (start + off)
        struct.pack_into("<i", blob, off, val)
    return bytes(blob)


def compare(t, sources, writer):
    starts, evidence = identify(t)
    bindings = dict(lower.EDGES, child=(starts["child"], starts["child"]),
                    writer=(0x582c300, 0x582c300), row=(ROW, ROW))
    addresses = {k: x[0] for k, x in bindings.items()}
    starts["lower_writer"] = lower.WRITER
    sources["lower_writer"], extra = lower_writer(writer, t)
    addresses.update(extra)
    result = dict(target_sha256=v.SHA, evidence=evidence, records=[])
    stream = bytearray()
    for role, start in starts.items():
        src = sources[role]
        raw = bytes.fromhex(src["raw"])
        fields = src["fields"]
        check(len(fields) == {"reduction": 6, "lower_writer": 14}.get(role, 9), "field count")
        placed = place(start, raw, fields, addresses)
        n = len(raw)
        check(n == {"root": 300, "child": 316, "reduction": 209, "lower_writer": 348}[role], "Rust extent")
        check(t.frames[start]["cie"] == 0x103d604 and t.got[0x64efa28] == 0x5cad7b0,
              "unexpected target CIE or personality")
        unwind = lower.metadata(t, start, n)
        check(unwind == src["unwind"], "CFI or LSDA mismatch")
        native = t.read(".text", start, n)
        before = v.compare(raw, native, fields)
        check(before["relocation_qualified"] and placed == native, "placement mismatch")
        for f in fields:
            name = f["name"]
            dest = v.rel32(native, start, f["offset"])
            if role == "lower_writer":
                check(dest == f["target_address"], name)
            else:
                resolved = dest if name == "row" else lower.destination(t, dest, name)
                check((dest, resolved) == bindings[name], name)
                f.update(target_address=dest, target_value=resolved)
            bad = dict(f, addend=f["addend"]+1)
            mutated = place(start, raw, [bad if r is f else r for r in fields], addresses)
            check(mutated != native and v.compare(mutated, native, fields)["relocation_qualified"],
                  "displacement control")
        for delta in (-1, 1):
            check(t.read(".text", start+delta, n) != placed, "boundary shift")
        for i in range(n):
            corrupt = bytearray(placed)
            corrupt[i] ^= 1
            check(corrupt != native, "bit control")
        result["records"].append(dict(role=role, start=start, end=start+n, offset=len(stream),
            source=src, before=before, fde=t.frames[start]["fde"], lsda=t.frames[start]["lsda"],
            target_sha256=v.sha(native), placed_sha256=v.sha(placed)))
        stream.extend(placed)
        print(f'{role} {start:#x} {before["raw_equal_bytes"]} -> {n}/{n}, {len(fields)} bindings')
    return result, bytes(stream)


def build_delta(records, bodies_sha, census_sha):
    packet = HERE.relative_to(ROOT).as_posix()
    bodies = packet + "/bodies.bin"
    census = packet + "/census.json"
    rows = []
    for r in records:
        if r["role"] != "lower_writer":  # Existing dcopy and xcopy registrations
            continue
        addr = r["start"]
        rows.append(dict(id=WINDOW_PREFIX + f"{addr:x}", component="storage",
            target="node115", dependency="rust-std", start=addr, end=r["end"],
            label="Storage BLAKE3 BufWriter drop (0x23378b0)",
            source_kind="Rust drop glue, rustc 1.95.0, placed .rela.text references",
            evidence=census, target_body_sha256=r["target_sha256"],
            boundary_basis="Complete FDE, STT_FUNC, CFI and LSDA and all .rela.text bindings",
            source=dict(path=bodies, offset=r["offset"], length=r["end"]-addr,
                        encoding="binary", body_sha256=r["placed_sha256"])))
    return dict(windows=rows, evidence_sha256={bodies: bodies_sha, census: census_sha})


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("tree", choices=("a", "b"))
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--register", action="store_true")
    args = ap.parse_args()
    print("RE-009 #3910 #115", v.SHA)
    upper = v.Image(ROOT / f"work/upper-{args.tree}/release/snapshot-root")
    red = v.Image(ROOT / f"work/red-{args.tree}/release/node115-abci-reduction-probe")
    probes = {r: extract(upper, r) for r in ("root", "child")}
    probes["reduction"] = extract(red, "reduction")
    target = v.Image(ROOT / "artifacts/node/115/hl-node", target=True)
    report, bodies = compare(target, probes, v.Image(ROOT / f"work/writer-{args.tree}"))
    for path, content in [(HERE/"census.json", (json.dumps(report, indent=2)+"\n").encode()),
                          (HERE/"bodies.bin", bodies)]:
        if args.write:
            path.write_bytes(content)
        else:
            check(content == path.read_bytes(), path)
    print("PASS 38 displacement changes, eight shifted bounds, 1173 bit flips, CFI and LSDA")

    if args.register:
        from register_census_delta import register
        index = ROOT / "research/byte-windows.json"
        shard = ROOT / "research/byte-windows/fp-storage.json"
        check(str(shard.relative_to(ROOT)) in json.loads(index.read_bytes())["shards"], "shard")
        register(HERE)
        # The census registrar emits inline rows. Move just this delta to storage.
        doc = json.loads(index.read_bytes())
        rows = [w for w in doc["windows"] if w["id"].startswith(WINDOW_PREFIX)]
        check(len(rows) == 1 and all(w["component"] == "storage" for w in rows), "delta")
        doc["windows"] = [w for w in doc["windows"] if w not in rows]
        storage = json.loads(shard.read_bytes())
        storage["windows"].extend(rows)
        shard.write_text(json.dumps(storage, separators=(",", ":")) + "\n", encoding="utf-8")
        index.write_text(json.dumps(doc, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")

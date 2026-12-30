"""RE-009 #3910. Static placement of three storage root builders on Linux node #115."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
ITEMS = ROOT / "research/work-items"
OLD = ITEMS / "RE-009-i3910-storage-exchange-abci-hash-wave3"
sys.path.insert(0, str(ITEMS / "RE-009-i3910-a-root-release"))
import verify_root as lower
from byte_progress import load_registry
from byte_windows_io import replace_windows

v, check = lower.v, lower.check
N = 2491
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGETS = (0x269a1b0, 0x4e34320, 0x4e34ce0)
# Outside the compared functions. Addresses point to displacement fields.
WITNESSES = (
    (0x26a2810, 1134, 0x26a2a5e, 0x26a29d2, 0x26a2b50),
    (0x4e4a960, 783, 0x4e4ab1c, 0x4e4aa96, 0x4e4abf4),
)
LITERALS = {1852: 16, 1860: 16, 1880: 8, 1892: 8, 1971: 22, 2053: 27, 2215: 55}
ADAPTERS = {2136: 19, 2153: 120, 2178: 120, 2203: 120}
NAMES = {
    29: "Timespec3now", 1148: "_rjem_malloc", 1605: "compute_hashes",
    1659: "combine_hashes", 1762: "Timespec3now", 1815: "sub_timespec",
    1918: "current_wall_time", 2111: "FormattedTime", 2136: "Display",
    2153: "LimitedDisplay", 2178: "LimitedDisplay", 2203: "LimitedDisplay",
    2226: "log_formatted", 2260: "_rjem_sdallocx", 2310: "base_crate..Hasher",
    2382: "Once4call", 2403: "handle_error", 2435: "_rjem_sdallocx",
    2458: "base_crate..HashRes", 2473: "base_crate..Hasher",
    2481: "_Unwind_Resume", 2487: "panic_in_cleanup",
}


def ref(img, site):
    return v.rel32(img.read(".text", site, 4), site, 0)


def dispatcher(t, upper):
    # Locate launchers by FDE extent and sequence of method-table references.
    size = 4612 if upper else 4668
    start, = [a for a, f in t.frames.items() if f["end"] == a + size
              and all(ref(t, a + 15 + 24*i) == ref(t, a + 15) + 40*i for i in range(5))]
    body = t.read(".text", start, size)
    base = ref(t, start + 15)
    tables = []
    for i in range(45):
        addr = base + 40*i
        sites = [j for j in range(3, 1650) if body[j-3:j-1] in (b"\x48\x8d", b"\x4c\x8d")
                 and body[j-1] & 0xc7 == 5 and v.rel32(body, start, j) == addr]
        site, = sites
        layout = struct.unpack("<QQ", t.read(".data.rel.ro", addr+8, 16))
        drop, visit, create = t.got.get(addr), t.got[addr+24], t.got[addr+32]
        check(visit in t.frames and create in t.frames, "method FDE")
        tables.append([start+site, addr, *layout, drop, visit, create])
    check([len({row[k] for row in tables} - {None}) for k in (4, 5, 6)] == [28, 44, 36],
          "table aliases")
    return dict(start=start, size=size, tables=tables)


def bindings(t, windows, upper):
    a, size, fmt, stamp, once = WITNESSES[upper]
    check(t.frames[a]["end"] == a+size, "witness FDE")
    sites = {29: 0x26a2838, 1762: 0x26a290d, 1815: 0x26a293c,
             1852: 0x26a2961, 1860: 0x26a2969, 1880: 0x26a297d, 1892: 0x26a2989,
             1918: 0x26a29a3, 1971: stamp, 2021: stamp+50,
             2111: fmt, 2136: fmt+25, 2153: fmt+42, 2178: fmt+67, 2203: fmt+92,
             2215: fmt+104, 2226: fmt+115, 2260: 0x26a2af0, 2335: once,
             2352: once+17, 2359: once+24, 2366: once+31, 2382: once+47,
             2435: 0x26a2ba8, 2481: 0x26a2c74, 2487: 0x26a2c7a}
    b = {k: ref(t, x) for k, x in sites.items()}
    check(b[2021] == b[2352] == b[2335]+24, "LazyLock state")
    check(b[29] == b[1762] and b[2260] == b[2435], "shared clock and deallocator")
    b[2037] = b[2335]+8
    b[2053] = b[1971]+22
    check(t.read(".rodata", b[2053], 27) == b"computed exchange abci hash", "message")
    check(t.read(".rodata", ref(t, stamp+82), 21) == b"serialized abci state", "sibling")
    got = t.sections[".got"]
    for off, dest in [(1148, 0x6355830), (1659, 0x141a250), (2403, 0x141e264)]:
        b[off], = [x for x, y in t.got.items() if y == dest and
                   got["address"] <= x < got["address"]+got["size"]]
    check(ref(t, 0x141a3f3) == ref(t, 0x141a597) == b[1659], "recursive reduction")
    dispatch = dispatcher(t, upper)
    b[1605] = dispatch["start"]
    b[2310] = b[2473] = 0x4e51090 if upper else 0x26b16d0
    b[2458] = 0x4e51aa0 if upper else 0x26b34f0
    for off, n in [(2310, 300), (2458, 209)]:
        w = windows[b[off]]
        check(w["end"] == t.frames[b[off]]["end"] == b[off]+n and
              w["target_body_sha256"] == v.sha(t.read(".text", b[off], n)), "cleanup FDE")
    if not upper:
        row = json.loads((lower.HERE / "records.json").read_bytes())["records"][0]
        raw = bytes.fromhex((lower.HERE / "rebuilt.hex").read_text(encoding="utf-8"))[:300]
        lower.verify_row(t, row, raw, t.read(".text", b[2310], 300))
    return b, dict(sites=sites, dispatch=dispatch)


def adapter(src, va, t, start, size):
    check(src.frames[va]["end"] == va+size and t.frames[start]["end"] == start+size,
          "formatter FDE")
    raw, target = src.read(".text", va, size), t.read(".text", start, size)
    rels = [[p-va, info & 0xffffffff, add] for p, info, add in src.relas(".rela.text")
            if va <= p < va+size]
    check([r[0] for r in rels] == ([15] if size == 19 else [26, 38, 45, 61, 103]),
          "formatter relocations")
    mask = {x for off, _, _ in rels for x in range(off, off+4)}
    diff = [i for i in range(size) if raw[i] != target[i]]
    check(set(diff) <= mask, "adapter byte mismatch")
    return dict(raw=raw.hex(), target_sha256=v.sha(target), relocs=rels, diff=diff)


def static_data(img, label, table, loc):
    check(img.read(".data", label+24, 4) == struct.pack("<I", 3), "Once state")
    check(img.read(".data.rel.ro", table, 24) == struct.pack("<QQQ", 0, 8, 8), "Once vtable")
    methods = [img.got[x] for x in (label, table+24, table+32)]
    check(all(x in img.frames for x in methods), "Once methods")
    return dict(methods=methods, location=lower.literal(img, loc))


def symbols(src):
    result = {}
    for i in range(src.sections[".symtab"]["size"]//24):
        name, addr, size, kind = src.symbol(i)
        if kind == 2 and addr and name:
            if "18exchange_abci_hash" in name:
                check(size == N, "STT_FUNC extent")
            result[addr] = name
    return result


def place(raw, fields, start):
    out = bytearray(raw)
    for f in fields:
        offset = f["offset"]
        value = f["target"] + f["addend"] - f["bias"] - start - offset
        struct.pack_into("<i", out, offset, value)
    return bytes(out)


def compare(t, src, syms, b, record, offset):
    start = record["start"]
    displacement = 0x1330 if start == TARGETS[1] else 0x7c0
    va, = [a for a, name in syms.items() if "18exchange_abci_hash" in name
           and src.read(".text", a+41, 4) == struct.pack("<I", displacement)]
    raw = src.read(".text", va, N)
    unwind = lower.metadata(src, va, N)
    check(unwind == lower.metadata(t, start, N), "CFI or LSDA")
    check(t.frames[start]["cie"] == 0x103d604 and t.got[0x64efa28] == 0x5cad7b0, "CIE")
    fields, adapters, local = [], {}, {}
    for site, info, add in src.relas(".rela.text"):
        if not va <= site < va+N:
            continue
        off = site-va
        name, value, _, typ = src.symbol(info >> 32)
        kind = info & 0xffffffff
        addr = ref(src, site)
        local[off] = addr
        bias = add+4 if typ == 3 else 0
        check(add-bias == -4, "unexpected bias")
        if typ == 3:
            name = syms.get(addr, "section")
        dl = b[off]
        if kind == 9:
            check(src.got[addr] == value and t.got[dl] in t.frames, "GOT destination")
            dest = t.got[dl]
        elif off == 2481:
            dest = t.resolve(dl, name)
            check(dest == src.resolve(addr, name) == "_Unwind_Resume", "PLT")
        else:
            check(kind in (2, 4) and addr == value+bias, "direct symbol")
            dest = dl
        if off in NAMES:
            check(NAMES[off] in name, f"symbol {off} {name}")
        if off in LITERALS:
            n = LITERALS[off]
            check(src.read(".rodata", addr, n) == t.read(".rodata", dl, n), "literal")
        if off in ADAPTERS:
            adapters[off] = adapter(src, addr, t, dl, ADAPTERS[off])
        fields.append(dict(offset=off, kind=kind, symbol=name, addend=add, bias=bias,
                           local=addr, target=dl, resolved=dest))
    check([(f["offset"], f["kind"]) for f in fields] ==
          [(r["offset"], r["type"]) for r in record["relocations"]], "field census")
    check(len(fields) == len(b) == 35, "field count")
    check(local[2021] == local[2352] == local[2335]+24 and local[2037] == local[2335]+8,
          "label layout")
    source_once = static_data(src, local[2335], local[2359], local[2366])
    target_once = static_data(t, b[2335], b[2359], b[2366])
    check(source_once["location"] == target_once["location"], "Once location")
    placed = place(raw, fields, start)
    target = t.read(".text", start, N)
    diff = [i for i in range(N) if raw[i] != target[i]]
    positions = {i for f in fields for i in range(f["offset"], f["offset"]+4)}
    check(set(diff) <= positions and placed == target, "raw comparison")
    check(t.read(".text", start-1, N) != placed != t.read(".text", start+1, N), "boundaries")
    for f in fields:
        bad = [dict(x, target=x["target"]+1) if x is f else x for x in fields]
        check(place(raw, bad, start) != target, "wrong placement accepted")
    print(f"{start:#x}..{start+N:#x} {N-len(diff)} -> {N}/{N}, {len(fields)} fields,",
          f'FDE {t.frames[start]["fde"]:#x}, LSDA {t.frames[start]["lsda"]:#x}')
    return placed, dict(start=start, end=start+N, id=record["id"], offset=offset,
                        source_va=va, symbol=syms[va], raw=raw.hex(), diff=diff, fields=fields,
                        source_once=source_once, target_once=target_once, adapters=adapters,
                        frame=t.frames[start], unwind=unwind, placed_sha256=v.sha(placed))


def register(rows):
    index = ROOT / "research/byte-windows.json"
    pins = json.loads(index.read_bytes())["evidence_sha256"]
    paths = {}
    for name in ("comparison.json", "placed.bin"):
        paths[name] = str((HERE/name).relative_to(ROOT))
        pins[paths[name]] = v.sha((HERE/name).read_bytes())
    shard = json.loads((ROOT / "research/byte-windows/fp-storage.json").read_bytes())
    existing = {w["id"]: w for w in shard["windows"]}
    updates = {}
    for row in rows:
        w = existing[row["id"]]
        if w["evidence"] == paths["comparison.json"]:
            w = w["prior_candidate"]
        check(w["evidence"] == str((OLD/"records.json").relative_to(ROOT)) and
              w["target_body_sha256"] == row["placed_sha256"], "changed registry")
        candidate = dict(w, prior_candidate=w, evidence=paths["comparison.json"],
                         source=dict(path=paths["placed.bin"], encoding="binary", length=N,
                                     offset=row["offset"], body_sha256=row["placed_sha256"]),
                         boundary_basis="Complete #115 FDE, rustc 1.95.0 hash builder with 35 "
                                        "linker relocations placed and checked against sibling "
                                        "diagnostics, dispatch tables and cleanup FDEs")
        del candidate["relocations"]
        updates[w["id"]] = candidate
    replace_windows(ROOT, updates, pins)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("tree", choices=("a", "b"))
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    t = v.Image(ROOT/"artifacts/node/115/hl-node", target=True)
    check(v.sha(t.data) == SHA, "target digest")
    print("RE-009 #3910 Linux x86-64 node #115", SHA)
    src = v.Image(ROOT/f"work/hash-builder-{args.tree}/app")
    syms = symbols(src)
    windows = {w["start"]: w for w in load_registry(ROOT)["windows"] if w["target"] == "node115"}
    records = json.loads((OLD/"records.json").read_bytes())["records"]
    check(tuple(r["start"] for r in records) == TARGETS, "scope")
    pairs = [bindings(t, windows, upper) for upper in (False, True)]
    tables = [e["dispatch"]["tables"] for _, e in pairs]
    pairs_by_index = list(zip(*tables, strict=True))
    check(all(left[2:4] == right[2:4] for left, right in pairs_by_index), "vtable layout")
    changed = [[i for i, (left, right) in enumerate(pairs_by_index) if left[j] != right[j]]
               for j in (4, 5, 6)]
    check(changed[1] == changed[2] and len(changed[1]) == 18, "changed method pairs")
    check(changed[0] == [i for i, row in enumerate(tables[0]) if row[4]] ==
          [i for i, row in enumerate(tables[1]) if row[4]], "changed drop targets")
    output, rows = bytearray(), []
    for i, rec in enumerate(records):
        placed, row = compare(t, src, syms, pairs[i != 0][0], rec, len(output))
        output.extend(placed)
        rows.append(row)
    check(rows[0]["raw"] == rows[2]["raw"] != rows[1]["raw"], "two source layouts")
    check(len({row["placed_sha256"] for row in rows}) == 3, "distinct target extents")
    result = dict(target_sha256=SHA, changed_table_indices=changed,
                  witnesses=[e for _, e in pairs], records=rows)
    for name, blob in [("comparison.json", (json.dumps(result, indent=2)+"\n").encode()),
                       ("placed.bin", bytes(output))]:
        if args.write:
            (HERE/name).write_bytes(blob)
        check((HERE/name).read_bytes() == blob, name)
    if args.register:
        register(rows)
    print("PASS 105 bad bindings, six shifted boundaries, CFI and LSDA, two sets of 45 tables")


if __name__ == "__main__":
    main()

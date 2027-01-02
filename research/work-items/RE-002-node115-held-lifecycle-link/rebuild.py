"""Rebuild and link the key-taking lookup, snapshots and TLS cleanup with no masked fields."""
from collections import defaultdict
import argparse
import json
from pathlib import Path
import runpy
import struct
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ORIGINAL = HERE.with_name("RE-001-node115-held-lifecycle")
IDENTITY = HERE.with_name("RE-001-node115-held-identity")
ALLOC = HERE.with_name("RE-002-node115-alloc-vector-link")
parent = runpy.run_path(str(ORIGINAL / "rebuild.py"))
prev = parent["PREV"]
require, sha, read = (parent[k] for k in ("require", "sha", "read_va"))


def pc(raw, off, place):
    return place + off + 4 + struct.unpack_from("<i", raw, off)[0]


def helpers(image, std, frames, links):
    """Resolve registrar callees by the source graph. Never read a registrar displacement."""
    by_length = defaultdict(list)
    for va, end in frames.items():
        by_length[end - va].append(va)
    text, = [s for s in prev["sections"](image) if s["name"] == ".text"]
    delta = text["offset"] - text["address"]

    def matches(sym):
        raw = std.symbol_bytes(sym)
        mask = {p for off, kind, add, ref in std.rels(sym[2]) for p in range(off, off + 4)}
        return [va for va in by_length[len(raw)]
                if all(c == image[delta + va + i] for i, c in enumerate(raw) if i not in mask)]

    def child(sym):
        (off, k, a, dest), = std.rels(sym[2])
        require((k, a, dest[1]) == (4, -4, 2), "single helper call")
        candidates = matches(dest)
        result, = [va for va in matches(sym) if pc(image, va + delta + off, -delta) in candidates]
        return result

    reg = std.function("destructors10linux_like8register")
    callees = [sym for _, _, _, sym in std.rels(reg[2]) if sym[1] == 2]
    enable, grow, stderr, drop, abort = callees
    key, = matches(enable)
    reserve, = matches(grow)
    # The two write_fmt copies have different Adapter vtables. Two of the
    # Stderr-specific vtable methods each have a unique complete FDE match.
    off, k, a, vt = std.rels(stderr[2])[0]
    require((k, a) == (2, -4), "vtable PC32")
    methods = {}
    for at, typ, add, ref in std.rels(vt[2]):
        if at in (24, 32):
            require(typ == 1 and add == 0, "vtable function pointer")
            fn, = [s for s in std.syms if s[1] == 2 and s[2] == ref[2]]
            methods[at], = matches(fn)
    require(len(methods) == 2, "two Adapter bindings")
    writes = {va: pc(image, va + delta + off, -delta) for va in matches(stderr)}
    require(len(writes) == 2, "write_fmt copies")
    writer, = [va for va, table in writes.items() if all(links.get(table+i) == fn for i, fn in methods.items())]
    return dict(enable=key, grow=reserve, stderr=writer, drop=child(drop), abort=child(abort)), dict(
        adapter_functions=methods, writer_candidates=writes)


def anchors(image, std, frames):
    secs = {s["name"]: s for s in prev["sections"](image)}
    links = prev["relative_relocations"](image)
    imports = parent["dynamic_symbols"](image)
    ph, = struct.unpack_from("<Q", image, 32)
    size, count = struct.unpack_from("<HH", image, 54)
    tls, = (p for i in range(count)
            if (p := struct.unpack_from("<IIQQQQQQ", image, ph+i*size))[0] == 7)
    # First aligned list after the independently checked 40-byte Held template.
    require(tls[7] == 16 and tls[6] == 0x1180, "PT_TLS")
    require(read(image, tls[3], 40) == struct.pack("<5Q", 0, 0, 8, 0, 0), "held object")
    pos = (40 + tls[7] - 1) & -tls[7]
    require(read(image, tls[3]+pos, 32) == struct.pack("<4Q", 0, 0, 8, 0), "fallback object")

    direct, witnesses = helpers(image, std, frames, links)
    fixed = json.loads((ALLOC / "linked-comparison.json").read_bytes())
    require(fixed["target_sha256"] == sha(image), "allocator image")
    bindings = dict(tls=pos-tls[6], **direct)
    for role, name in (("malloc", "_rjem_malloc"), ("dealloc", "_rjem_sdallocx"),
                       ("memcpy", "memcpy"), ("unwind", "_Unwind_Resume")):
        bindings[role] = fixed["fixed_bindings"][name]
    for role, name in (("bcmp", "bcmp"), ("atexit", "__cxa_thread_atexit_impl")):
        bindings[role], = [s for s, n in imports.items() if n == name]
    require(imports[bindings["memcpy"]] == "memcpy", "memcpy slot")
    for role, name in (("malloc", "_rjem_malloc"), ("dealloc", "_rjem_sdallocx")):
        require(links[bindings[role]] == fixed["allocator_helpers"][name], name)
    j = read(image, bindings["unwind"], 6)
    require(j[:2] == b"\xff\x25" and imports[pc(j, 2, bindings["unwind"])] == "_Unwind_Resume", "unwind PLT")
    dso, = [s for s, v in links.items() if s == v]
    bindings["dso"], = [s for s, v in links.items() if v == dso and s != v]
    sysroot = json.loads((HERE.with_name("RE-002-node115-std-census") / "census.json").read_bytes())
    cap, = [r for r in sysroot["records"] if r["symbol"].endswith("12handle_error")]
    require(sha(read(image, cap["start"], cap["end"]-cap["start"])) == cap["target_body_sha256"], "capacity")
    dests = {k: direct[k] for k in ("abort", "grow")}
    dests["capacity"] = cap["start"]
    for role, _, _, va, _ in prev["FUNCTIONS"]:
        if role in ("access_panic", "borrow_panic"):
            dests[role.split("_")[0]] = va
    got = secs[".got"]
    for role, target in dests.items():
        bindings[role], = [s for s, v in links.items() if v == target and
                           got["address"] <= s < got["address"] + got["size"]]
    ro = secs[".rodata"]
    pool = image[ro["offset"]:ro["offset"] + ro["size"]]
    for key, literal in (("label", b"AccessError"), ("fatal",
                          b"fatal runtime error: the System allocator may not use TLS with destructors, aborting\n")):
        require(pool.count(literal) == 1, key)
        bindings[key] = ro["address"] + pool.index(literal)
    return bindings, witnesses


def locations(image):
    links = prev["relative_relocations"](image)
    result = {}
    # A 1,501-byte key callback immediately follows each snapshot at the next
    # 16-byte boundary. Its borrow site is the fourth location of the group.
    for va, site in ((0x15d3300, 0x15d3914), (0x476a290, 0x476a8a4)):
        load = read(image, site, 7)
        require(load[:3] == b"\x48\x8d\x3d", "callback location")
        at = pc(load, 3, site) - 3*24
        for i, (line, col) in enumerate(((115, 74), (73, 43), (108, 43), (98, 27), (101, 70))):
            desc = at + i*24
            require(read(image, links[desc], 19) == b"base/src/lock_id.rs" and
                    read(image, desc+8, 16) == struct.pack("<QII", 19, line, col), "location run")
        path = prev["STD_PATH"].encode()
        candidates = [s for s, p in links.items() if at-1024 <= s < at and read(image, p, len(path)) == path
                      and read(image, s+8, 16) == struct.pack("<QII", len(path), 479, 25)]
        access, = candidates
        result[va] = dict(snapshot_loc=at, access_loc=access)
    # Only the first group also carries the borrow location for the key lookup.
    loc = result[0x15d3300]["snapshot_loc"] + 5*24
    require(read(image, links[loc], 19) == b"base/src/lock_id.rs" and
            read(image, loc+8, 16) == struct.pack("<QII", 19, 52, 49), "lookup location")
    result[0x15d3ff0] = dict(base_loc=loc, std_loc=result[0x15d3300]["access_loc"])
    return result


def replay(work):
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha(image) == prev["DIGEST"], "input")
    parent["run"](work)
    for name in ("bodies.bin", "comparison.json"):
        require((work / name).read_bytes() == (ORIGINAL / name).read_bytes(), "ThinLTO output " + name)
    source = (work / "bodies.bin").read_bytes()
    summary = json.loads((work / "comparison.json").read_bytes())
    std = parent["Object"](next(sorted((work / "thin").glob("jem_held.std-*.rcgu.o"))).read_bytes())
    frames = {r["start"]: r["end"] for r in prev["fde_extents"](image)[1] if r["section"] == ".text"}
    fixed, witnesses = anchors(image, std, frames)
    locs = locations(image)
    rows = summary["windows"]
    lookup = json.loads((IDENTITY / "comparison.json").read_bytes())["windows"][1]
    require(all(r["source"] == lookup["source_sha256"] for r in summary["lookup_aliases"]), "lookup aliases")
    rows.append(lookup)
    records, archive = [], bytearray()
    for row in rows:
        va, end = row["start"], row["end"]
        stem = "identity" if va == 0x15d3ff0 else "lifecycle"
        obj = (IDENTITY / "bodies.bin").read_bytes() if stem == "identity" else source
        begin = row["source_offset"]
        raw = obj[begin:begin+end-va]
        require(sha(raw) == row["source_sha256"] and frames[va] == end, "unplaced bytes")
        fields = []
        for r, binding in zip(row["relocations"], row["bindings"], strict=True):
            role, off, k = binding["role"], r["offset"], r["kind"]
            addr = (fixed | locs.get(va, {}))[role]
            require(k in (2, 4, 9, 23) and raw[off:off+4] == bytes(4), "source relocation")
            require((k == 23) == (role == "tls"), "TLS field")
            value = addr + r["addend"] - (0 if k == 23 else va + off)
            fields.append(dict(**r, role=role, address=addr, value=value))
        placed = bytearray(raw)
        for f in fields:
            struct.pack_into("<i", placed, f["offset"], f["value"])
        target = read(image, va, end-va)
        require(placed == target, "linked " + row["role"])
        controls = []
        for f in fields:
            wrong = placed.copy()
            struct.pack_into("<i", wrong, f["offset"], f["value"] + 8)
            controls.append(sum(x != y for x, y in zip(wrong, target, strict=True)))
        require(all(controls), "wrong binding")
        records.append(dict(id=f"node115-held-{stem}-{va:x}", symbol=row["symbol"], start=va, end=end,
                            offset=len(archive), sha256=sha(placed), unlinked_sha256=sha(raw),
                            before_raw_equal_bytes=sum(x == y for x, y in zip(raw, target, strict=True)),
                            fields=fields, shifted_mismatches=controls))
        archive.extend(placed)
    report = dict(target_sha256=sha(image), anchors=fixed, witnesses=witnesses, locations=locs, records=records)
    return {"linked-code.bin": bytes(archive), "linked-comparison.json": (json.dumps(report, indent=2)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-dir", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        data = replay((args.build_dir or Path(tmp)).resolve())
    for name, raw in data.items():
        if args.output:
            args.output.mkdir(parents=True, exist_ok=True)
            (args.output / name).write_bytes(raw)
        else:
            require(raw == (HERE / name).read_bytes(), "changed " + name)
        print(sha(raw), name)

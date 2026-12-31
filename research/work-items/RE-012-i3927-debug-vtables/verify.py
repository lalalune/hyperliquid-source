"""RE-012 #3927. Follow Debug vtables from Rust object operands through Linux node #115."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp
from unwind_compare_115 import SHA256, load_target, require

PARENT = HERE.parent / "RE-005-node115-transport-runtime-logic-byte-matches"
HEX = HERE.parent / "RE-009-node115-storage-abci-jemalloc-thinlto-byte-matches/verify.py"
ALLOC = HERE.parent / "RE-012-i3927-node-runtime-dec24-wave10/harness/src/jem_shim.rs"
CHAIN = HERE.parent / "RE-015-node115-chain-debug-564d360"
SHARD = ROOT / "research/data-windows/fp-node-runtime-debug-vtables.json"
EXTRACT = runpy.run_path(str(HERE.parent / "RE-007-alt-serde-visitor-links/extract.py"))

# Parent FDE -> compiler PC32 field -> table, method, optional drop and Rust layout.
# Addresses are placement claims, checked against the PC32 and RELATIVE fields separately.
CASES = {
    0x564A710: {
        139: (0x64AB190, 0x53D55C0, 0, "&AbciDigest"),
        157: (0x64AB170, 0x56599B0, 0, "AbciDigest"),
        772: (0x64AB150, 0x57D1030, 0, "&L1Hash"),
        790: (0x64AB130, 0x564B200, 0, "L1Hash"),
        1233: (0x64AB1B0, 0x543C630, 0x5631720, "String"),
    },
    0x5A8A880: {
        139: (0x64B9408, 0x53D55C0, 0, "&AbciDigest"),
        157: (0x64B93E8, 0x5AAA250, 0, "AbciDigest"),
        772: (0x64B8418, 0x57D1030, 0, "&L1Hash"),
        790: (0x64B93C8, 0x5A8AED0, 0, "L1Hash"),
    },
    0x5656A20: {94: (0x64AB570, 0x564D360, 0, "Chain")},
}


def digest(data):
    return sha256(data).hexdigest()


def build(folder):
    # Preserve both parent layouts, replacing the two opaque H256 wrapper
    # names with those independently established by the ABCI formatter work.
    base = runpy.run_path(str(PARENT / "verify.py"))
    dep = base["DEP_TYPES_RS"]
    raw = HEX.read_text()
    inner = raw[raw.index("pub struct HexInner"):raw.index("pub struct L1Hash(pub HexInner);")]
    dep = dep.replace("#[derive(Debug)]\npub struct H256A(pub [u8; 32]);",
                      inner + "pub struct L1Hash(pub HexInner);")
    dep = dep.replace("H256B", "AbciDigest")
    main = base["NODE_RUNTIME_MAIN_RS"].replace("H256A", "L1Hash").replace("H256B", "AbciDigest")
    main += "\n#[global_allocator]\nstatic ALLOCATOR: jem_shim::Jemalloc = jem_shim::Jemalloc;\n"
    flags = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes"]
    sources = {"bincode_fork": base["BINCODE_FORK_LIB_RS"], "dep_types": dep, "jem_shim": ALLOC.read_text()}
    libs = []
    for name, src in sources.items():
        (folder / (name + ".rs")).write_text(src)
        subprocess.run(flags + ["--crate-type=rlib", "-Cembed-bitcode=yes", name + ".rs"], cwd=folder, check=True)
        libs += ["--extern", f"{name}=lib{name}.rlib"]
    (folder / "main.rs").write_text(main)
    # The shim declares the allocator ABI only. This link retains the
    # post-ThinLTO objects. Never execute the temporary linker output.
    subprocess.run(flags + ["--crate-name=transport_runtime", "--crate-type=bin", "-Clto=thin",
                            "-Ccodegen-units=16", "-Csave-temps", *libs,
                            "-Clink-arg=-Wl,--unresolved-symbols=ignore-all", "main.rs"], cwd=folder, check=True)
    return {name: digest(text.encode()) for name, text in dict(sources, main=main).items()}


def fields(relocs):
    return [dict(offset=o, kind=k, addend=a) for o, k, _, a in relocs]


def displacement(code, start, field):
    return start + field + 4 + struct.unpack_from("<i", code, field)[0]


def section_at(obj, symbol, addend):
    _, _, idx, value, _ = obj["symbols"][symbol]
    require(idx > 0, "undefined data symbol")
    return idx, value + addend


def chain_names(obj, rows):
    # LLVM made relative i32 cells in this object, whereas #115 uses
    # relocated absolute pointers. Verify both string tables, in tag order.
    (_, k, sy, add), (_, k2, sy2, add2) = rows
    require(k == k2 == 2, "Chain references")
    ix, off = section_at(obj, sy, add+4)
    sizes = struct.unpack_from("<4Q", obj["data"][ix], off)
    ix, off = section_at(obj, sy2, add2+4)
    require(off == 0 and len(obj["data"][ix]) == 16, "Chain switch extent")
    labels = []
    for i, (loc, kind, ref, a) in enumerate(obj["relocations"][ix]):
        require((loc, kind) == (i*4, 2), "Chain entry")
        sec, at = section_at(obj, ref, a-loc)
        labels.append(obj["data"][sec][at:at+sizes[i]].decode())
    return labels


def method(image, func, dest, role):
    name, path, _, _, body, relocs = func
    require(image.fdes[dest]["end"] == dest + len(body), "method FDE")
    code = image.body(dest, len(body))
    rows = fields(relocs)
    result = bp.compare(body, code, rows)
    record = dict(symbol=name, compiled=digest(body), target=digest(code), size=len(body), comparison=result)
    obj = EXTRACT["parse"](path)
    if role == "Chain":
        names = chain_names(obj, relocs)
        evidence = json.loads((CHAIN / "records.json").read_bytes())
        require(names == evidence["node_tables"]["names"], "chain tag order")
        probe = (CHAIN / "ours.bin").read_bytes()
        checker = runpy.run_path(str(CHAIN / "verify.py"))
        fresh = checker["compute"](evidence["ours_symbol"], probe, evidence["relocations"], {"names": names})
        require(fresh == evidence and fresh["node_sha256"] == digest(code), "chain formatter")
        record["alternate"] = dict(source=str(CHAIN.name), names=names, compiled=digest(probe),
                                   comparison=bp.compare(probe, code, evidence["relocations"]))
        return record
    require(result["relocation_qualified"], f"method bytes {dest:#x}")
    for row, (at, kind, sym, add) in zip(rows, relocs, strict=True):
        target = displacement(code, dest, at)
        row["destination"] = target
        row["symbol"] = obj["symbols"][sym][0]
        if kind == 9:
            row["resolved"] = int(image.slots[target], 16)
            require(row["resolved"] in image.fdes, "GOT method target")
        if kind == 4:
            require(target in image.fdes, "direct method target")
    if role in ("AbciDigest", "&AbciDigest", "L1Hash", "&L1Hash"):
        expected = role.lstrip("&").encode()
        at, kind, sym, add = relocs[0]
        idx, offset = section_at(obj, sym, add+4)
        require(kind == 2 and obj["data"][idx][offset:offset+len(expected)] == expected, "compiler label")
        pos = image._offset(".rodata", rows[0]["destination"])
        require(image.data[pos:pos+len(expected)] == expected, "target label")
        if role != "&L1Hash":
            require([r["destination"] for r in rows if r["kind"] == 4] == [0x57D1260]*2, "inner calls")
    if role in ("String", "drop String"):
        row, = rows
        require(row["resolved"] == (0x635DE30 if role == "drop String" else 0x1689750), "string callee")
    record["fields"] = rows
    return record


def collect(image, folder):
    funcs = []
    for path in sorted(folder.glob("transport_runtime.*.rcgu.o")):
        for name, entry in EXTRACT["functions"](str(path)).items():
            funcs.append((name, str(path), *entry))
    evidence = json.loads((PARENT / "records.json").read_bytes())
    require(evidence["binary_sha256"] == SHA256, "parent target")
    parents = {w["start"]: w for w in evidence["windows"]}
    tables, methods, callers = [], {}, {}
    for start, cases in CASES.items():
        w = parents[start]
        matches = [f for f in funcs if len(f[4]) == w["size"] and digest(f[4]) == w["body_sha256"]]
        parent, = matches
        sym, path, _, _, body, rels = parent
        obj = EXTRACT["parse"](path)
        require(image.fdes[start]["end"] == start + len(body), "parent FDE")
        target = image.body(start, len(body))
        comp = bp.compare(body, target, fields(rels))
        require(comp["relocation_qualified"] and digest(target) == w["target_body_sha256"], "parent code")
        callers[hex(start)] = dict(symbol=sym, compiled=digest(body), target=digest(target), comparison=comp)
        for field, (table, fmt, drop, role) in cases.items():
            _, k, s, a = next(r for r in rels if r[0] == field)
            require(k == 2 and displacement(target, start, field) == table, "parent PC32")
            idx, offset = section_at(obj, s, a+4)
            raw = obj["data"][idx]
            require(offset == 0 and len(raw) == 32 and obj["names"][idx].startswith(".data.rel.ro"),
                    "vtable extent")
            expected = {24: fmt}
            if drop:
                expected[0] = drop
            slots = []
            for pos, kind, sy, add in obj["relocations"][idx]:
                require(kind == 1 and pos in expected, "unexpected table field")
                dest = expected.pop(pos)
                name, _, sec, value, _ = obj["symbols"][sy]
                if name:
                    require(add == 0, "function symbol addend")
                    method_fn, = [f for f in funcs if f[0] == name]
                else:
                    method_fn, = [f for f in funcs if f[1:4] == (path, sec, value+add)]
                proof = method(image, method_fn, dest, role if pos else "drop String")
                require(methods.setdefault(hex(dest), proof) == proof, "inconsistent method")
                slots.append(dict(offset=pos, width=8, kind=8, addend=dest))
            require(not expected, "missing method")
            tables.append(dict(address=table, parent=start, field=field, role=role, body=raw.hex(), relocations=slots))
    return sorted(tables, key=lambda t: t["address"]), callers, methods


def dynamic(image):
    section = image.secs[".rela.dyn"]
    data = image.data[section["offset"]:section["offset"]+section["size"]]
    return {at: (info & 0xffffffff, add) for at, info, add in struct.iter_unpack("<QQq", data)}


def compare_tables(image, tables):
    dyn = dynamic(image)
    data, windows = bytearray(), []
    last = 0
    for i, row in enumerate(tables):
        address = row["address"]
        require(address >= last and address % 8 == 0, "alignment or overlap")
        last = address + 32
        pos = image._offset(".data.rel.ro", address)
        image._offset(".data.rel.ro", last-1)
        target = image.data[pos:pos+32]
        source = bytes.fromhex(row["body"])
        comp = bp.compare_data(source, target, row["relocations"], dyn, address)
        require(comp["raw_equal"] and comp["relocation_qualified"], "vtable data")
        row.update(comparison=comp, offset=len(data))
        windows.append(dict(
            id=f"node115-runtime-debug-vtable-{address:x}", component="node-runtime", target="node115",
            label=f"{row['role']} Debug vtable at {address:#x}", section=".data.rel.ro",
            address=address, size=32, target_body_sha256=digest(target),
            source=dict(path=str((HERE/"vtables.bin").relative_to(ROOT)), encoding="binary",
                        offset=len(data), length=32, body_sha256=digest(source)),
            source_kind="Rust 1.95.0 ThinLTO Debug trait object table with #115 loader addends",
            boundary_basis="Complete 32-byte Rust object section, PC32 caller and all dynamic pointer slots",
            evidence=str((HERE/"records.json").relative_to(ROOT)),
            relocations=dict(path=str((HERE/"records.json").relative_to(ROOT)), pointer=["tables", i, "relocations"])))
        data.extend(source)
    return bytes(data), dict(schema_version=1, windows=[], data_windows=windows)


def controls(tables, dyn):
    counts = {"byte": 0, "moved": 0, "omitted": 0, "substituted": 0}
    for table in tables:
        addr = table["address"]
        body = bytes.fromhex(table["body"])
        fields = table["relocations"]
        for index in range(len(body)):
            changed = bytearray(body)
            changed[index] ^= 1
            try:
                same = bp.compare_data(changed, body, fields, dyn, addr)["raw_equal"]
            except ValueError:
                same = False
            require(not same, "changed data accepted")
            counts["byte"] += 1
        for i, slot in enumerate(fields):
            other = next(t["relocations"][-1]["addend"] for t in tables
                         if t["relocations"][-1]["addend"] != slot["addend"])
            for case, replacement in (("omitted", []), ("moved", [dict(slot, offset=slot["offset"]+1)]),
                                      ("substituted", [dict(slot, addend=other)])):
                try:
                    bp.compare_data(body, body, fields[:i]+replacement+fields[i+1:], dyn, addr)
                except ValueError:
                    counts[case] += 1
                else:
                    raise ValueError("accepted " + case)
    return counts


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = load_target()
    with tempfile.TemporaryDirectory() as d:
        sources = build(Path(d))
        tables, parents, methods = collect(image, Path(d))
    blob, shard = compare_tables(image, tables)
    rejected = controls(tables, dynamic(image))
    doc = dict(target_sha256=SHA256, sources=sources, parents=parents, methods=methods,
               tables=tables, controls=rejected)
    for path, data in [(HERE/"records.json", doc), (HERE/"vtables.bin", blob), (SHARD, shard)]:
        raw = data if isinstance(data, bytes) else (json.dumps(data, indent=2, sort_keys=True)+"\n").encode()
        if args.write:
            path.write_bytes(raw)
        require(path.read_bytes() == raw, path.name)
    print("RE-012 #3927 offline Linux x86-64 #115", SHA256)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    for r in tables:
        print(hex(r["parent"]), r["field"], hex(r["address"]), r["role"],
              [(slot["offset"], hex(slot["addend"])) for slot in r["relocations"]])
    for addr, m in methods.items():
        c = m["comparison"]
        print(addr, m["size"], "raw", c["raw_equal_bytes"], "outside fields",
              c["equal_non_relocation_bytes"], "/", c["non_relocation_bytes"])
        if "alternate" in m:
            print("Separate chain comparison", m["alternate"]["comparison"], m["alternate"]["names"])
    print(len(tables), "tables", len(blob), "raw-equal bytes", digest(blob))
    print("Controls rejected", rejected)


if __name__ == "__main__":
    main()

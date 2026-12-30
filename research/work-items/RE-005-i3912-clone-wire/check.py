"""Compare unplaced rustc objects and replay the recorded Linux x86-64 #115 evidence."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import runpy
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, require
import unwind_compare_115 as unwind

operands = runpy.run_path(str(HERE.parent / "RE-009-node115-abci-checkpoint-execution/verify.py"))["operands"]
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HIP, STAR, EXTEND = 0x5B58140, 0x5954ED0, 0x3D98140
CLONE, DROP, ORDER = 0x5B3EA20, 0x59520E0, 0x37B97A0
# Caller and nested order clones are contextual. Three new windows only.
MODELS = {
    HIP: ("Hip3DeployAction$u20$as$u20$core..clone..Clone$GT$5clone", 6219),
    STAR: ("..hip3_deploy..Hip3StarOperation$GT$", 277),
    EXTEND: ("alloc3vec16Vec$LT$T$C$A$GT$16extend_desugared", 901),
    CLONE: ("node115_action_traits..Action$u20$as$u20$core..clone..Clone$GT$5clone", 4898),
    DROP: ("node115_alt_trading_action_deserialize..Action$GT$", 4241),
    ORDER: ("probe7message", 1021),
}
TABLES = {
    HIP: [(0x93DEF8, 18), (0x93DF40, 7)], STAR: [(0x937970, 6)],
    CLONE: [(0x93DCDC, 92)], DROP: [(0x93756C, 90), (0x9376D4, 17), (0x937718, 11)],
    ORDER: [(0x79C32C, 4)],
}
PARENTS = {CLONE: (0x1250, HIP), DROP: (0xB97, STAR), ORDER: (0x325, EXTEND)}
LABELS = {
    HIP: "Clone for Hip3DeployAction, including Star proxy dispatch",
    STAR: "Drop glue for Hip3StarOperation inside Action",
    EXTEND: "alloc::vec::Vec<u8>::extend_desugared from the flattened Order row iterator",
}
# Locations resolved from the captured dynamic relocation table, associated with
# compiler symbols. The local relative targets do not carry their original names.
SLOTS = {
    0x64DF480: ("_rjem_malloc", 0x6355830),
    0x64DF498: ("raw_vec12handle_error", 0x141E264),
    0x64DF4A0: ("_rjem_sdallocx", 0x635DE30),
    0x64DF4C0: ("panicking16panic_in_cleanup", 0x1680CAB),
    0x64DF508: ("memcpy", "memcpy"),
    0x64DF710: ("5Clone5clone", 0x141E750),
    0x64DF830: ("option13unwrap_failed", 0x1680C10),
}
UNWIND, LOCATION = 0x63F0A50, 0x64A3EB8
UNMATCHED = {0x5842570: (1210, 1353), 0x58310C0: (921, 1064),
             0x5831460: (1162, 1291), 0x3BE5030: (776, 783)}
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
CS.detail = True


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(t, section, address, size):
    offset = t._offset(section, address)
    t._offset(section, address + size - 1)
    return t.data[offset:offset + size]


def target():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha(data) == SHA, "different node")
    t = unwind.Image(data, unwind.TARGET_NAMES)
    names = [name for name, *_ in t._symtab(".dynsym", ".dynstr")]
    t.bindings = {}
    for section in (".rela.dyn", ".rela.plt"):
        s = t.secs[section]
        for at, info, val in struct.iter_unpack("<QQq", read(t, section, s["address"], s["size"])):
            if at in SLOTS or at in (LOCATION, 0x64EE178):
                require(at not in t.bindings, "duplicate dynamic binding")
                if info == 8:
                    t.bindings[at] = val
                else:
                    require((info & 0xFFFFFFFF) == (7 if section == ".rela.plt" else 6)
                            and val == 0, "unexpected dynamic relocation")
                    t.bindings[at] = names[info >> 32]
    for slot, (_, value) in SLOTS.items():
        require(t.bindings[slot] == value, hex(slot))
    plt = read(t, ".plt", UNWIND, 6)
    require(plt[:2] == b"\xff\x25" and UNWIND + 6 + struct.unpack_from("<i", plt, 2)[0] == 0x64EE178
            and t.bindings[0x64EE178] == "_Unwind_Resume", "unwind thunk")
    return t


def text(t, start):
    return t.body(start, t.fdes[start]["end"] - start)


def decoded(start, data):
    insns = list(CS.disasm(data, start))
    require(sum(i.size for i in insns) == len(data), f"partial decode at {start:#x}")
    return operands(insns, start, start + len(data)), {i.address for i in insns}


def canonical(name):
    # Compiler crate disambiguators depend on the absolute Cargo work directory.
    # Only for comparing rebuild labels. Do not transform any object bytes.
    name = re.sub(r"(\.llvm\.\d+|17h[0-9a-f]{16}E)(?=\.llvm\.|$)", "", name)
    return re.sub(r"^anon\.[0-9a-f]{32}\.", "anon.", name)


def fields(obj, sec):
    return [dict(offset=off, width=4, kind=kind, addend=add, symbol=obj.symbol(sym))
            for off, (kind, sym, add) in sorted(obj.relocations(sec).items())]


def build_objects(directory):
    result = []
    for pattern in ("build/release/deps/wave7*wave7_action_traits.*.rcgu.o",
                    "drop/alt_action_harness.*rcgu.o", "order/probe.probe.*.rcgu.o"):
        paths = sorted(directory.glob(pattern))
        require(bool(paths), pattern)
        for path in paths:
            result.append(unwind.Object(path.read_bytes()))
    return result


def functions(objects):
    for obj in objects:
        for names, sec, off, size in obj.functions():
            for name in names:
                yield name, obj, sec, off, size


def whole(fn):
    name, obj, sec, off, size = fn
    code = obj.section(sec)
    require(off == 0 and len(code) == size, f"partial source {name}")
    return code, fields(obj, sec)


def cfi(t, start, fn):
    _, obj, sec, off, _ = fn
    a, b = obj.frame(sec, off), t.frame(start)
    require(bool(a and b), "missing unwind data")
    diff = unwind.differences(a, b)
    require(not diff or (diff == ["cfa"] and unwind.trimmed(a["cfa"]) == unwind.trimmed(b["cfa"])),
            f"CFI {start:#x}: {diff}")
    return dict(source_cfa=a["cfa"].hex(), target_cfa=b["cfa"].hex(), cie=a["cie"].hex(),
                lsda=(a["lsda"] or b"").hex(), types=a["types"], personality=a["personality"])


def switches(t, start, fn, rows):
    """Resolve every table entry from the object's section relocations, including split tables."""
    _, obj, code, _, _ = fn
    specs = TABLES.get(start, [])
    refs = [row for row in rows if row["kind"] == 2 and row["target"] != LOCATION]
    require(len(specs) == len(refs), hex(start))
    result = []
    cursor = 0
    for (base, count), row in zip(specs, refs):
        _, sym, add = obj.relocations(code)[row["offset"]]
        _, _, rodata, value, _ = obj.syms[sym]
        require(base == row["target"] and value + add + 4 == cursor, "table start")
        require(len(obj.section(rodata)) == 4 * sum(n for _, n in specs), "table extent")
        rel = obj.relocations(rodata)
        require(set(rel) == set(range(0, len(obj.section(rodata)), 4)), "table relocation coverage")
        entries = []
        for i in range(count):
            kind, sym, add = rel[cursor]
            _, _, section, offset, _ = obj.syms[sym]
            require(kind == 2 and section == code, "not a local PC32 branch")
            entries.append(start + offset + add - i * 4)
            cursor += 4
        result.append(dict(base=base, entries=entries))
    return result


def location(t, objects, name):
    """Rebuild the panic Location and follow the data relocation to the exact source path."""
    (obj, sec, off, size), = [(obj, sec, off, size) for obj in objects
                              for named, _, sec, off, size in obj.syms if sec and obj.text(named) == name]
    require(size == 24, "Location")
    loc = obj.section(sec)[off:off + size]
    kind, sym, add = obj.relocations(sec)[off]
    _, _, section, offset, _ = obj.syms[sym]
    n, line, col = struct.unpack_from("<QII", loc, 8)
    path = obj.section(section)[offset + add:offset + add + n]
    require(kind == 1 and loc[8:] == read(t, ".data.rel.ro", LOCATION + 8, 16), "Location coordinates")
    require(path == read(t, ".rodata", t.bindings[LOCATION], n), "Location path")
    return dict(path=path.decode(), line=line, column=col, pointer=t.bindings[LOCATION])


def direct(t, compiled, dest, symbol):
    """Check every direct local callee against the defining STT_FUNC. Retain nonmatches."""
    target_code = text(t, dest)
    choices = [fn for fn in compiled if fn[0] == symbol]
    if not choices:
        choices = [fn for fn in compiled if fn[0].startswith(symbol + ".llvm.")]
    require(bool(choices), f"unbound {dest:#x} {symbol}")
    result = dict(start=dest, symbol=symbol, target_length=len(target_code),
                  target_body_sha256=sha(target_code), object_lengths=sorted(fn[-1] for fn in choices))
    hits = []
    for fn in choices:
        if fn[-1] == len(target_code):
            data, rows = whole(fn)
            stats = compare(data, target_code, rows)
            if stats["relocation_qualified"]:
                hits.append(dict(source_body_sha256=sha(data), comparison=stats))
    if not hits:
        require(dest in UNMATCHED and UNMATCHED[dest] == (len(target_code), choices[0][-1]),
                f"unexpected miss {dest:#x}")
        require(("VecDeque" in symbol) if dest != 0x3BE5030 else ("probe9row_bytes" in symbol),
                "nonmatching callee family")
        result["miss_sha256"] = sha(whole(choices[0])[0])
    else:
        require(len(hits) == 1, "ambiguous callee")
        result.update(hits[0])
    return result


def prove(t, directory):
    objects = build_objects(directory)
    compiled = list(functions(objects))
    blob = bytearray()
    records = []
    helpers = {}
    loc = None
    for start, (fragment, n) in MODELS.items():
        fn, = [fn for fn in compiled if fragment in fn[0] and n == fn[-1]]
        code, rows = whole(fn)
        target_code = text(t, start)
        refs, _ = decoded(start, target_code)
        for row in rows:
            instr, dest = refs[row["offset"]]
            row.update(target=dest, instruction=instr.address)
            if start not in LABELS:
                continue
            sym = row["symbol"]
            if row["kind"] == 4:
                if dest == UNWIND:
                    require(sym == "_Unwind_Resume", "PLT")
                elif dest not in helpers:
                    helpers[dest] = direct(t, compiled, dest, sym)
                else:
                    require(helpers[dest]["symbol"] == sym, "inconsistent direct target")
            elif row["kind"] == 9:
                require(SLOTS[dest][0] in sym, sym)
                row["binding"] = SLOTS[dest][1]
            elif row["kind"] == 2 and dest == LOCATION:
                parsed = location(t, objects, sym)
                require(loc is None or loc == parsed, "mixed Location records")
                loc = parsed
            else:
                require(row["kind"] == 2 and sym.startswith(".rodata."), sym)
        records.append(dict(start=start, end=start + n, fde=t.fdes[start]["fde"], symbol=fn[0],
                            source_offset=len(blob), source_length=n, source_body_sha256=sha(code),
                            target_body_sha256=sha(target_code), comparison=compare(code, target_code, rows),
                            unwind=cfi(t, start, fn), switches=switches(t, start, fn, rows), relocations=rows))
        blob.extend(code)
    evidence = dict(target_sha256=SHA, records=records, direct=[helpers[d] for d in sorted(helpers)], location=loc)
    return json.loads(json.dumps(evidence)), bytes(blob)


def place(code, rows, refs):
    """Use the recorded destinations to evaluate each PC-relative field, then compare unmasked."""
    out = bytearray(code)
    require({r["offset"] for r in rows} == set(refs), "RELA and decoded operand sets differ")
    for row in rows:
        off, dest = row["offset"], row["target"]
        i, actual = refs[off]
        require(actual == dest and i.address == row["instruction"], f"redirected operand {i.address:#x}")
        require(out[off:off + 4] == bytes(4), "nonempty object field")
        # Dest denotes the effective address, including any section offset in a PC32 addend.
        struct.pack_into("<i", out, off, dest - (i.address + i.size))
    return bytes(out)


def table_matches(t, base, entries, addresses):
    raw = b"".join(struct.pack("<i", entry - base) for entry in entries)
    return set(entries) <= addresses and raw == read(t, ".rodata", base, len(raw))


def peer_checks(t):
    """Independently compare the three separately rebuilt sysroot instances from their existing packets."""
    sources = [
        (0x5842570, "RE-002-node115-hashbrown-residual-containers-link", "linked-comparison.json"),
        (0x58310C0, "RE-002-node115-rust-vendor-wave7-census", "census.json"),
        (0x5831460, "RE-001-node115-alt-l1map-wrapped-copies", "records.json"),
    ]
    for dest, directory, filename in sources:
        folder = HERE.parent / directory
        packet = json.loads((folder / filename).read_text(encoding="utf-8"))
        data = text(t, dest)
        if dest == 0x5842570:
            row, = [r for r in packet["records"] if r["census_id"] == "node115-rsc-5842570"]
            code = (folder / "linked-code.bin").read_bytes()
            off, symbol = row["offset"], row["symbol"]
            source = code[off:off + row["length"]]
            require(sha(source) == row["linked_sha256"], "linked helper")
            rels = []
        else:
            row, = [r for r in packet["records"] if r["start"] == dest]
            symbol = (packet["functions"][row["function"]] if "function" in row else row)["symbol"]
            off = row["source_offset"]
            source = (folder / "bodies.bin").read_bytes()[off:off + row["end"] - dest]
            require(sha(source) == row["source_body_sha256"], "peer helper")
            rels = row["relocations"]
        require("VecDeque" in symbol and "clone" in symbol and sha(data) == row["target_body_sha256"]
                and compare(source, data, rels)["relocation_qualified"], "independent sysroot packet")
        print(f"Separate VecDeque clone at {dest:#x}: {len(source)} bytes from {directory}")


def verify(t, evidence, blob, controls):
    require(evidence["target_sha256"] == SHA, "target digest")
    records = evidence["records"]
    require(list(MODELS) == [r["start"] for r in records], "wrong functions")
    offset = 0
    by_start = {r["start"]: r for r in records}
    changed = tables = 0
    helpers = {r["start"]: r for r in evidence["direct"]}
    seen = set()
    for r in records:
        start = r["start"]
        name, n = MODELS[start]
        require(name in r["symbol"] and r["source_offset"] == offset and r["source_length"] == n,
                "source extent")
        require(r["end"] == t.fdes[start]["end"] == start + n and r["fde"] == t.fdes[start]["fde"],
                "FDE extent")
        data = text(t, start)
        source = blob[offset:offset + n]
        offset += n
        require(sha(data) == r["target_body_sha256"] and sha(source) == r["source_body_sha256"], "body digest")
        frame = t.frame(start)
        unwind_row = r["unwind"]
        require(unwind_row["target_cfa"] == frame["cfa"].hex()
                and unwind.trimmed(bytes.fromhex(unwind_row["source_cfa"])) == unwind.trimmed(frame["cfa"])
                and unwind_row["cie"] == frame["cie"].hex()
                and unwind_row["lsda"] == (frame["lsda"] or b"").hex()
                and unwind_row["personality"] == frame["personality"], "unwind")
        rows = r["relocations"]
        refs, addresses = decoded(start, data)
        stats = compare(source, data, rows)
        require(stats == r["comparison"] and stats["relocation_qualified"], f"comparison {start:#x}")
        require(place(source, rows, refs) == data, "field placement")
        require([(d["base"], len(d["entries"])) for d in r["switches"]] == TABLES.get(start, []), "tables")
        for table in r["switches"]:
            base, entries = table["base"], table["entries"]
            require(table_matches(t, base, entries, addresses), "switch mismatch")
            tables += len(entries)
            if controls:
                for idx in range(len(entries)):
                    corrupt = entries[:]
                    corrupt[idx] = next(a for a in addresses if a != entries[idx])
                    require(not table_matches(t, base, corrupt, addresses), "missed redirected table entry")
        if start in PARENTS:
            off, callee = PARENTS[start]
            edge, = [row for row in rows if row["offset"] == off]
            require(edge["target"] == callee and edge["symbol"] == by_start[callee]["symbol"], "parent edge")
        if start in LABELS:
            print(f"{start:#x}: {stats['raw_equal_bytes']}/{n} raw, "
                  f"{stats['non_relocation_bytes']} fixed, {len(rows)} RELA, {n}/{n} after placement")
            for row in rows:
                dest = row["target"]
                if row["kind"] == 4 and dest != UNWIND:
                    require(helpers[dest]["symbol"] == row["symbol"], "direct edge")
                    seen.add(dest)
                elif row["kind"] == 9:
                    require(row["binding"] == t.bindings[dest] and SLOTS[dest][0] in row["symbol"], "slot")
        if controls:
            corrupt = bytes([data[0] ^ 1]) + data[1:]
            require(not compare(source, corrupt, rows)["relocation_qualified"], "missed opcode")
            for row in rows:
                corrupt = bytearray(data)
                corrupt[row["offset"]] ^= 1
                require(compare(source, corrupt, rows)["relocation_qualified"], "incorrect field mask")
                i, _ = refs[row["offset"]]
                pos = i.address - start
                alt = list(CS.disasm(corrupt[pos:pos + i.size], i.address))
                redirected = operands(alt, start, start + n)
                try:
                    place(source, rows, {**refs, **redirected})
                except ValueError as err:
                    require("redirected operand" in str(err), "unexpected failure")
                else:
                    raise ValueError("missed operand corruption")
                changed += 1
    require(offset == len(blob), "trailing bytes")
    require(seen == set(helpers), "helper set")
    for dest, helper in helpers.items():
        require(sha(text(t, dest)) == helper["target_body_sha256"], "wrong helper")
        require(("miss_sha256" in helper) == (dest in UNMATCHED), "unexpected callee result")
    require(set(UNMATCHED) <= seen, "missing negative results")
    require(by_start[CLONE]["switches"][0]["entries"][68] == 0x5B3FC65, "Hip3 slot")
    require(by_start[HIP]["switches"][0]["entries"][17] == 0x5B587ED, "Star slot")
    require(by_start[HIP]["switches"][1]["entries"][5] == 0x5B5951A, "Order slot")
    require(by_start[DROP]["switches"][0]["entries"][67] == 0x595225E, "Hip3 drop slot")
    loc = evidence["location"]
    path = loc["path"].encode()
    require(t.bindings[LOCATION] == loc["pointer"] and read(t, ".rodata", loc["pointer"], len(path)) == path
            and read(t, ".data.rel.ro", LOCATION + 8, 16)
            == struct.pack("<QII", len(path), loc["line"], loc["column"]), "Location")
    print(f"{len(helpers) - len(UNMATCHED)} direct local callee bodies agree outside RELA. "
          f"{len(UNMATCHED)} remain different. {tables} table entries verified.")
    peer_checks(t)
    if controls:
        print(f"Mutation controls rejected {len(records)} changed opcodes, {changed} redirects, "
              f"{tables} switch edits.")


def candidate(evidence):
    prefix = HERE.relative_to(ROOT).as_posix()
    records_path = prefix + "/records.json"
    windows = []
    for i, r in enumerate(evidence["records"]):
        start = r["start"]
        if start not in LABELS:
            continue
        dep = start == EXTEND
        w = dict(id=f"node115-i3912-clone-wire-{start:x}", component="foundation" if dep else "action-wire",
                 target="node115", start=start, end=r["end"], label=f"{LABELS[start]} ({start:#x})",
                 source_kind="sysroot-crate rebuild" if dep else "first-party clean-room rebuild",
                 boundary_basis="Full #115 .text FDE and complete rustc 1.95.0 STT_FUNC agree outside object RELA",
                 target_body_sha256=r["target_body_sha256"], evidence=records_path,
                 source=dict(path=prefix + "/bodies.bin", encoding="binary", offset=r["source_offset"],
                             length=r["source_length"], body_sha256=r["source_body_sha256"]),
                 relocations=dict(path=records_path, pointer=["records", i, "relocations"]))
        if dep:
            w["dependency"] = "rust-alloc"
        windows.append(w)
    return dict(schema_version=1, windows=windows)


def normalized(data):
    return json.loads(json.dumps(data), object_hook=lambda d: {
        k: canonical(v) if k == "symbol" else v for k, v in d.items()})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--objects", type=Path)
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--candidate", type=Path)
    ap.add_argument("--controls", action="store_true")
    args = ap.parse_args()
    t = target()
    records_path, bodies_path = HERE / "records.json", HERE / "bodies.bin"
    if args.objects:
        evidence, blob = prove(t, args.objects)
        verify(t, evidence, blob, args.controls)
        if args.write:
            records_path.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
            bodies_path.write_bytes(blob)
        else:
            require(blob == bodies_path.read_bytes(), "different compiler output")
            require(normalized(evidence) == normalized(json.loads(records_path.read_text(encoding="utf-8"))), "different evidence")
            print("Fresh source bodies and evidence reproduced.")
    else:
        require(not args.write, "objects required for --write")
        evidence, blob = json.loads(records_path.read_text(encoding="utf-8")), bodies_path.read_bytes()
        verify(t, evidence, blob, args.controls)
    if args.candidate:
        args.candidate.write_text(json.dumps(candidate(evidence), indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()

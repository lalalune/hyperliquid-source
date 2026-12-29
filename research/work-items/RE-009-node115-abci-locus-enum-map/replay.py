"""Static RE-009 comparison of the #115 uaR enum and the map sharing its Perp descriptor."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
PACKET = Path("research/work-items") / HERE.name
ROOT = Path.cwd()
BASE = ROOT / "research/work-items"
sys.path.insert(0, str(BASE / "RE-009-node115-abci-root-array2048"))
import check_array as a
from byte_progress import compare_data
from check_array import Target, compare, refs, require, sha, uw

HASH_LIB = ROOT / "src/node115-abci-blake3/src/lib.rs"
WRITER = BASE / "RE-009-node115-abci-low-root-writers/digest.rs"
COMMON = ["--target=x86_64-unknown-linux-gnu", "--edition=2024", "-Coverflow-checks=true"]
PROFILE = ["-O", "-Clto=thin", "-Ccodegen-units=16", "-Cllvm-args=-inline-threshold=200"]
SWITCH, UAR, MAP = 0x7B1CAC, 0x3B82F10, 0x3C6AAD0
PAIR, GROUP, DROP, STEP, RESUME = 0x41AED60, 0x41ADC70, 0x41C70D0, 0x37C3750, 0x63F0A50
PERP, SPOT, TOKEN, PDI, WORD = 0x6474048, 0x6474070, 0x6474020, 0x6473FD0, 0x6473FF8
MALLOC, FAIL, GROW, FREE = 0x64DF480, 0x64DF498, 0x64E4D40, 0x64DF4A0
CREATE, APPEND = 0x64DF560, 0x64DF538
DIAGNOSTIC = 0x44A79D
GOT = {
    0x64DF4A8: (0x141ADB0, "14write_all_cold17h"),
    0x64DF4B0: (0x5CA84B0, "7Display3fmt"),
    0x64DF4B8: (0x5C9B900, "7__eprint"),
    0x64DF4C0: (0x1680CAB, "16panic_in_cleanup"),
    MALLOC: (0x6355830, "malloc"), FAIL: (0x141E264, "12handle_error"),
    GROW: (0x43BBBF0, "8grow_one17h"), FREE: (0x635DE30, "sdallocx"),
    CREATE: (0x14196D0, "root..Visit$GT$8children17h"),
    APPEND: (0x14199B0, "root..Visit$GT$5visit17h"),
}
# Name, size, drop, visit and constructor. All alignments here are eight.
TABLES = {
    0x648E448: ("uaR item", 16, 0, UAR, 0x3B82EB0),
    0x648CF18: ("moh Perp pair map", 32, 0x44DD2B0, MAP, 0x3C4D910),
    PERP: ("Perp", 8, 0, 0x3916050, 0x3916040),
    SPOT: ("Spot", 8, 0, 0x457D480, 0x457D470),
    TOKEN: ("Token", 8, 0, 0x4302E70, 0x4302E60),
    PDI: ("Pdi", 8, 0, 0x457D480, 0x457D470),
    WORD: ("u64", 8, 0, 0x14199B0, 0x14196D0),
}
PARENTS = {
    0x648E448: (0x4510AC0, 0x4510BA5, "erase_uar"),
    0x648CF18: (0x44E80D0, 0x44E80F1, "erase_map"),
}
# Symbol or Rust path component, target FDE and externally bound operands in code order.
CASES = [
    ("visit_uar", UAR, [SWITCH, PERP, CREATE, DROP, TOKEN, PDI, SPOT, WORD,
                       PAIR, CREATE, DROP, CREATE, DROP, APPEND, RESUME]),
    ("visit_map", MAP, [FAIL, MALLOC, MALLOC, GROW, PERP, STEP, WORD, GROUP,
                       FREE, FREE, FAIL, FAIL, FREE, FREE, RESUME]),
    ("empty_uar", 0x3B82EB0, [MALLOC, FAIL]),
    ("empty_map", 0x3C4D910, [MALLOC, FAIL]),
    ("4pair17h", PAIR, [DROP, DROP, RESUME]),
    ("5group17h", GROUP, [DROP, DROP, DROP, RESUME]),
    ("root..Visit$GT$5visit17h", 0x14199B0,
     [0x64DF4A8, 0x64DF4B0, DIAGNOSTIC, 0x64DF4B8, 0x141AB00, 0x141AB00, RESUME, 0x64DF4C0]),
]
for key in (PERP, SPOT, TOKEN, PDI):
    name, _, _, visit, create = TABLES[key]
    CASES.extend([(name.lower() + "_visit", visit, [APPEND]),
                  (name.lower() + "_new", create, [CREATE])])
DIRECT = {
    0x141AB00: "drop_in_place$LT$std..io..error..Error",
    DROP: "drop_in_place$LT$core..option..Option$LT$root..Node",
    PAIR: "4pair17h", GROUP: "5group17h", RESUME: "_Unwind_Resume",
    STEP: "btree..map..Iter$LT$K$C$V$GT$",
}


def build(*, tests=False, wrong_slot=False):
    """Compile our own tests only. The analysis build stops at relocatable objects."""
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        path = Path(tmp).resolve()
        source = (HERE / "visitors.rs").read_text(encoding="utf-8")
        if wrong_slot:
            require(source.count("[(2, x)") == 1, "source control")
            source = source.replace("[(2, x)", "[(1, x)")
        (path / "visitors.rs").write_text(source, encoding="utf-8")
        for f in ["root.rs", "tests.rs"]:
            (path / f).write_bytes((HERE / f).read_bytes())
        cmd = ["rustc", "+1.95.0", *COMMON, "-L", "dependency=."]
        lib = [*cmd, "--crate-type=rlib", "-O"]
        for crate, file, options in [
            ("node115_abci_blake3", HASH_LIB, []),
            ("root_writers", WRITER, ["--extern", "node115_abci_blake3=libnode115_abci_blake3.rlib"]),
            ("root", "root.rs", ["--emit=obj,link", "-Ccodegen-units=1", "--extern", "root_writers=libroot_writers.rlib"]),
        ]:
            subprocess.run([*lib, "--crate-name", crate, *options, file], cwd=path, check=True)
        cmd.extend(["--extern", "root=libroot.rlib", "visitors.rs"])
        if tests:
            for level in (0, 3):
                subprocess.run([*cmd, "--test", f"-Copt-level={level}", "-o", "test-rows"],
                               cwd=path, check=True)
                log = subprocess.check_output(["./test-rows", "--test-threads=1"], cwd=path)
                require(b"4 passed; 0 failed" in log, "Rust controls")
                print("Rust -O" + str(level), "four tests passed")
        subprocess.run([*cmd, *PROFILE, "--emit=obj"], cwd=path, check=True)
        upstream = uw.Object((path / "root.o").read_bytes())
        found = {s: (upstream, sec, off, size) for names, sec, off, size in upstream.functions()
                 for s in names if "root..Visit$GT$" in s and "u64$u20$as" in s}
        for file in sorted(path.glob("visitors.visitors.*.rcgu.o")):
            elf = uw.Object(file.read_bytes())
            for names, section, offset, size in elf.functions():
                for symbol in names:
                    require(symbol not in found, "duplicate " + symbol)
                    found[symbol] = elf, section, offset, size
        return found


def function(objects, name):
    if name not in objects:
        name, = [s for s in objects if name in s]
    obj, sec, pos, size = objects[name]
    require(pos == 0 and len(obj.section(sec)) == size, "incomplete STT_FUNC " + name)
    return name, obj, sec, obj.body(sec, 0, size)[0]


def references(t, image, rows, va, source, code, obj, sec, destinations):
    """Check every nonlocal reference and recompute the signed S+A-P field."""
    comparison = compare(source, code, rows)
    require(comparison["relocation_qualified"], hex(va) + str(comparison))
    external = refs(t, va, code)
    require(set(external) == set(obj.relocations(sec)), "external field inventory " + hex(va))
    placed = bytearray(source)
    bindings, local = [], {}
    for row, dest in zip(rows, destinations, strict=True):
        k = row["offset"]
        kind, idx, add = obj.relocations(sec)[k]
        symbol = obj.symbol(idx)
        ins, resolved = external[k]
        require(add == -4 and not any(source[k:k + 4]) and resolved == dest, symbol)
        link = dict(instruction=hex(ins.address), symbol=symbol, target=hex(dest))
        if dest in GOT:
            fn, role = GOT[dest]
            require(kind == 9 and role in symbol and t.section(dest)["name"] == ".got"
                    and t.relative[dest] == fn, "GOT " + symbol)
            link["through"] = hex(fn)
        elif dest == DIAGNOSTIC:
            _, _, section, position, _ = obj.syms[idx]
            text = obj.section(section)
            require(kind == 2 and position == 0 and len(text) == 17 and text == t.read(dest, 17),
                    "writer diagnostic")
            link["compiler_data_hex"] = text.hex()
        elif dest in DIRECT:
            require(kind == 4 and DIRECT[dest] in symbol, "PLT32 " + symbol)
            if dest == STEP:
                require("Iterator$GT$4next17h" in symbol, "tree step")
        else:
            require(kind == 2 and dest in {SWITCH, *TABLES}, "local data")
            _, _, section, position, _ = obj.syms[idx]
            require(position == 0, "data start")
            local[dest] = (obj, section)
        struct.pack_into("<i", placed, k, dest + add - (va + k))
        redirected = bytearray(code)
        redirected[k] ^= 1
        require(compare(source, redirected, rows)["relocation_qualified"]
                and refs(t, va, redirected)[k][1] != dest, "masked displacement control")
        bindings.append(link)
    require(placed == code, "placement " + hex(va))
    require(not compare(bytes([source[0] ^ 1]) + source[1:], code, rows)["relocation_qualified"],
            "opcode control")

    model, native = obj.frame(sec, 0), image.frame(va)
    gaps = uw.differences(model, native)
    n = uw.program_end(model["cfa"])
    require(set(gaps) <= {"personality", "cfa"} and model["lsda"] == native["lsda"]
            and n == uw.program_end(native["cfa"]) and model["cfa"][:n] == native["cfa"][:n]
            and not any(model["cfa"][n:]) and not any(native["cfa"][n:]), hex(va) + str(gaps))
    if "personality" in gaps:
        require(native["personality"] == "0x5cad7b0" and model["personality"] == "rust_eh_personality",
                "exception personality")
    require("range" in uw.differences(dict(model, range=len(source) - 1), native), "FDE control")
    record = dict(start=va, end=va + len(code), fde=hex(t.fdes[va]["fde"]),
                  target_body_sha256=sha(code), source_body_sha256=sha(source),
                  relocations=rows, bindings=bindings, comparison=comparison,
                  placed_sha256=sha(placed), compiler_frame=model, target_frame=native,
                  unwind_differences=gaps)
    return record, local


def switch(t, obj, sec):
    """Bind all seven cells to the enum STT_FUNC, before resolving their addends."""
    raw = obj.section(sec)
    require(obj.section_name(sec) == ".rodata.visit_uar" and raw == bytes(28), "switch section")
    instructions = {i.address: i for i in t.disassemble(UAR, t.body(UAR))}
    cells = []
    placed = bytearray(raw)
    for index, (offset, (kind, sym, add)) in enumerate(sorted(obj.relocations(sec).items())):
        _, _, owner, start, _ = obj.syms[sym]
        require(offset == 4 * index and kind == 2 and obj.symbol(sym) == "visit_uar"
                and obj.section_name(owner) == ".text.visit_uar" and start == 0, "switch owner")
        delta = UAR + add - (SWITCH + offset)
        arm = SWITCH + delta
        ins = instructions[arm]
        require(ins.mnemonic == "mov" and ins.op_str.startswith("qword ptr [rsp + 8], ")
                and ins.operands[1].imm == index, "tag for switch case " + str(index))
        struct.pack_into("<i", placed, offset, delta)
        cells.append(dict(offset=offset, kind=kind, addend=add, target=hex(arm)))
    require(len(cells) == 7 and placed == t.read(SWITCH, 28), "switch placement")
    return bytes(placed), dict(label="uaR seven-way switch", object_hex=raw.hex(), cells=cells)


def parent(t, objects, va):
    start, site, model = PARENTS[va]
    body = t.body(start)
    edges = {i.address: dest for i, dest in refs(t, start, body).values()}
    require(edges[site] == va, "descriptor consumer")
    locations = {i.address: i.mnemonic + " " + i.op_str for i in t.disassemble(start, body)}
    if va == 0x648E448:
        require(locations[0x4510B9D] == "shl rcx, 4", "set element stride")
    else:
        require(locations[0x44E80E8] == "add rdi, 0x20", "second map offset")
    _, elf, section, code = function(objects, model)
    ((k, (kind, sym, add)),) = elf.relocations(section).items()
    _, _, dest, pos, _ = elf.syms[sym]
    require((kind, add, pos) == (2, -4, 0) and not any(code[k:k + 4]), "dyn Visit coercion")
    p = dict(va=hex(start), site=hex(site), body_sha256=sha(body), model=model,
             model_coercion_hex=code.hex(), relocation_offset=k)
    return (elf, dest), p


def descriptor(t, obj, sec, va, symbols):
    label, size, drop, visit, constructor = TABLES[va]
    header = obj.section(sec)
    require(obj.section_name(sec).startswith(".data.rel.ro.") and len(header) == 40
            and struct.unpack("<5Q", header) == (0, size, 8, 0, 0), "vtable " + hex(va))
    expected = {24: visit, 32: constructor}
    if drop:
        expected[0] = drop
    slots = obj.relocations(sec)
    require(set(slots) == set(expected), "vtable members")
    result = []
    for k, (kind, index, addend) in sorted(slots.items()):
        name, fn = obj.symbol(index), expected[k]
        require((kind, addend) == (1, 0) and t.relative[va + k] == fn, "method " + name)
        if k == 0:
            require("drop_in_place" in name and "Map" in name and name.count("perp..Perp") == 2,
                    "map drop")
        elif va == WORD:
            require(name == symbols[APPEND if k == 24 else CREATE], "u64 linkage")
        elif va in PARENTS:
            require(name == next(n for n, addr, _ in CASES if addr == fn), name)
        else:
            require(name == label.lower() + ("_visit" if k == 24 else "_new"), "scalar " + label)
        result.append(dict(offset=k, kind=kind, addend=addend, symbol=name, target=hex(fn),
                           target_body_sha256=sha(t.body(fn))))
    relocations = [dict(offset=k, kind=8, width=8, addend=fn) for k, fn in sorted(expected.items())]
    return header, dict(label=label + " dyn Visit", slots=result, relocations=relocations)


def data_row(t, dynamic, raw, va, source, row):
    native = t.read(va, len(source))
    section = t.section(va)["name"]
    require(section == (".rodata" if va == SWITCH else ".data.rel.ro"), "data section")
    comparison = compare_data(source, native, row.get("relocations", []), dynamic, va)
    require(comparison["raw_equal"], "data differ")
    row.update(address=va, section=section, size=len(source), source_offset=len(raw),
               source_body_sha256=sha(source), target_body_sha256=sha(native), comparison=comparison)
    raw.extend(source)
    return row


def prior_map(record, source):
    prior = BASE / "RE-009-node115-whole-abci-proof"
    doc = json.loads((prior / "records.json").read_bytes())
    r, = [row for row in doc["records"] if row["start"] == MAP]
    model = doc["models"][r["model"]]
    offset = model["offset"]
    require(doc["target_sha256"] == a.SHA and r["model"] == 20
            and source == (prior / "bodies.bin").read_bytes()[offset:offset + len(source)]
            and [int(b.get("through", b["target"]), 16) for b in record["bindings"]] == r["edges"]
            and record["target_body_sha256"] == r["sha256"], "prior map model 20")


def measure(t, image, dynamic, objects):
    bodies, tables = bytearray(), bytearray()
    records, descriptors, symbols = [], {}, {}
    for key, va, dests in CASES:
        symbol, elf, sec, source = function(objects, key)
        code = t.body(va)
        rows = [dict(offset=k, width=4, kind=j, addend=add)
                for k, (j, _, add) in sorted(elf.relocations(sec).items())]
        record, local = references(t, image, rows, va, source, code, elf, sec, dests)
        for dest, pair in local.items():
            require(descriptors.setdefault(dest, pair) == pair, "different compiler tables")
        for dest, binding in zip(dests, record["bindings"], strict=True):
            if dest in GOT or dest in DIRECT:
                require(symbols.setdefault(dest, binding["symbol"]) == binding["symbol"],
                        "shared callee " + hex(dest))
        if va in (UAR, MAP):
            peers = [v for v, f in t.fdes.items() if f["end"] - v == len(code)]
            hits = [v for v in peers if compare(source, t.body(v), rows)["relocation_qualified"]]
            require(va in hits, "missing same-size peer")
            bound = [v for v in hits if [d for _, d in refs(t, v, t.body(v)).values()] == dests]
            require(bound == [va], "ambiguous bindings")
            record.update(equal_length_peers=len(peers), masked_hits=list(map(hex, hits)))
            if va == MAP:
                prior_map(record, source)
        record.update(symbol=symbol, source_offset=len(bodies))
        bodies.extend(source)
        records.append(record)
    require(set(descriptors) == {SWITCH, PERP, SPOT, PDI, TOKEN, WORD}, "local data")
    require(symbols[PAIR] == records[4]["symbol"] and symbols[GROUP] == records[5]["symbol"],
            "helper calls")
    require(symbols[APPEND] == records[6]["symbol"], "shared scalar writer")
    access = {}
    for va in PARENTS:
        descriptors[va], access[va] = parent(t, objects, va)
    require(len(set(descriptors.values())) == len(descriptors), "collapsed descriptors")
    data = []
    for va, (obj, sec) in sorted(descriptors.items()):
        if va == SWITCH:
            source, row = switch(t, obj, sec)
        else:
            source, row = descriptor(t, obj, sec, va, symbols)
            if va in PARENTS:
                row["consumer"] = access[va]
        data.append(data_row(t, dynamic, tables, va, source, row))
    try:
        descriptor(t, *descriptors[SPOT], PDI, symbols)
    except ValueError:
        pass
    else:
        raise ValueError("accepted Spot as Pdi despite different type identities")

    # These calls resolve to known roles. Do not credit unmatched local helper bodies.
    gaps = []
    symbols[0x44DD2B0] = next(d for d in data if d["address"] == 0x648CF18)["slots"][0]["symbol"]
    symbols[0x14196D0] = symbols[CREATE]
    for va in (STEP, DROP, 0x44DD2B0, 0x14196D0):
        _, _, _, body = function(objects, symbols[va])
        native = t.body(va)
        gaps.append(dict(start=hex(va), symbol=symbols[va], source_size=len(body),
                         source_body_sha256=sha(body), target_size=len(native),
                         target_body_sha256=sha(native)))
    proof = dict(target_sha256=a.SHA, profile=COMMON + PROFILE, records=records,
                 tables=data, helper_gaps=gaps, inputs={
                     p.name: sha(p.read_bytes()) for p in [HASH_LIB, WRITER, HERE / "root.rs",
                                                            HERE / "visitors.rs", HERE / "tests.rs"]})
    return proof, bytes(bodies), bytes(tables)


def shard(doc, *, data):
    proof = str(PACKET / "records.json")
    destination = "tables" if data else "records"
    shard = dict(schema_version=1, windows=[])
    if data:
        shard["data_windows"] = []
    result = shard["data_windows" if data else "windows"]
    for i, r in enumerate(doc[destination]):
        if not data and r["start"] not in (UAR, MAP):
            continue
        va = r["address"] if data else r["start"]
        source = dict(path=str(PACKET / ("tables.bin" if data else "bodies.bin")),
                      encoding="binary", offset=r["source_offset"],
                      length=r["size"] if data else r["end"] - va, body_sha256=r["source_body_sha256"])
        role = r["label"] if data else ("uaR seven-variant visitor" if va == UAR else "moh Perp pair map visitor")
        window = dict(id="node115-abci-locus-" + format(va, "x"), target="node115", component="abci",
                      label=role + " (" + hex(va) + ")", target_body_sha256=r["target_body_sha256"],
                      source=source, evidence=proof, relocations=None)
        if va != SWITCH:
            window["relocations"] = dict(path=proof, pointer=[destination, i, "relocations"])
        if data:
            window.update(section=r["section"], address=va, size=r["size"])
            if va == SWITCH:
                window.update(source_kind="rustc 1.95.0 switch with PC32 cells placed at #115 VAs",
                              boundary_basis="Complete compiler jump table, seven case starts checked against tag stores")
            else:
                window.update(source_kind="rustc 1.95.0 dyn Visit table, checked against #115 RELATIVE slots",
                              boundary_basis="Full .data.rel.ro object section with drop, layout, visit and create slots")
        else:
            window.update(start=va, end=r["end"], source_kind="Independent Rust 1.95.0 visitor, ThinLTO",
                          boundary_basis="Whole STT_FUNC and indexed #115 FDE, descriptor methods and caller checked")
        result.append(window)
    return shard


def encode(data):
    return json.dumps(data, indent=2, default=bytes.hex).encode() + b"\n"


def dynamic_slots(t):
    rel, = [s for s in t.sections if s["name"] == ".rela.dyn"]
    windows = [(va, va + (28 if va == SWITCH else 40)) for va in [SWITCH, *TABLES]]
    slots = {}
    for address, info, addend in struct.iter_unpack("<QQq", t.read(rel["address"], rel["size"])):
        if any(start <= address < end for start, end in windows):
            require(address not in slots and info == 8, "unexpected data relocation")
            slots[address] = (info, addend)
    return slots


def run(write):
    t = Target()
    require(sha(t.data) == a.SHA and a.imports(t)[RESUME] == "_Unwind_Resume", "node / PLT")
    print("node #115", a.SHA)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(), *COMMON, *PROFILE)
    image, dynamic = uw.Image(t.data), dynamic_slots(t)
    first = measure(t, image, dynamic, build(tests=True))
    require(first == measure(t, image, dynamic, build()), "two-build drift")
    proof, bodies, data = first
    for r in proof["records"]:
        c = r["comparison"]
        print(hex(r["start"]), r["symbol"].split("17h")[0],
              "bytes", c["bytes"], "raw", c["raw_equal_bytes"],
              "outside", c["non_relocation_bytes"], "placed", c["bytes"],
              "fields", len(r["relocations"]), "unwind", r["unwind_differences"])
        if "masked_hits" in r:
            print("  same length", r["equal_length_peers"], "qualified", r["masked_hits"])
    for r in proof["tables"]:
        print(hex(r["address"]), r["label"], r["size"], "equal, dynamic slots", len(r.get("relocations", [])))
    for gap in proof["helper_gaps"]:
        print(gap["start"], "helper gap", gap["source_size"], "vs", gap["target_size"])
    _, _, _, bad = function(build(wrong_slot=True), "visit_uar")
    original = proof["records"][0]
    changed = compare(bad, t.body(UAR), original["relocations"])
    require(not changed["relocation_qualified"], "wrong Token slot matched")
    proof["wrong_slot"] = dict(source_body_sha256=sha(bad), comparison=changed)
    print("Token to slot 1 differs outside the relocation fields at", changed["non_relocation_difference_offsets"])
    print("Two matching builds. Negative controls passed.")
    results = {
        HERE / "bodies.bin": bodies,
        HERE / "tables.bin": data,
        HERE / "records.json": encode(proof),
        Path("research/byte-windows/abci-locus-enum-map.json"): encode(shard(proof, data=False)),
        Path("research/data-windows/abci-locus-enum-map.json"): encode(shard(proof, data=True)),
    }
    for p, expected in results.items():
        if write:
            require(not p.is_symlink(), "refusing to overwrite symlink")
            p.write_bytes(expected)
        actual = p.read_bytes()
        if p.name == "records.json":
            require(a.stable_symbols(actual) == a.stable_symbols(expected), p.name)
        else:
            require(actual == expected, p.name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="regenerate the retained comparison and both shards")
    run(parser.parse_args().write)

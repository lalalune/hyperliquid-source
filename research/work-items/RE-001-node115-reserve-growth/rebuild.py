"""Reconstruct both reserve failure branches from Rust 1.95.0 alloc and std objects."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
LIFE = runpy.run_path(str(HERE.parent / "RE-001-node115-held-lifecycle/rebuild.py"))
PREV = LIFE["PREV"]
require, read_va, sha = (PREV[k] for k in ("require", "read_va", "sha"))
CENSUS = HERE.parent / "RE-002-node115-std-census"
THIN = HERE.parent / "RE-002-node115-thinlto-std-vendor-census"


def only(items):
    value, = items
    return value


def object_file(census, crate):
    libdir = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "target-libdir"], text=True).strip())
    entry = only(r for r in census["inputs"] if r["file"].startswith("lib"+crate+"-"))
    path = libdir / entry["file"]
    require(sha(path.read_bytes()) == entry["sha256"], "Rust release archive")
    member = only({r["member"] for r in census["records"] if r["rlib"] == path.name})
    raw = subprocess.check_output(["ar", "p", path, member])
    return PREV["Object"](raw), dict(**entry, member=member, object_sha256=sha(raw))


def relocate(source, start, fields):
    linked = bytearray(source)
    for field in fields:
        pos = field["offset"]
        require(field["kind"] in (2, 4, 9) and field["addend"] == -4, "rel32 kind and addend")
        require(linked[pos:pos+4] == bytes(4), "zero source operand")
        struct.pack_into("<i", linked, pos, field["destination"] - 4 - start - pos)
    return bytes(linked)


def reserve_call(image, frames, error_slot):
    # Check both whole previously linked functions, then the live register
    # transfer and both incoming calls to the reconstructed failure entry.
    evidence = {}
    for group, va, label in [("sort-reverse", 0x5963a10, "do_reserve_and_handle"),
                             ("alloc-vector", 0x5963650, "finish_grow")]:
        packet = HERE.parent / f"RE-002-node115-{group}-link"
        report = json.loads((packet / "linked-comparison.json").read_bytes())
        require(report["target_sha256"] == PREV["DIGEST"], "growth target")
        rec = only(r for r in report["records"] if r["id"] == f"node115-coll-w12-{va:x}")
        code = (packet / "linked-code.bin").read_bytes()
        pos, n = rec["offset"], rec["length"]
        body = code[pos:pos+n]
        require(label in rec["source_symbol"] and frames[va]["end"] == va+n
                and sha(code) == report["linked_sha256"] and sha(body) == rec["sha256"]
                and read_va(image, va, n) == body, "pinned reserve pair")
        evidence[hex(va)] = dict(symbol=rec["source_symbol"], length=n, sha256=sha(body))

    def destination(pc, prefix):
        raw = read_va(image, pc, len(prefix)+4)
        require(raw.startswith(prefix), f"call at {pc:#x}")
        return pc+len(raw)+struct.unpack_from("<i", raw, len(prefix))[0]

    require(destination(0x5963a6f, b"\xe8") == 0x5963650, "finish_grow call")
    for pc in (0x5963a21, 0x5963a98):
        require(destination(pc, b"\xff\x15") == error_slot, "two handle_error calls")
    # mov r9,r8 / mov r8,rcx / mov rax,r9 / mov r15,r8 / mul rcx
    for pc, raw in [(0x5963a17, "4d89c1"), (0x5963a2c, "4989c8"), (0x5963658, "4c89c8"),
                    (0x596365b, "4d89c7"), (0x5963664, "48f7e1")]:
        require(read_va(image, pc, 3).hex() == raw, "width and alignment registers")
    print("Reserve to finish_grow and both failure edges verified")
    return evidence


def run(out):
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha(image) == PREV["DIGEST"], "node #115 digest")
    census = json.loads((CENSUS / "census.json").read_bytes())
    thin = json.loads((THIN / "census.json").read_bytes())
    objects, archives = {}, {}
    for crate in ("alloc", "std"):
        objects[crate], archives[crate] = object_file(census, crate)
    links = PREV["relative_relocations"](image)
    imports = LIFE["dynamic_symbols"](image)
    sections = {s["name"]: s for s in PREV["sections"](image)}
    _, extents, _ = PREV["fde_extents"](image)
    frames = {f["start"]: f for f in extents if f["section"] == ".text"}
    sizes = defaultdict(list)
    for va, f in frames.items():
        sizes[f["end"]-va].append(va)

    def in_section(va, section):
        s = sections[section]
        return s["address"] <= va < s["address"] + s["size"]

    def slot(va):
        return only(a for a, dest in links.items() if dest == va and in_section(a, ".got"))

    def prior(suffix, report=census):
        return only(r for r in report["records"] if r["symbol"].endswith(suffix))

    def function(crate, suffix):
        obj = objects[crate]
        sym = only(s for s in obj.syms if s[1] == 2 and s[2] and s[0].endswith(suffix))
        require(sym[3] == 0 and sym[4] == len(obj.section(sym[2])), "whole function")
        return obj, sym

    # Use the exact file bytes from the compiler's pooled path section.
    overflow = "7raw_vec17capacity_overflow"
    obj, sym = function("alloc", overflow)
    fields = {off: ref for off, _, _, ref in obj.rels(sym[2])}
    literal = obj.section(fields[7][2])
    location_sec = fields[14][2]
    location = obj.section(location_sec)
    (offset, kind, addend, ref), = obj.rels(location_sec)
    require((offset, kind, len(location)) == (0, 1, 24), "absolute path pointer")
    size, line, column = struct.unpack_from("<QII", location, 8)
    start = ref[3]+addend
    source = obj.section(ref[2])[start:start+size]
    require(source.endswith(b"/library/alloc/src/raw_vec/mod.rs") and (line, column) == (28, 5),
            "capacity panic site")
    ro = sections[".rodata"]
    pool = read_va(image, ro["address"], ro["size"])

    def hits(value):
        return [ro["address"]+m.start() for m in re.finditer(re.escape(value), pool)]

    path = only(hits(source))
    site = only(a for a, dest in links.items() if dest == path and in_section(a, ".data.rel.ro")
                and read_va(image, a+8, 16) == location[8:])
    copies = hits(literal)
    msg = min(copies, key=lambda a: abs(a-path))
    require(literal == b"capacity overflow" and len(copies) > 1, "panic text candidates")

    # The GOT entry for the zero-initialized hook precedes the default
    # implementation's pointer. Their order follows the two source references.
    default = prior("5alloc24default_alloc_error_hook", thin)
    hook = slot(default["start"]) - 8
    require(in_section(hook, ".got") and in_section(links[hook], ".bss") and links[hook] % 8 == 0,
            "hook storage")
    abort = only(a for a, symbol in imports.items() if symbol == "abort" and in_section(a, ".got"))
    early = prior("5alloc8rust_oom0B5_")
    oom = prior("5alloc8rust_oom")
    before, after, records = bytearray(), bytearray(), []

    def bind(crate, suffix, targets, anchor=None):
        obj, sym = function(crate, suffix)
        raw = obj.symbol_bytes(sym)
        specs = []
        for (pos, kind, add, ref), (op, name, dst) in zip(obj.rels(sym[2]), targets, strict=True):
            label = ref[0] or obj.secs[ref[2]]["name"]
            require(kind == op and (label.endswith(name) if name else suffix == overflow),
                    f"destination symbol {label}")
            specs.append(dict(offset=pos, width=4, kind=kind, addend=add, destination=dst,
                              reference=name or ("capacity text" if pos == 7 else "Location")))
        candidates = sizes[len(raw)]
        if anchor:
            require(anchor["symbol"] == sym[0] and sha(raw) == anchor["source_body_sha256"],
                    "old census symbol and object")
            va = anchor["start"]
        else:
            # Search only with every field already bound. Count the trials
            # separately from comparisons at the four previously named starts.
            va = only(a for a in candidates if relocate(raw, a, specs) == read_va(image, a, len(raw)))
        require(frames[va]["end"] == va+len(raw), "complete FDE")
        native = read_va(image, va, len(raw))
        linked = relocate(raw, va, specs)
        require(native == linked, f"raw placement {suffix}")
        unwind = LIFE["program_frames"](image, frames[va], obj, sym)
        require(unwind["source_cie"] == unwind["target_cie"] and unwind["lsda"] is None, "CIE and LSDA")
        bad = [dict(f) for f in specs]
        if suffix == overflow:
            bad[0]["destination"] = next(a for a in copies if a != msg)
        elif suffix in (shim, layout):
            bad[0]["destination"] = slot(va)
        else:
            bad[0]["destination"] += 8
        wrong = PREV["compare"](relocate(raw, va, bad), native, specs)
        require(not wrong["raw_equal"] and wrong["relocation_qualified"], "wrong binding control")
        records.append(dict(start=hex(va), symbol=sym[0], dependency="rust-"+crate,
                            offset=len(after), length=len(raw), fields=specs,
                            census_start=bool(anchor), trials=1 if anchor else len(candidates),
                            source_sha256=sha(raw), linked_sha256=sha(linked), unwind=unwind,
                            comparison=PREV["compare"](raw, native, specs),
                            wrong_destination=bad[0]["destination"], wrong_diffs=wrong["raw_difference_offsets"]))
        before.extend(raw)
        after.extend(linked)
        print(f"{va:#x} {suffix} {len(raw)} bytes, {records[-1]['trials']} placements tested")
        return va

    # Bind the two identical unlinked wrappers from opposite ends of
    # the published crate boundary. Each operand names the next symbol.
    shim = "26___rust_alloc_error_handler"
    layout = "5alloc18handle_alloc_error"
    std_shim = bind("std", shim, [(9, oom["symbol"], slot(oom["start"]))])
    alloc_error = bind("alloc", layout, [(9, shim, slot(std_shim))])
    overflow_va = bind("alloc", overflow, [(2, "", msg), (2, "", site),
                       (9, "9panicking9panic_fmt", slot(prior("9panicking9panic_fmt")["start"]))],
                       prior(overflow))
    dispatch = "7raw_vec12handle_error"
    route = bind("alloc", dispatch, [(9, overflow, slot(overflow_va)), (9, layout, slot(alloc_error))],
                 prior(dispatch))
    internal = "4unix14abort_internal"
    terminate = "7process5abort"
    unix_abort = bind("std", internal, [(9, "abort", abort)])
    process_abort = bind("std", terminate, [(4, internal, unix_abort)])
    closure = bind("std", "5alloc8rust_oom0B5_", [(9, "5alloc4HOOK", hook),
                   (9, default["symbol"], slot(default["start"])), (9, terminate, slot(process_abort))], early)
    short = "26___rust_end_short_backtraceNCNvNtB6_5alloc8rust_oom0zEB6_"
    bridge = bind("std", short, [(4, early["symbol"], closure)])
    bind("std", "5alloc8rust_oom", [(9, short, slot(bridge))], oom)

    require(len(records) == len({r["start"] for r in records}) == 9, "distinct error chain bodies")
    equal = sum(r["comparison"]["raw_equal_bytes"] for r in records)
    print(f"{equal}/{len(before)} raw equal before, {len(after)}/{len(after)} after, 9 controls")
    report = dict(target_sha256=sha(image), archives=archives, raw_equal_before=equal,
                  callers=reserve_call(image, frames, slot(route)),
                  location=dict(path=source.decode(), path_va=hex(path), line=line, column=column, va=hex(site)),
                  literal_candidates=list(map(hex, copies)), hook_storage=hex(links[hook]),
                  entry_slot=hex(slot(route)), records=records, linked_sha256=sha(after), unlinked_sha256=sha(before))
    out.mkdir(parents=True, exist_ok=True)
    for name, body in [("unlinked.bin", before), ("linked.bin", after)]:
        (out / name).write_bytes(body)
    (out / "comparison.json").write_text(json.dumps(report, indent=2)+"\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build_dir", type=Path)
    dest = parser.parse_args().build_dir.resolve()
    run(dest)
    for name in ("unlinked.bin", "linked.bin", "comparison.json"):
        require((HERE / name).read_bytes() == (dest / name).read_bytes(), name)
    print("Both archives and the complete comparison report reproduced")

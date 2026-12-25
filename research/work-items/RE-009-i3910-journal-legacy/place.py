#!/usr/bin/env python3
"""Predict the direct REVM dependency of StoredCode's reader from disjoint evidence."""
from collections import Counter
import io
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-i3910-journal-placement"))
import replay as r
from replay import check, digest, encoded, one

START, END = 0x5bde030, 0x5bde572
# Reuse the sibling packet's ELF reader and exact CIE, FDE and table checks.
# This process holds out the single REVM body. Both incoming callers stay visible.
r.CASES = {"analysis": (START, END - START, 0)}
r.HERE = HERE
GOT_NAMES = {
    "_rjem_malloc": "malloc", "_rjem_sdallocx": "sdallocx",
    "12handle_error": "handle_error", "18handle_alloc_error": "alloc_error",
    "24panic_const_add_overflow": "panic_add", "16panic_in_cleanup": "panic_in_cleanup",
    "9panic_fmt": "panic_fmt",
}


def imports(file):
    elf = ELFFile(io.BytesIO(file))
    rel = elf.get_section_by_name(".rela.dyn")
    symbols = elf.get_section(rel["sh_link"])
    slots = {}
    for q in rel.iter_relocations():
        if q["r_info_type"] != 6:  # R_X86_64_GLOB_DAT
            continue
        name = symbols.get_symbol(q["r_info_sym"]).name
        if name in {"memcpy", "memset"}:
            check(q["r_addend"] == 0 and name not in slots, "external slot")
            slots[name] = q["r_offset"]
    check(len(slots) == 2, "mem symbols")
    return slots


def locations(elf, fields):
    # The anonymous Location constants are ordered within one compilation unit.
    loc = sorted((f for f in fields if "suffix" in f.get("object", {})),
                 key=lambda f: int(f["symbol"].rsplit(".", 1)[1]))
    check(len(loc) == 6, "six Locations")
    choices = {}
    for field in loc:
        obj = field["object"]
        suffix = ("/" + obj["suffix"]).encode()
        line = struct.pack("<II", obj["line"], obj["column"])
        found = []
        for at, name in elf.rel.items():
            if not elf.section("rodata", name) or not elf.section("data.rel.ro", at):
                continue
            if not elf.section("data.rel.ro", at+23) or elf.read(at+16, 8) != line:
                continue
            length, = struct.unpack("<Q", elf.read(at+8, 8))
            if 0 < length < 512 and elf.read(name, length).endswith(suffix):
                found.append(at)
        choices[field["offset"]] = found
    start = one((s for s in choices[loc[0]["offset"]]
                 if all(s+24*j in choices[f["offset"]] for j, f in enumerate(loc))), "Location run")
    return {f["offset"]: start+24*j for j, f in enumerate(loc)}, choices


def tables(elf, fields):
    objects = {}
    labels = {}
    for f in fields:
        obj = f.get("object", {})
        if "methods" not in obj:
            continue
        first = obj["methods"][0]["name"]
        label = one((s for s in ("promotable_even", "promotable_odd", "shared", "static")
                     if s + "_clone" in first), "Bytes kind")
        objects[label] = obj
        labels[f["offset"]] = label
    options = {k: r.table_candidates(elf, v) for k, v in objects.items()}
    selected = {k: one(opts, k) for k, opts in options.items() if k != "static"}
    # Use the separate Bytes conversion routine containing all three unambiguous
    # descriptors and one sibling empty-Bytes descriptor.
    siblings = []
    for pc in elf.by_length[222]:
        refs = elf.refs(pc)
        if (refs.get(0x39) == elf.got(selected["promotable_even"]) and
                refs.get(0x6d) == selected["shared"] and refs.get(0x85) in options["static"]
                and refs.get(0x9a) == elf.got(selected["promotable_odd"])):
            siblings.append(pc)
    sibling = one(siblings, "Bytes conversion")
    selected["static"] = elf.refs(sibling)[0x85]
    methods = {k: [elf.rel[d+m["offset"]] for m in objects[k]["methods"]] for k, d in selected.items()}
    check(all(len(v) == 5 for v in methods.values()), "twenty Bytes method pointers")
    check(elf.refs(methods["static"][0])[0x16] == selected["static"], "static clone")
    # Shared to_vec and to_mut are indistinguishable until their one call binds.
    for n in (1, 2):
        target = elf.refs(methods["shared"][n])[8]
        check(all(target in elf.refs(methods[t][n]).values()
                  for t in ("promotable_even", "promotable_odd")), "shared dispatch")
    check(elf.refs(methods["shared"][1])[8] != elf.refs(methods["shared"][2])[8], "vec vs mut")
    report = dict(conversion=hex(sibling), descriptors={k: hex(d) for k, d in selected.items()},
                  method_pointers={k: list(map(hex, a)) for k, a in methods.items()})
    return ({o: selected[k] for o, k in labels.items()},
            {o: options[k] for o, k in labels.items()}, report)


def helper(elf, f, anchors):
    obj = f["helper"]
    hits = elf.candidates(bytes.fromhex(obj["raw"]), obj["mask"])
    if "do_reserve_and_handle" in f["symbol"]:
        # Same-size reserve helpers repeat across CGUs. Test the nearest
        # compiler-shaped copy and corroborate it with a disjoint linked probe.
        dest = min(hits, key=lambda pc: abs(pc-START))
        refs = elf.refs(dest)
        check(dest == anchors["reserve"] and refs[19] == refs[138] == elf.got(anchors["handle_error"]),
              "reserve witness")
        check(refs[96] < dest and 0 <= dest-elf.rows[refs[96]]["end"] <= 15, "preceding grow helper")
    else:
        dest = one(hits, "Shared cleanup")
        check("bytes..bytes..Shared" in f["symbol"] and dest == anchors["shared_drop"], "drop witness")
    return dest, hits


def formatter(elf, fields, anchors):
    # The formatter has two GOT aliases. Look for the same capacity message
    # and panic_fmt call in three independent BitVec check paths.
    slots = sorted(p for p, d in elf.rel.items() if d == anchors["display"] and elf.section("got", p))
    check(len(slots) == 2, "Display aliases")
    msg, = {bytes.fromhex(f["object"]["raw"]) for f in fields
            if "raw" in f.get("object", {}) and b"bit-vector".hex() in f["object"]["raw"]}
    message = elf.unique("rodata", msg)
    panic = elf.got(anchors["panic_fmt"])
    paths = {}
    for size in (1017, 1165, 1168):
        for pc in elf.by_length[size]:
            refs = elf.refs(pc)
            if message not in refs.values() or panic not in refs.values():
                continue
            match = one((d for d in refs.values() if d in slots), "capacity formatter")
            paths[hex(pc)] = {hex(p): hex(d) for p, d in refs.items() if d in (match, message, panic)}
    check(len(paths) == 3, "BitVec sibling paths")
    selected = one((s for s in slots if all(hex(s) in v.values() for v in paths.values())), "common GOT")
    return selected, slots, paths


def predict(elf, dynamic, raw, record):
    anchors = {k: one(hits, k) for k, hits in r.witnesses(elf).items()}
    incoming = []
    for key, pos in (("decoder", 255), ("new_legacy", 62)):
        pc = anchors[key]
        slot = elf.refs(pc)[pos]
        check(slot == elf.got(START) and elf.read(pc+pos-2, 2) == b"\xff\x15", "incoming call")
        incoming.append(dict(name=key, start=hex(pc), instruction=hex(pc+pos-2),
                             bytes=elf.read(pc+pos-2, 6).hex(), slot=hex(slot)))
    fields = record["relocations"]
    locs, alt = locations(elf, fields)
    tables_by_pos, table_options, evidence = tables(elf, fields)
    alt.update(table_options)
    display, aliases, paths = formatter(elf, fields, anchors)
    ins = {i.address+i.size-4: i for i in r.instructions(raw)}
    output = bytearray(raw)
    unbound = r.addresses(raw, 0)
    bindings = []
    for f in fields:
        pos, kind, name = f["offset"], f["kind"], f["symbol"]
        check(f["width"] == 4 and f["addend"] == -4 and output[pos:pos+4] == bytes(4), name)
        i = ins[pos]
        check(i.mnemonic in {2: ["lea"], 4: ["call"], 9: ["mov", "call"]}[kind], "RELA use")
        check(unbound[pos] == pos+4, "empty input reference")
        obj = f.get("object", {})
        if "7Display3fmt" in name:
            check(kind == 9, "Display GOT")
            target, alt[pos] = anchors["display"], aliases
        elif pos in locs:
            target = locs[pos]
            elf.location(target, **obj)
        elif pos in tables_by_pos:
            target = tables_by_pos[pos]
        elif "raw" in obj:
            target = elf.unique("rodata", bytes.fromhex(obj["raw"]))
        elif "helper" in f:
            target, alt[pos] = helper(elf, f, anchors)
        elif name == "_Unwind_Resume":
            target = elf.resume
        elif name in dynamic:
            target = dynamic[name]
            check(elf.section("got", target) and kind == 9, "GLOB_DAT slot")
        else:
            check(kind == 9, name)
            target = anchors[one((k for label, k in GOT_NAMES.items() if label in name), name)]
        dest = target
        if kind == 9 and name not in dynamic:
            dest = display if "7Display3fmt" in name else elf.got(target)
        struct.pack_into("<i", output, pos, dest+f["addend"]-START-pos)
        bindings.append(dict(offset=pos, kind=kind, symbol=name, destination=hex(dest),
                             referent=hex(target), alternatives=list(map(hex, alt.get(pos, []))),
                             instruction=hex(START+i.address), raw=bytes(i.bytes).hex(),
                             linked=output[i.address:pos+4].hex()))
    refs = r.addresses(output, START)
    check(all(refs[b["offset"]] == int(b["destination"], 16) for b in bindings), "linked operands")
    frame = r.unwind(elf, record, START, anchors["personality"])
    return bytes(output), dict(bindings=bindings, frame=frame, incoming=incoming, tables=evidence, formatter_paths=paths,
                               anchors={k: hex(v) for k, v in anchors.items()})


def guard(raw):
    seq = [i for i in r.instructions(raw) if 0x4e5 <= i.address < 0x4fa]
    check([(i.mnemonic, i.op_str) for i in seq] == [
        ("mov", "rsi, qword ptr [rsp + 0x30]"), ("test", "rsi, rsi"), ("je", "0x51e"),
        ("cmp", "r15, 1"), ("je", "0x51e"), ("mov", "rdi, r15"), ("jmp", "0x516"),
    ], "capacity then sentinel")
    return [dict(offset=hex(i.address), text=i.mnemonic+" "+i.op_str, bytes=i.bytes.hex()) for i in seq]


def verify(elf, data, raw, placed, report, compiler):
    # Only this phase can read the held-out text interval.
    sec = ELFFile(io.BytesIO(data)).get_section_by_name(".text")
    p = START-sec["sh_addr"]+sec["sh_offset"]
    target = data[p:p+END-START]
    r.reject_difference("analysis", placed, target)
    report["guard"] = guard(target)
    counts = Counter()
    counts["body_bit_flips"] = r.bit_flips(placed, target)
    for offset in (0x4ed, 0x4ee, 0x4f3, 0x4f4):
        altered = bytearray(placed)
        altered[offset] ^= 1
        r.must_fail(guard, altered)
        counts["guard_mutations"] += 1
    fields = report["bindings"]
    check(len(fields) == 36 and len({q["offset"] for q in fields}) == 36, "RELA count")
    for b in fields:
        pos, dest, ref = b["offset"], int(b["destination"], 16), int(b["referent"], 16)
        alternatives = [("shift", dest+1)]
        if dest != ref:
            alternatives.append(("bypass_got", ref))
        alternatives += [("different_copy", int(a, 16)) for a in b["alternatives"] if int(a, 16) != dest]
        for reason, value in alternatives:
            altered = bytearray(placed)
            struct.pack_into("<i", altered, pos, value-START-pos-4)
            r.must_fail(r.reject_difference, reason, altered, target)
            counts[reason] += 1
    frame = report["frame"]
    for name in ("cie", "fde", "lsda"):
        buf = bytes.fromhex(compiler["lsda"] if name == "lsda" else frame[name+"_bytes"])
        native = elf.read(int(frame[name], 16), len(buf))
        r.reject_difference(name, buf, native)
        counts[name+"_bit_flips"] = r.bit_flips(buf, native)
    old = Path("research/work-items/RE-002-node115-tokio-revm-legacy-probe/unlinked.bin").read_bytes()
    check(set(compiler["controls"].values()) == {digest(old)}, "unaltered controls")
    r.must_fail(guard, old)
    check(guard(raw) == report["guard"], "unlinked cleanup branch sequence")
    mask = [b["offset"] for b in fields]
    check(r.fixed(target, mask) == raw, "unlinked byte comparison")
    residual = [i for i, (a, b) in enumerate(zip(old, raw, strict=True)) if a != b]
    check(residual == [i for i in range(0x4e5, 0x4f3) if i != 0x4ed], "prior residuals")
    differences = [i for i, (a, b) in enumerate(zip(raw, target, strict=True)) if a != b]
    report.update(artifact_sha256=r.DIGEST, compiler_sha256=digest(encoded(compiler)),
                  start=START, end=END, unlinked_sha256=digest(raw), target_sha256=digest(target),
                  placed_sha256=digest(placed), controls=dict(counts), prior_residual_offsets=residual,
                  raw_difference_offsets=differences, raw_equal=len(raw)-len(differences),
                  placed_equal=len(placed), masked_bytes=0)
    print("node #115", r.DIGEST)
    print(f"{START:#x}..{END:#x} raw={report['raw_equal']}/{len(raw)} "
          f"placed={len(placed)}/{len(placed)} masks=0")
    print("R_X86_64 field kinds", sorted(Counter(b["kind"] for b in fields).items()))
    print("mutations rejected", json.dumps(dict(counts), sort_keys=True))
    print("placed.bin sha256", digest(placed))


def main():
    data = Path("artifacts/node/115/hl-node").read_bytes()
    image = r.Image(data)
    r.must_fail(image.read, START, 1)
    raw = (HERE / "unlinked.bin").read_bytes()
    compiler = json.loads((HERE / "compiler.json").read_bytes())
    check(digest(raw) == compiler["sha256"] and len(raw) == END-START, "compiler source")
    candidate, report = predict(image, imports(data), raw, compiler)
    verify(image, data, raw, candidate, report, compiler)
    for name, content in (("placed.bin", candidate), ("comparison.json", encoded(report))):
        if len(sys.argv) == 2:
            (Path(sys.argv[1]) / name).write_bytes(content)
        else:
            r.reject_difference(name, content, (HERE / name).read_bytes())


if __name__ == "__main__":
    main()

"""Rebuild node #115 L1Map occupied entries, including the two unwind paths."""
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
NAME = runpy.run_path(str(HERE.parent / "RE-001-node115-lock-name/rebuild.py"))
LIFE, PREV, require, read_va, sha, name, MD = (NAME[k] for k in
    ("LIFE", "PREV", "require", "read_va", "sha", "name", "MD"))
relocate = runpy.run_path(str(HERE.parent / "RE-001-node115-reserve-growth/rebuild.py"))["relocate"]
decode = runpy.run_path(str(ROOT / "tools/foundation_lsda_call_site.py"))["decode_lsda"]
CENSUSES = ("RE-001-node115-first-party-wave5-consolidation/census.json",
            "RE-012-node115-wave20-fp-base-node-forks-census/windows.json")
TEXT = b"Out of bounds access"
PATH = b"base/src/l1_map/entry.rs"
STARTS = (0x2425280, 0x3f1a400, 0x4da8d40)


def only(items):
    item, = items
    return item


def build(out):
    manifest = NAME["HERE"] / "Cargo.toml"
    subprocess.run(["cargo", "+1.95.0", "build", "--manifest-path", manifest, "--locked",
                    "--offline", "--release", "--target-dir", out, "-p", "tikv-jemallocator"],
                   cwd=ROOT, check=True)
    deps = out / "release/deps"
    out = out / "cg2"
    out.mkdir(exist_ok=True)
    jem = only(deps.glob("libtikv_jemallocator-*.rlib"))
    src = HERE.relative_to(ROOT)
    flags = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Crelocation-model=pic",
             "--out-dir", out]
    subprocess.run([*flags, "-Cembed-bitcode=yes", "--crate-type=rlib", src / "owner.rs"],
                   cwd=ROOT, check=True)
    subprocess.run([*flags, "-Csave-temps", "-Ccodegen-units=2", "-Coverflow-checks=off",
                    "-Clto=thin", "-L", f"dependency={deps}", "--extern", f"tikv_jemallocator={jem}",
                    "--extern", f"owner={out}/libowner.rlib", src / "entry.rs"], cwd=ROOT, check=True)


def diagnostics(image, sections, links):
    ro = sections[".rodata"]
    pool = read_va(image, ro["address"], ro["size"])

    def hits(value):
        return [ro["address"] + m.start() for m in re.finditer(re.escape(value), pool)]

    path = only(hits(PATH))
    messages = hits(TEXT + b"occupied entry index")
    relro = sections[".data.rel.ro"]
    sites = {a: struct.unpack("<QII", read_va(image, a+8, 16)) for a, v in links.items()
             if v == path and relro["address"] <= a < relro["address"] + relro["size"]}
    sequence = [(len(PATH), 60, 13), (len(PATH), 64, 17), (len(PATH), 210, 39)]
    triples = sorted(a for a in sites if [sites.get(a+i) for i in (0, 24, 48)] == sequence)
    require(len(triples) == len(messages) == 3 and len(sites) == 11, "complete Location runs")
    return dict(path=hex(path), locations={hex(a): list(v) for a, v in sorted(sites.items())},
                triples=triples, strings=messages)


def anchors(image, frames, links, sections):
    sites = {}

    def witness(start, pc):
        code = read_va(image, start, frames[start]["end"] - start)
        insn = next(i for i in MD.disasm(code, start) if i.address == pc)
        require(insn.mnemonic == "call" and insn.bytes[0] == 0xe8, "direct call")
        dst = insn.operands[0].imm
        require(dst in frames, "callee extent")
        sites[hex(pc)] = dict(caller=hex(start), raw=insn.bytes.hex(), callee=hex(dst))
        return dst

    row = witness(0x1879dc0, 0x1879df0)
    inner = witness(0x2424a20, 0x2424b49)
    require(row == witness(0x1879dc0, 0x1879e50) and inner == witness(0x2424a20, 0x2424c1c),
            "normal and exceptional calls")
    insert = witness(0x2e1a120, 0x2e1b278)
    require(witness(0x2e098e0, 0x2e0e6e5) == 0x24253e0, "nested insert caller")
    iterator = witness(0x1807ff0, 0x18082f6)
    require(iterator == witness(0x1813140, 0x18136cd) == 0x2445350, "shared dying_next")
    plt = sections[".plt"]
    imports = LIFE["dynamic_symbols"](image)
    slot = only(a for a, label in imports.items() if label == "_Unwind_Resume")
    resume = only(a for a in range(plt["address"], plt["address"] + plt["size"], 16)
                  if read_va(image, a, 6) == b"\xff\x25" + struct.pack("<i", slot-a-6))
    got = sections[".got"]
    bindings = {}
    for label, va in [("13unwrap_failed", 0x1680c10), ("13expect_failed", 0x1680bd0), ("16panic_in_cleanup", 0x1680cab),
                      ("9drop_slow", 0x5a8e7c0), ("_rjem_sdallocx", 0x635de30)]:
        addr = only(a for a, v in links.items() if v == va
                    and got["address"] <= a < got["address"] + got["size"])
        bindings[label] = dict(slot=addr, destination=va)
    calls = {"Payload$u20$as$u20$core..ops..drop..Drop": row, "10dying_next": iterator,
             "_Unwind_Resume": resume, "entry..Inner$GT$": inner}
    return insert, calls, dict(call_sites=sites, got=bindings, unwind_slot=slot, plt=resume)


def unwind(image, frame, obj, sym, links):
    result = LIFE["program_frames"](image, frame, obj, sym)
    source, target = (bytes.fromhex(result[k]) for k in ("source_cie", "target_cie"))
    if not frame["lsda"]:
        require(source == target and result["lsda"] is None, "simple CIE")
        return result
    eh = obj.by_name[".eh_frame"]
    rels = {off: (kind, add, ref) for off, kind, add, ref in obj.rels(eh)}
    field, = (off for off, (k, a, ref) in rels.items() if (k, a, ref[2]) == (2, 0, sym[2]))
    back, = struct.unpack_from("<I", obj.section(eh), field - 4)
    kind, add, ref = rels[field - 4 - back + 19]
    require((kind, add, name(obj, ref)) == (2, 0, "DW.ref.rust_eh_personality"), "CIE RELA")
    pointer, = obj.rels(ref[2])
    slot = frame["cie"] + 19 + struct.unpack_from("<i", target, 19)[0]
    require(pointer[:3] == (0, 1, 0) and name(obj, pointer[3]) == "rust_eh_personality"
            and slot == 0x64efa28 and links[slot] == 0x5cad7b0, "personality pointer")
    require(source == target[:19] + bytes(4) + target[23:], "personality CIE")
    kind, add, ref = rels[field + 9]
    lsda = obj.section(ref[2])
    require((kind, add, ref[3]) == (2, 0, 0) and not obj.rels(ref[2]) and len(lsda) in (20, 28, 36)
            and lsda == read_va(image, frame["lsda"], len(lsda)), "entry exception table")
    result.update(personality_slot=hex(slot), personality=hex(links[slot]), lsda_bytes=lsda.hex())
    result["calls"] = decode(lsda, frame["lsda"], frame["lsda"])
    return result


def fields(obj, sym, calls, got, panic):
    specs = []
    for pos, kind, add, ref in obj.rels(sym[2]):
        label = name(obj, ref)
        field = dict(offset=pos, width=4, kind=kind, addend=add)
        if kind == 2:
            require(panic and ref[3] == 0, "unexpected local data")
            literal, site = panic
            blob = obj.section(ref[2])
            if label.startswith(".rodata."):
                require(blob == TEXT, "panic text")
                role, addr = "message", literal
            else:
                require(label.startswith(".data.rel.ro.") and len(blob) == 24, "Location")
                length, line, column = struct.unpack_from("<QII", blob, 8)
                off, op, shift, file = only(obj.rels(ref[2]))
                start = file[3]+shift
                path = obj.section(file[2])[start:start+length].decode()
                require((off, op) == (0, 1) and path.endswith("/src/node115-base/src/l1_map.rs"),
                        "compiler path")
                role, addr = "Location", site
                field.update(source_path=path, source_line=line, source_column=column)
        elif kind == 9:
            role = only(key for key in got if key in label)
            addr = got[role]["slot"]
        else:
            require(kind == 4, "unknown call kind")
            role = only(key for key in calls if key in label)
            addr = calls[role]
        field.update(role=role, destination=addr)
        specs.append(field)
    return specs


def companions(out, image, frames, links, got, calls, obj):
    """Require the very definitions referenced by both drop paths to reproduce too."""
    path = HERE.parent / "RE-002-node115-wave20-mono-link/linked-comparison.json"
    old = json.loads(path.read_bytes())
    require(old["target_sha256"] == PREV["DIGEST"], "dying_next census")
    iterator = only(r for r in old["records"] if r["id"].endswith("-2445350"))
    require(iterator["mode"] == "witness" and len(iterator["witnesses"]) >= 2, "Location witnesses")
    objects = [NAME["Object"](p.read_bytes()) for p in sorted(out.glob("entry.*.*.rcgu.o"))
               if p.name.startswith(("entry.entry.", "entry.owner."))]
    result = []
    for marker, va in [("10dying_next", calls["10dying_next"]), ("9drop_slow", got["9drop_slow"]["destination"])]:
        ref = only({name(obj, ref) for s in obj.syms if "drop_in_place" in s[0] and s[2] and s[4] in (155, 210)
                    for _, _, _, ref in obj.rels(s[2]) if marker in name(obj, ref)})
        owner, sym = only((o, s) for o in objects for s in o.syms if s[0] == ref and s[2] and s[1] == 2)
        raw = owner.symbol_bytes(sym)
        require(frames[va]["end"] == va+len(raw) and owner.section(sym[2]) == raw, "dependency FDE")
        specs = []
        for pos, kind, add, target in owner.rels(sym[2]):
            label = name(owner, target)
            if kind == 2:
                # Reuse the prior, disjoint witnesses for the two navigate.rs locations.
                location = owner.section(target[2])
                off, op, shift, file = only(owner.rels(target[2]))
                start = file[3]+shift
                size, line, col = struct.unpack_from("<QII", location, 8)
                path = owner.section(file[2])[start:start+size]
                label = f"{path.decode()}:{line}:{col}"
                dest = only(a for a in iterator["locations"] if read_va(image, a+8, 16) == location[8:])
                require((off, op) == (0, 1) and read_va(image, links[dest], size) == path, "navigation path")
            else:
                require(kind == 9, "dependency GOT")
                dest = only(v["slot"] for key, v in got.items() if key in label)
            specs.append(dict(offset=pos, width=4, kind=kind, addend=add, role=label, destination=dest))
        if marker == "10dying_next":
            fields = [[f[k] for k in ("offset", "kind", "addend", "role")] for f in specs]
            require(fields == iterator["fields"] and sha(raw) == iterator["source_sha256"], "iterator body")
        linked = relocate(raw, va, specs)
        require(read_va(image, va, len(raw)) == linked, "companion mismatch")
        result.append(dict(start=hex(va), source=raw.hex(), length=len(raw), linked_sha256=sha(linked),
                           role=marker, fields=specs, unwind=unwind(image, frames[va], owner, sym, links)))
        print(f"Existing dependency {marker} at {va:#x}, {len(raw)} bytes verified separately")
    return result


def run(out):
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha(image) == PREV["DIGEST"], "node #115 digest")
    links = PREV["relative_relocations"](image)
    sections = {q["name"]: q for q in PREV["sections"](image)}
    frames = {f["start"]: f for f in PREV["fde_extents"](image)[1] if f["section"] == ".text"}
    sizes = defaultdict(list)
    for a, f in frames.items():
        sizes[f["end"]-a].append(a)
    data = diagnostics(image, sections, links)
    insert, calls, refs = anchors(image, frames, links, sections)
    inner = calls["entry..Inner$GT$"]
    require(insert == 0x24252e0 and inner == 0x2438380, "independently located bodies")
    objects = [NAME["Object"](p.read_bytes()) for p in sorted((out / "cg2").glob("entry.entry.*.rcgu.o"))]
    obj = only(o for o in objects if any("OccupiedEntry" in s[0] and s[4] == 242 for s in o.syms))
    syms = [s for s in obj.syms if s[1] == 2 and s[2] and s[4]]
    ids = {}
    before, after, records = bytearray(), bytearray(), []

    def bind(sym, va=None, near=None, panic=None, prior=None):
        raw = obj.symbol_bytes(sym)
        require(sym[3] == 0 and raw == obj.section(sym[2]), "whole compiler function")
        specs = fields(obj, sym, calls, refs["got"], panic)
        candidates = []
        trials = 1
        if near is not None:
            # Select the nearest complete match without looking at the caller's operand.
            trials = len(sizes[len(raw)])
            candidates = [p for p in sizes[len(raw)]
                          if relocate(raw, p, specs) == read_va(image, p, len(raw))]
            va = min(candidates, key=lambda a: abs(a-near))
            require(sum(abs(a-near) == abs(va-near) for a in candidates) == 1, "locality tie")
        require(frames[va]["end"] == va + len(raw), "complete #115 FDE")
        native = read_va(image, va, len(raw))
        placed = relocate(raw, va, specs)
        require(placed == native, f"raw placement {va:#x}")
        if prior:
            require(sha(native) == prior["target_body_sha256"] and prior["end"] == va+len(raw),
                    "prior target digest and extent")
        cfi = unwind(image, frames[va], obj, sym, links)
        controls = []
        for i, field in enumerate(specs):
            wrong = [dict(f) for f in specs]
            bad = field["destination"] + 8
            if field["role"] == "Location":
                bad = panic[1] + (24 if va in STARTS else -24)
            if field["role"] == "message":
                bad = next(m for m in data["strings"] if m != panic[0])
            wrong[i]["destination"] = bad
            mismatch = PREV["compare"](relocate(raw, va, wrong), native, specs)
            require(not mismatch["raw_equal"] and mismatch["relocation_qualified"], "wrong binding")
            controls.append(dict(field=i, destination=bad, differences=mismatch["raw_difference_offsets"]))
        corrupt = bytes([placed[0] ^ 1]) + placed[1:]
        require(not PREV["compare"](corrupt, native, specs)["relocation_qualified"], "opcode control")
        prefix = "node115-fp-occupied" if va == insert else "node115-occupied-drop"
        uid = ids.get(va, f"{prefix}-{va:x}")
        records.append(dict(id=uid, start=hex(va), symbol=sym[0], prior=bool(prior), offset=len(after),
                            length=len(raw), fields=specs, unwind=cfi, source_sha256=sha(raw),
                            sha256=sha(placed), comparison=PREV["compare"](raw, native, specs),
                            near=near, trials=trials, candidates=candidates, wrong_bindings=controls))
        before.extend(raw)
        after.extend(placed)
        print(f"{va:#x} {len(raw)} bytes, {len(specs)} operands, {len(candidates) if near else 1}"
              f"/{trials} placements, LSDA {cfi['lsda'] or '-'}")
        return va

    for marker, near in [("entry..Data$GT$", inner), ("entry..l1_map..L1Map", 0x24253e0),
                         ("entry..Inner$GT$", None)]:
        sym = only(s for s in syms if "drop_in_place" in s[0] and marker in s[0])
        va = bind(sym, va=inner if near is None else None, near=near)
        calls[marker] = va

    # Old census windows without a direct call, plus the old nested replacement.
    old = {}
    for path in CENSUSES:
        census = json.loads((HERE.parent / path).read_bytes())
        require(census["target"]["sha256"] == PREV["DIGEST"], "prior digest")
        targets = {w["start"]: w["target_body_sha256"] for w in census.get("windows", [])}
        for q in census["records"]:
            if q.get("component", "foundation") == "foundation" and (
                    len(q["relocations"]) == 3 or q["start"] == 0x24253e0):
                if targets:
                    ids[q["start"]] = only(w["id"] for w in census["windows"] if w["start"] == q["start"])
                    q = dict(q, target_body_sha256=targets[q["start"]])
                else:
                    ids[q["start"]] = f'node115-fp-w5-foundation-{q["start"]:x}'
                old[q["start"]] = q
    require(len(old) == 19, "occupied census")
    for va in sorted([*old, insert]):
        prior = old.get(va)
        group = max(i for i, base in enumerate(STARTS) if base <= va)
        label = "3get17h" if va in STARTS else ("6insert17h" if va in (
            insert, 0x24253e0, 0x3f1a470, 0x3f1a500, 0x3f1a5a0) else "7get_mut17h")
        sym = only(s for s in syms if "OccupiedEntry" in s[0] and label in s[0] and
                   (sha(obj.symbol_bytes(s)) == prior["source_body_sha256"] if prior else s[4] == 242))
        panic = data["strings"][group], data["triples"][group] + (0 if va in STARTS else 24)
        bind(sym, va=va, panic=panic, prior=prior)

    # The sibling calls pin the shared cleanup but the sibling itself still differs.
    sibling = only(s for s in syms if "9or_insert17h" in s[0])
    rejected = dict(start="0x2424a20", symbol=sibling[0], source=obj.symbol_bytes(sibling).hex(),
                    target_size=frames[0x2424a20]["end"] - 0x2424a20, source_size=sibling[4])
    require((rejected["source_size"], rejected["target_size"]) == (337, 527), "sibling counterexample")
    require(len(records) == len({r["start"] for r in records}) == 23, "distinct FDEs")
    prior_deps = companions(out / "cg2", image, frames, links, refs["got"], calls, obj)
    equal = sum(r["comparison"]["raw_equal_bytes"] for r in records)
    print(f"{len(records)} complete bodies, {equal} raw equal before, {len(after)}/{len(after)} after")
    print(f"{sum(len(r['fields']) for r in records)} wrong bindings and 23 opcode changes rejected")
    print("Excluded 0x2424a20 or_insert, 337 vs 527 bytes")
    report = dict(target_sha256=sha(image), lockfile_sha256=sha((NAME["HERE"] / "Cargo.lock").read_bytes()),
                  compiler=subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).strip(),
                  anchors=refs, diagnostics=data, unlinked_sha256=sha(before), linked_sha256=sha(after),
                  raw_equal_before=equal, bytes=len(after), records=records, companions=prior_deps, rejected=rejected)
    (out / "unlinked.bin").write_bytes(before)
    (out / "linked-code.bin").write_bytes(after)
    (out / "linked-comparison.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build_dir", type=Path)
    dest = parser.parse_args().build_dir.resolve()
    build(dest)
    result = run(dest)
    NAME["verify_replay"](json.loads((HERE / "linked-comparison.json").read_bytes()), result)
    for archive in ("unlinked.bin", "linked-code.bin"):
        require((HERE / archive).read_bytes() == (dest / archive).read_bytes(), archive)
    print("Both compiler archives and the comparison report reproduced")

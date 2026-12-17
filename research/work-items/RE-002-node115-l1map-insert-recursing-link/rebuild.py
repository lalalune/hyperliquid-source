"""Predict the complete inner BTree insertions reached by the L1Map entry witnesses."""
import argparse
from collections import defaultdict
import json
import mmap
from pathlib import Path
import re
import runpy
import struct
import tempfile

import capstone as cs

HERE = Path(__file__).resolve().parent
T = runpy.run_path(str(HERE.parent / "RE-002-node115-sysroot-thin-link/rebuild.py"))
U, S, C, require, digest = [T[k] for k in ("U", "S", "C", "require", "digest")]
PAIRS = "RE-001-node115-l1map-pairs"
PROFILE = "e4b2715ce09aa08f26bbc033ed6caa5fbed1a21ddbca363e4bac2c9043fa59a9"
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def label(o, f):
    n = f[0] or o.sections[f[1]].removeprefix(".text.").removeprefix("unlikely.").removeprefix("cold.")
    return T["canonical"](n)


def stable(name):
    name = re.sub(r"17h[0-9a-f]{16}E$", "17hHASH", name)
    return re.sub(r"anon[.][0-9a-f]{32}[.]", "anon.unit.", name)


def inputs(root, objects, frames, read):
    stored = (root / "linked-comparison.json").read_bytes()
    data = json.loads(stored)
    archived = (root / "helpers.bin").read_bytes()
    require(data["target_sha256"] == S["TARGET"] and data["helpers_sha256"] == digest(archived), "pair archive")
    chosen = [r for r in data["records"] if "12insert_entry17h" in r["symbol"] and r["end"]-r["start"] == 393]
    require(len(chosen) == 14, "original outer callers")
    index = defaultdict(list)
    for path in sorted(objects.glob("probe.probe.*.rcgu.o")):
        src = path.read_bytes()
        o = U["Object"](src)
        for n, i in o.functions.items():
            if "12insert_entry17h" in n or "16insert_recursing17h" in n:
                index[T["canonical"](n)].append((o, i, path))
    witness, sections = {}, {}
    for r in sorted(chosen, key=lambda r: r["start"]):
        v, offset = r["start"], r["source_offset"]
        actual = read(v)
        expected = archived[offset:offset+393]
        require(digest(expected) == r["source_body_sha256"] and len(actual) == 393 and
                digest(actual) == r["target_sha256"] and
                C["compare"](expected, actual, r["relocations"])["relocation_qualified"], "outer witness")
        matches = [(n, o, i) for n, seq in index.items() if n == r["symbol"] for o, i, path in seq
                   if o.section(i) == expected and [t[:3] for t in sorted(o.fields[i])] ==
                   [(f["offset"], f["kind"], f["addend"]) for f in r["relocations"]]]
        names = set()
        for n, o, i in matches:
            for p, k, a, f in sorted(o.fields[i]):
                if k == 4 and "16insert_recursing17h" in label(o, f):
                    names.add(label(o, f))
        require(matches and names and all(len(index[n]) == 1 for n in names), "cross-unit callee definition")
        # The outer unlinked bytes alone have a second alias. Respect the recorded symbol.
        definitions = [index[n][0] for n in sorted(names)]
        require(len({(digest(o.section(i)), tuple((p, k, a, stable(label(o, f))) for p, k, a, f in sorted(o.fields[i])))
                     for o, i, path in definitions}) == 1, "ambiguous definition")
        n, o, i = matches[0]
        sites = {}
        for p, k, a, f in sorted(o.fields[i]):
            sym = label(o, f)
            if k == 4 and "16insert_recursing17h" in sym:
                tag = "inner"
            elif k == 4 and "drop_in_place" in sym and f[1] == 0:
                tag = "external_drop"
            elif k == 9 and "18handle_alloc_error" in sym:
                tag = "allocation_error"
            elif k == 2 and sym.endswith(".4"):
                tag = "location"
            else:
                continue
            require(tag not in sites and a == -4 and expected[p:p+4] == bytes(4), "outer field")
            sites[tag] = dict(offset=p, kind=k, symbol=stable(sym),
                              destination=v+p-a+struct.unpack_from("<i", actual, p)[0])
        require(len(sites) == 4, "caller references " + hex(v))
        t = sites["inner"]["destination"]
        callee = sorted(names)[0]
        obj, j, path = index[callee][0]
        require(t not in sections and frames[t]["end"] == t + len(obj.section(j)) and len(obj.section(j)) == 4184,
                "unique callee extent")
        sections[t] = (obj, j, path, callee, v)
        witness[v] = dict(start=v, length=393, source_sha256=digest(expected), sha256=digest(actual),
                          source_symbol=r["symbol"], references=sites)
    require(sections.keys().isdisjoint(witness) and len(sections) == 14, "disjoint FDEs")
    return sections, witness, digest(stored), digest(archived)


def signature(q, read):
    raw = read(q)
    ops = list(MD.disasm(raw, q))
    if not ops or ops[-1].address + ops[-1].size != q+len(raw):
        return None
    first = next((op for op in ops[:6] if op.mnemonic == "mov" and len(op.operands) == 2 and
                  op.operands[1].type == cs.x86.X86_OP_MEM and
                  op.operands[1].mem.base == cs.x86.X86_REG_RDI), None)
    if first is None:
        return None
    calls, immediates = [], []
    for op in ops:
        if op.mnemonic in ("call", "jmp"):
            operand = op.operands[0]
            if operand.type == cs.x86.X86_OP_IMM:
                target = operand.imm
            elif operand.type == cs.x86.X86_OP_MEM and operand.mem.base == cs.x86.X86_REG_RIP:
                target = op.address + op.size + op.disp
            else:
                continue
            if not q <= target < q+len(raw):
                calls.append(target)
        if op.mnemonic in ("imul", "shl", "shr", "add", "sub", "and") and op.operands[-1].type == cs.x86.X86_OP_IMM:
            immediates.append(op.operands[-1].imm)
    return first.operands[1].mem.disp, (tuple(calls), tuple(immediates))


def cleanups(witnesses, frames, read):
    # Pair cleanup of the element with cleanup of the tuple that stores it after a 24-byte prefix.
    by_length = defaultdict(list)
    for v, f in frames.items():
        by_length[f["end"]-v].append(v)
    grouped, evidence = defaultdict(list), {}
    for w in witnesses.values():
        q = w["references"]["external_drop"]["destination"]
        displacement, key = signature(q, read)
        require(displacement == 0 and len(key[0]) >= 2, "drop body")
        extent = len(read(q))
        require(extent in (155, 171, 297), "cleanup family")
        length = 298 if extent == 297 else extent
        candidates = tuple(t for t in sorted(by_length[length]) if abs(q-t) < 0x20000 and
                           signature(t, read) == (24, key))
        require(candidates, "missing tuple")
        grouped[candidates].append(q)
        evidence[q] = dict(length=extent, sha256=digest(read(q)), outside=key[0], constants=key[1],
                           tuple_candidates=[dict(start=t, length=length, sha256=digest(read(t))) for t in candidates])
    for candidates, elements in grouped.items():
        if len(candidates) == len(elements):
            targets = candidates
            method = "unique" if len(candidates) == 1 else "parallel section order"
        else:
            require(len(elements) == 1 and len(candidates) == 2, "unused tuple variants")
            targets = tuple(t for t in candidates if t > elements[0])
            require(len(targets) == 1, "no unique following tuple")
            method = "sole following section"
        for q, t in zip(sorted(elements), targets, strict=True):
            evidence[q].update(tuple=t, method=method)
    return evidence


def payloads(o, i, resolver):
    groups = {}
    for p, k, a, f in sorted(o.fields[i]):
        if k != 2:
            continue
        ordinal = int(label(o, f).split(".")[-1])
        positions = T["options"](resolver, o, k, f)
        raw = o.section(f[1])
        require(positions and a == -4, "no matching payload")
        item = dict(candidates=positions, size=len(raw), source_sha256=digest(raw))
        if o.sections[f[1]].startswith(".data.rel.ro."):
            require(len(raw) == 24, "location")
            item.update(line=int.from_bytes(raw[16:20], "little"), column=int.from_bytes(raw[20:], "little"))
        require(groups.setdefault(ordinal, item) == item, "data identity")
    return groups


def locations(groups, anchor):
    # The compiler ordinal identifies the assertion message or its associated source Location.
    # Use the nearest copy to the external caller's node.rs location for every source coordinate.
    result = {}
    for n in (1, 6, 7, 8, 10, 11, 12, 14):
        ordered = sorted((abs(q-anchor), q) for q in groups[n]["candidates"])
        require(ordered[0][0] <= 9*24 and ordered[0][0] < ordered[1][0], "location neighbors")
        result[n] = ordered[0][1]
    require([result[n]-anchor for n in sorted(result)] == [-24, 24, 48, 72, 144, 168, 192, 216], "location block")
    for n in (5, 9, 13):
        literals, sites = groups[n]["candidates"], groups[n+1]["candidates"]
        require(len(literals) == len(sites), "literal and location counts")
        result[n] = literals[sites.index(result[n+1])]
    result[2], = groups[2]["candidates"]
    return result


def generate(root, objects, prior, image):
    require(digest(image) == S["TARGET"], "wrong #115 ELF")
    links = prior["PREV"]["relative_relocations"](image)
    frames = {f["start"]: f for f in prior["PREV"]["fde_extents"](image)[1] if f["section"] == ".text"}
    text, = [s for s in C["sections"](image) if s["name"] == ".text"]
    shift = text["offset"] - text["address"]

    def read(v):
        return image[v+shift:frames[v]["end"]+shift]

    sections, witnesses, source_doc, body_archive = inputs(root, objects, frames, read)
    cleanup = cleanups(witnesses, frames, read)
    earlier = (T["HERE"] / "linked-comparison.json").read_bytes()
    imports = json.loads(earlier)
    std, thin = [(U[k] / "census.json").read_bytes() for k in ("STD", "THIN")]
    require(imports["target_sha256"] == S["TARGET"] and imports["census_sha256"] == digest(thin) and
            imports["sysroot_sha256"] == digest(std), "fixed bindings")
    anchors = U["anchor_table"](json.loads(std), json.loads(thin))
    require(all(r["start"] not in sections for packet, r in anchors.values()), "measured symbol anchor")
    fixed = imports["fixed_bindings"]
    resolver = U["Resolver"](image, anchors, lambda r: read(r["start"]), fixed["_Unwind_Resume"])
    for name, q in fixed.items():
        if name.startswith("_rjem_"):
            require(links.get(q) is not None, "allocator binding")
            resolver.slots[name] = [q]

    sample, index, path, _, _ = next(iter(sections.values()))
    groups = payloads(sample, index, resolver)
    parent_location, = [i for i, n in enumerate(sample.sections)
                        if n.startswith(".data.rel.ro.anon.") and T["canonical"](n).endswith(".4")]
    location_body = sample.section(parent_location)
    require(len(location_body) == 24 and struct.unpack_from("<II", location_body, 16) == (670, 9),
            "insert_entry location")
    parent_candidates = resolver.options(sample, 2, ("", parent_location, 0, 0))
    groups[4] = dict(size=24, source_sha256=digest(location_body), candidates=parent_candidates,
                     line=670, column=9)
    errors = {r["references"]["allocation_error"]["destination"] for r in witnesses.values()}
    error_slot, = errors
    require(links.get(error_slot) in frames, "allocation failure GOT")
    plans, order, object_map = {}, {}, {}
    for t, (o, i, path, sym, v) in sorted(sections.items()):
        source = o.section(i)
        require(source == sample.section(index) and o is sample and index == i, "single inner specialization")
        sites = witnesses[v]["references"]
        anchor = sites["location"]["destination"]
        require(anchor in parent_candidates, "unqualified caller Location")
        order.setdefault(anchor, locations(groups, anchor))
        first = sites["external_drop"]["destination"]
        selected, fields, details, bindings = {}, [], [], []
        for p, k, a, f in sorted(o.fields[i]):
            n = label(o, f)
            require(a == -4 and k in (2, 4, 9) and source[p:p+4] == bytes(4), "inner relocation")
            key = k, n
            if key not in selected:
                if k == 2:
                    q = order[anchor][int(n.split(".")[-1])]
                    method = "data block"
                elif k == 4 and n != "_Unwind_Resume":
                    require("drop_in_place" in n, "unknown cleanup")
                    if stable(n) == sites["external_drop"]["symbol"]:
                        require("$RP$" not in n, "unexpected tuple")
                        q, method = first, "caller cleanup"
                    else:
                        require("$RP$" in n, "expected tuple")
                        q, method = cleanup[first]["tuple"], "tuple cleanup"
                elif k == 9 and "18handle_alloc_error" in n:
                    q, method = error_slot, "caller error slot"
                elif n in fixed:
                    q, method = fixed[n], "import or allocator"
                    if n in ("memcpy", "memmove"):
                        require(resolver.slots[n] == [q], "named import")
                else:
                    options = T["options"](resolver, o, k, f)
                    require(len(options) == 1, "symbol " + n)
                    q, method = options[0], "sysroot GOT"
                selected[key] = len(bindings)
                bindings.append(q)
                details.append(dict(method=method, symbol=stable(n), address=q))
            fields.append((p, k, a, selected[key]))
        require(len(fields) == 57, "field count")
        linked = U["place"](source, fields, t, bindings)
        if path not in object_map:
            owner = prior["NAME"]["Object"](path.read_bytes())
            native, = [s for s in owner.syms if s[1] == 2 and s[2] == i and s[4] == len(source)]
            require(owner.symbol_bytes(native) == source, "object cross-check")
            object_map[path] = owner, native
        plans[t] = source, linked, fields, bindings, details, sym, v, object_map[path]

    code, records = bytearray(), []
    for t, (source, linked, fields, bindings, details, symbol, v, (owner, native)) in plans.items():
        target = read(t)
        require(linked == target, "unmasked mismatch " + hex(t))
        wrong = []
        for j in range(len(bindings)):
            alt = list(bindings)
            alt[j] += 8
            bad = U["place"](source, fields, t, alt)
            wrong.append(sum(x != y for x, y in zip(bad, target)))
        require(all(wrong) and linked != image[t+shift+1:t+shift+1+len(source)], "binding or shift control")
        alternate = []
        element = witnesses[v]["references"]["external_drop"]["destination"]
        for candidate in cleanup[element]["tuple_candidates"]:
            j, = [j for j, d in enumerate(details) if d["method"] == "tuple cleanup"]
            if candidate["start"] != bindings[j]:
                alt = list(bindings)
                alt[j] = candidate["start"]
                bad = U["place"](source, fields, t, alt)
                changed = sum(x != y for x, y in zip(bad, target))
                require(changed, "discarded tuple unexpectedly matches")
                alternate.append(dict(address=alt[j], mismatches=changed))
        unwind = prior["profile"](image, frames[t], owner, native, links)
        records.append(dict(id=f"node115-l1map-recursion-{t:x}", start=t, end=t+len(linked),
                            source_symbol=symbol, dependency="rust-alloc", fields=fields,
                            source_sha256=digest(source), offset=len(code), length=len(linked),
                            sha256=digest(linked), witness=v, references=details, bindings=bindings,
                            candidate_count=1, before_raw_equal_bytes=sum(x == y for x, y in zip(source, target)),
                            wrong_binding_mismatches=wrong[0], wrong_per_reference=wrong,
                            rejected_tuple_controls=alternate, unwind=unwind))
        code.extend(linked)
    report = dict(mode="linked", target_sha256=S["TARGET"], linked_sha256=digest(code), bytes=len(code),
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  pair_report_sha256=source_doc, pair_archive_sha256=body_archive,
                  imports_sha256=digest(earlier), external_anchors=resolver.used,
                  payloads=groups, data_bindings=order, witnesses=witnesses, cleanups=cleanup)
    return {"linked-code.bin": bytes(code), "linked-comparison.json": (json.dumps(report, indent=2) + "\n").encode(),
            "source-code.bin": sample.section(index)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--objects", type=Path)
    parser.add_argument("--evidence-root", type=Path, default=HERE.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    root = args.evidence_root.resolve() / PAIRS
    script = root / "rebuild.py"
    require(digest(script.read_bytes()) == PROFILE, "L1Map source replay")
    prior = runpy.run_path(str(script))
    with tempfile.TemporaryDirectory() as tmp, S["NODE"].open("rb") as fh:
        objects = args.objects or Path(tmp)
        if not args.objects:
            prior["build"](objects)
        with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as image:
            outputs = generate(root, objects.resolve(), prior, image)
    for name, data in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, name + " differs")
        print(digest(data), name)


if __name__ == "__main__":
    main()

"""Reconstruct twenty #115 alloc insertions using disjoint wrap and cleanup callers."""
import argparse
from bisect import bisect_right
from collections import defaultdict
from functools import lru_cache
import json
import mmap
from pathlib import Path
import runpy
import struct
import tempfile

import capstone as cs

HERE = Path(__file__).resolve().parent
PREV = HERE.parent / "RE-002-node115-l1map-helper-bindings-link"
R = runpy.run_path(str(PREV / "rebuild.py"))
A, C, PAIRS, PROFILE, require, digest, place = [R[k] for k in
    ("A", "C", "PAIRS", "PROFILE", "require", "digest", "place")]


def index(image, frames, measured):
    text, = [s for s in C["sections"](image) if s["name"] == ".text"]
    shift = text["offset"] - text["address"]
    sizes = {v: f["end"]-v for v, f in frames.items()}
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True

    def body(v):
        require(v not in measured, "measured queue used as a witness")
        return image[v+shift:v+shift+sizes[v]]

    @lru_cache(None)
    def inspect(v):
        ins = list(md.disasm(body(v), v))
        require(ins[-1].address+ins[-1].size == v+sizes[v], "incomplete witness")
        calls, offsets, constants = [], [], []
        for x in ins:
            if x.mnemonic in ("call", "jmp") and x.operands[0].type == cs.x86.X86_OP_IMM:
                dest = x.operands[0].imm
                if dest in sizes and not v <= dest < v+sizes[v]:
                    calls.append((x.address-v, dest))
            for op in x.operands:
                if op.type == cs.x86.X86_OP_MEM and op.mem.base == cs.x86.X86_REG_RDI:
                    offsets.append(op.mem.disp)
                if op.type == cs.x86.X86_OP_IMM and x.mnemonic not in ("call", "jmp"):
                    constants.append(op.imm)
        return calls, offsets, constants

    def references(choices):
        starts = sorted(sizes)
        refs = defaultdict(list)
        # Skip the entire measured ranges before decoding even candidate displacements.
        rest = sorted(measured)
        begin = text["address"]
        for limit in [*rest, text["address"]+text["size"]]:
            raw = image[begin+shift:limit+shift]
            for opcode in (b"\xe8", b"\xe9"):
                p = raw.find(opcode)
                while 0 <= p <= len(raw)-5:
                    pc = begin+p
                    q = pc+5+struct.unpack_from("<i", raw, p+1)[0]
                    if q in choices:
                        t = starts[bisect_right(starts, pc)-1]
                        if pc+5 <= t+sizes[t] and (pc-t, q) in inspect(t)[0]:
                            refs[q].append(dict(start=t, instruction=pc-t, length=sizes[t],
                                                sha256=digest(body(t))))
                    p = raw.find(opcode, p+1)
            begin = limit+sizes.get(limit, 0)
        return refs

    return sizes, body, inspect, references


def wrap_copies(measured, inputs, index_data, fixed):
    sizes, body, inspect, references = index_data
    templates, candidates, clean = {}, {}, {}
    for v in sorted(measured):
        obj, sym, _, fields = inputs[v]
        a, b = [s for _, _, _, s in obj.rels(sym[2])][1:3]
        require("9wrap_copy17h" in fields[1][3] == fields[2][3] and a == b, "wrap_copy reference")
        raw = obj.symbol_bytes(a)
        fs = [(p, k, add, s[0]) for p, k, add, s in obj.rels(a[2])]
        require(fs and all(k == 9 and name == "memmove" for _, k, _, name in fs), "wrap_copy roles")
        name = digest(raw)
        if name not in templates:
            templates[name] = {}
            for t, n in sizes.items():
                if n != len(raw):
                    continue
                code = place(t, raw, fs, [fixed["memmove"]]*len(fs))
                if code == body(t):
                    templates[name][t] = digest(code)
        candidates[v] = sorted(t for t in templates[name] if abs(t-v) < 0x80000)
        require(candidates[v], "no local wrap definition")
        for t in candidates[v]:
            clean[t] = dict(source_sha256=name, sha256=templates[name][t], length=len(raw))
    refs = references(clean)
    for t, record in clean.items():
        record["outside_references"] = refs[t]
        # Separate dispatch/remove users pair a queue shift with a tree operation.
        evidence = {}
        for site in refs[t]:
            caller = site["start"]
            if sizes[caller] not in (302, 579, 934):
                continue
            edges = [(p, q) for p, q in inspect(caller)[0] if sizes[q] == 267]
            if edges:
                evidence[caller] = edges
        record["paired_tree_calls"] = evidence
    return candidates, clean


def cleanups(measured, partial, inputs, index_data):
    sizes, body, inspect, _ = index_data
    groups, refs = defaultdict(list), {}
    for v, r in sorted(measured.items()):
        if not any("drop" in f["symbol"] for f in r["relocations"]):
            continue
        tree = r["dispatch"]["tree"]
        parent = partial[tree]
        obj, sym, raw, fields = inputs[tree]
        pos, = [p for p, k, _, name in fields if "drop" in name and p == 356]
        require(pos in [f["offset"] for f in parent["relocations"]] and sizes[tree] == len(raw) == 393,
                "separate unresolved tree cleanup field")
        element, = [t for p, t in inspect(tree)[0] if p == pos-1]
        n = sizes[element]
        targets = tuple(t for _, t in inspect(element)[0])
        require(n in (155, 171, 297) and targets and inspect(element)[1][:3] == [0, 8, 16],
                "element cleanup shape")
        refs[v] = dict(tree=tree, tree_sha256=digest(body(tree)), field=pos, element=element,
                       element_sha256=digest(body(element)), length=n, targets=targets)
        groups[v >> 20, n, targets].append((element, v))

    growth_aliases = {}
    for (region, n, targets), group in sorted(groups.items()):
        # The 56-byte pair carries its value at +24. Exclude other element strides.
        choices = {}
        for t, size in sizes.items():
            if size not in (308, 388) or t >> 20 != region or abs(t-group[0][1]) >= 0x40000:
                continue
            calls, offsets, constants = inspect(t)
            if constants.count(56) < 2 or not set(targets) <= {dest for _, dest in calls}:
                continue
            for p, q in calls:
                if sizes[q] != n+int(n == 297):
                    continue
                edges, access, _ = inspect(q)
                if tuple(z for _, z in edges) == targets and access[:3] == [24, 32, 40]:
                    choices[q] = dict(caller=t, length=size, instruction=p, sha256=digest(body(t)),
                                      tuple_sha256=digest(body(q)))
        require(len(choices) == len(group) and len(group) in (1, 2), f"cleanup ranks {group}")
        for rank, ((element, v), q) in enumerate(zip(sorted(group), sorted(choices))):
            refs[v].update(cleanup=q, candidates=choices, rank=rank)
            key = n, len(group), rank
            if region == 0x24:
                require(key not in growth_aliases, "ambiguous first group")
                growth_aliases[key] = v
            elif measured[v]["bindings"][0] is None:
                alias = growth_aliases[key]
                require(measured[v]["source_symbol"] == measured[alias]["source_symbol"] and
                        measured[v]["dispatch"]["shape"] == measured[alias]["dispatch"]["shape"],
                        "cross-region dispatch")
                refs[v]["alias"] = alias
    return refs


def generate(root, objects, prior, image):
    require(digest(image) == A["TARGET"], "node #115 target")
    doc, rows, inputs, entries = R["load"](root, objects, prior)
    links = prior["PREV"]["relative_relocations"](image)
    frames = {r["start"]: r for r in prior["PREV"]["fde_extents"](image)[1] if r["section"] == ".text"}
    comparison, proof, archive = [(PREV / f).read_bytes() for f in
                                  ("partial-comparison.json", "linked-comparison.json", "partial-code.bin")]
    data = json.loads(comparison)
    original = json.loads(proof)
    require(data["target_sha256"] == A["TARGET"] and data["parent_sha256"] == doc
            and data["witnesses_sha256"] == digest(proof) and data["linked_sha256"] == digest(archive),
            "partial helper provenance")
    partial = {r["start"]: r for r in data["records"]}
    measured = {v: r for v, r in partial.items() if any("9wrap_copy17h" in f["symbol"]
                                                       for f in r["relocations"])}
    require(len(measured) == 20, "remaining wrap references")
    view = index(image, frames, measured)
    fixed = json.loads((R["G"]["HERE"] / "linked-comparison.json").read_bytes())["fixed_bindings"]
    options, copies = wrap_copies(measured, inputs, view, fixed)
    refs = cleanups(measured, partial, inputs, view)

    plans = {}
    for v, r in sorted(measured.items()):
        obj, sym, raw, fields = inputs[v]
        at = r["offset"]
        before = place(v, raw, fields, r["bindings"])
        require(archive[at:at+len(raw)] == before and digest(before) == r["sha256"], "earlier fields")
        use_tree = v in refs and refs[v]["length"] in (155, 171)
        possible = [t for t in options[v] if (bool(copies[t]["paired_tree_calls"]) if use_tree
                                                else not copies[t]["outside_references"])]
        require(len(possible) == 1, f"ambiguous external users {v:x}")
        w, = possible
        slots = r["bindings"].copy()
        slots[1:3] = [w, w]
        if v in refs:
            cleanup = refs[v]
            if "alias" in cleanup:
                slots[0] = measured[cleanup["alias"]]["bindings"][0]
                require(links[slots[0]] == original["growth_checks"][str(cleanup["alias"])]["target"],
                        "reused growth entry")
            j, = [j for j, f in enumerate(fields) if "drop" in f[3]]
            slots[j] = cleanup["cleanup"]
        require(all(slots), "missing binding")
        plans[v] = place(v, raw, fields, slots), slots, use_tree

    archive, sources, records = bytearray(), bytearray(), []
    for v, (linked, slots, use_tree) in plans.items():
        obj, sym, raw, fields = inputs[v]
        r = measured[v]
        native = prior["read_va"](image, v, frames[v]["end"]-v)
        require(linked == native and digest(linked) == r["target_sha256"] and
                prior["read_va"](image, v+1, len(raw)) != linked, f"complete placement {v:x}")

        def diff(other):
            return sum(a != b for a, b in zip(place(v, raw, fields, other), native))

        wrong, alternatives = [], []
        for i, q in enumerate(slots):
            alt = slots.copy()
            alt[i] += 8
            wrong.append(diff(alt))
        for t in options[v]:
            if t == slots[1]:
                continue
            alt = slots.copy()
            alt[1:3] = [t, t]
            alternatives.append(dict(method="alternate wrap", address=t, differences=diff(alt)))
        if v in refs:
            for candidate in refs[v]["candidates"]:
                if candidate == refs[v]["cleanup"]:
                    continue
                alt = slots.copy()
                alt[slots.index(refs[v]["cleanup"])] = candidate
                alternatives.append(dict(method="swapped cleanup", address=candidate, differences=diff(alt)))
        require(all(wrong) and all(t["differences"] for t in alternatives), "negative controls")
        unwind = prior["profile"](image, frames[v], obj, sym, links)
        require(unwind == r["unwind"], "earlier unwind")
        records.append(dict(id=r["id"], start=v, end=v+len(raw), length=len(raw), source_symbol=r["source_symbol"],
                            source_sha256=digest(raw), source_offset=len(sources), offset=len(archive),
                            dependency="rust-alloc", fields=fields, bindings=slots, sha256=digest(linked),
                            before_raw_equal_bytes=r["before_raw_equal_bytes"], partial_equal_bytes=r["raw_equal_bytes"],
                            placements_added=len(r["relocations"]), wrap_candidates=options[v],
                            method="paired tree" if use_tree else "sole unused local copy",
                            wrong_binding_mismatches=sum(wrong), wrong_per_reference=wrong,
                            rejected_alternatives=alternatives, unwind=unwind))
        sources.extend(raw)
        archive.extend(linked)
    report = dict(target="node115", target_sha256=A["TARGET"], source_sha256=digest(sources), bytes=len(archive),
                  linked_sha256=digest(archive), raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records),
                  partial_equal_bytes=sum(r["partial_equal_bytes"] for r in records), records=records,
                  previous_sha256=digest(comparison), witnesses=refs, wrap_copies=copies)
    return {"source-code.bin": bytes(sources), "linked-code.bin": bytes(archive),
            "linked-comparison.json": (json.dumps(report, indent=2)+"\n").encode()}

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
    with tempfile.TemporaryDirectory() as tmp, (C["ROOT"] / C["TARGET"]).open("rb") as fh:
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

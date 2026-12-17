"""Independently link node #115 RawVec and VecDeque growth via disjoint cleanup references."""
import argparse
from collections import defaultdict
from functools import lru_cache
import json
from pathlib import Path
import runpy
import struct
import tempfile

import capstone as cs

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-002-node115-vecdeque-growth-link"
G = runpy.run_path(str(BASE / "rebuild.py"))
A, C, require, digest = (G[k] for k in ("A", "C", "require", "digest"))
RAW = {0x169c890, 0x2e8d9a0, 0x43bbfe0, 0x43bd400, 0x59629a0}
GROW = {0x455e240, 0x455e680, 0x45609b0, 0x45610f0, 0x57fd020,
        0x57ff370, 0x5800720, 0x5800ce0, 0x5800e10}


def predict(options, incoming, frames, body, exclude):
    """Cross-index indirect users by the external edges of their direct cleanup calls."""
    wanted = set().union(*options.values(), *(set(incoming[v]) for v in GROW))
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True

    @lru_cache(None)
    def edges(v):
        require(v not in exclude, "measured FDE in disjoint witnesses")
        result = []
        end = v
        for x in md.disasm(body(v), v):
            end = x.address + x.size
            if x.mnemonic not in ("call", "jmp"):
                continue
            op = x.operands[0]
            if op.type == cs.x86.X86_OP_IMM:
                target = op.imm
            elif op.type == cs.x86.X86_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP:
                target = end + x.disp
            else:
                continue
            if not v <= target < frames[v]:
                result.append((x.address - v, target))
        return result if end == frames[v] else []

    def possible(v):
        # Prefilter only. The full instruction decode establishes the actual edge.
        b = body(v)
        i = b.find(b"\xff")
        while 0 <= i <= len(b) - 6:
            if b[i + 1] in (0x15, 0x25) and v + i + 6 + struct.unpack_from("<i", b, i + 2)[0] in wanted:
                return True
            i = b.find(b"\xff", i + 1)
        return False

    sites = defaultdict(list)
    for v, end in frames.items():
        if v in exclude or not 256 <= end - v <= 2048 or not possible(v):
            continue
        for pos, q in edges(v):
            if q not in wanted:
                continue
            for off, y in edges(v):
                n = frames.get(y, y) - y
                if n not in (139, 155, 171, 297, 298) or y in exclude or not edges(y):
                    continue
                signature = n, tuple(t for _, t in edges(y))
                sites[q].append((signature, y, v, pos, off))

    def describe(q, site):
        (n, refs), y, v, pos, off = site
        return dict(caller=v, length=frames[v] - v, sha256=digest(body(v)), got_instruction=pos,
                    slot=q, direct_instruction=off, cleanup=y, cleanup_length=n,
                    cleanup_sha256=digest(body(y)), targets=refs)

    rejected = {}
    groups = defaultdict(list)
    witnesses = {}
    ranks = {}
    for v in sorted(GROW):
        front = [(q, s) for q in incoming[v] for s in sites[q]]
        signatures = {s[0] for _, s in front}
        matches = {q: [r for r in sites[q] if r[0] in signatures] for q in sorted(options[v])}
        matches = {q: ss for q, ss in matches.items() if ss}
        require(len(matches) in (1, 2), f"cleanup candidates for {v:x}")
        groups[tuple(matches)].append(v)
        shared = set.intersection(*({s[0] for s in ss} for ss in matches.values()))
        require(shared, "no common cleanup signature")
        ranks[v] = (min(s[1] for _, s in front if s[0] in shared),
                    {q: min(s[1] for s in ss if s[0] in shared) for q, ss in matches.items()})
        witnesses[v] = dict(incoming=[describe(q, s) for q, s in front],
                            matching={q: [describe(q, r) for r in ss] for q, ss in matches.items()},
                            first_shared_cleanup=ranks[v][0], raw_cleanups=ranks[v][1])
    predicted = {}
    for slots, group in groups.items():
        require(len(slots) == len(group), "ambiguous cleanup rank")
        order = ranks[group[0]][1]
        require(all(ranks[v][1] == order for v in group)
                and len({ranks[v][0] for v in group}) == len(set(order.values())) == len(slots),
                "repeated cleanup order")
        for v, q in zip(sorted(group, key=lambda t: ranks[t][0]), sorted(slots, key=order.get)):
            predicted[v] = q
            rejected[v] = [other for other in slots if other != q]
    return predicted, rejected, witnesses


def generate(deps, cc):
    node = (C["ROOT"] / C["TARGET"]).read_bytes()
    require(digest(node) == A["TARGET"], "node #115 target")
    census = (A["COLL"] / "census.json").read_bytes()
    evidence = (BASE / "linked-comparison.json").read_bytes()
    previous = json.loads(evidence)
    require(previous["target_sha256"] == A["TARGET"] and previous["census_sha256"] == digest(census),
            "earlier growth proof")
    rows = [r for r in json.loads(census)["windows"]
            if r["source_symbol"].startswith((G["RAW"], G["GROW"], G["PUSH"]))]
    growth = {r["start"]: r for r in rows if r["source_symbol"].startswith(G["GROW"])}
    require(len(rows) == 286 and len(growth) == 205 and GROW <= growth.keys(), "collection census")
    templates = G["sources"](deps, rows)
    wrapper = A["rallocx_wrapper"](deps, cc)
    fixed, allocators, incoming, frames, body, _ = G["target"](node, wrapper)
    require(fixed == previous["fixed_bindings"] and allocators == previous["allocator_helpers"]
            and digest(wrapper) == previous["rallocx_object_sha256"], "fixed allocator and import slots")

    finish = defaultdict(list)
    known = defaultdict(list)
    helpers = {}
    for key, ref in previous["finish_grow"].items():
        v, name = int(key), ref["symbol"]
        require(v not in RAW | GROW, "held-out finish_grow")
        code = G["place"](templates[name], v, fixed)
        require(code == body(v) and digest(code) == ref["sha256"], "finish_grow FDE")
        finish[name].append(v)
    for key, ref in previous["grow_one"].items():
        v = int(key)
        require(sorted(incoming[v]) == ref["got"], "RawVec relative pointers")
        for name in ref["aliases"]:
            raw, fields = templates[name]
            dest = fields[0][3]
            require(len(fields) == 2 and fields[1][3] == G["ERROR"], "RawVec edges")
            choices = sorted((abs(v - t), t) for t in finish[dest])
            require(len(choices) == 1 or choices[0][0] != choices[1][0], "ambiguous finish_grow")
            target = choices[0][1]
            if v in RAW:
                require(v not in helpers, "multiple raw specializations")
                helpers[v] = (name, target, [t for _, t in choices])
            else:
                placed = G["place"]((raw, fields), v, fixed, target)
                require(placed == body(v) and digest(placed) == ref["sha256"], "RawVec helper FDE")
            known[name].append(v)
    require(len(previous["finish_grow"]) == 38 and len(previous["grow_one"]) == 85
            and helpers.keys() == RAW, "growth helper set")
    options = G["choices"](templates, known, incoming, G["GROW"])
    candidates = {v: options[growth[v]["source_body_sha256"]] for v in GROW}
    selected, rejected, witnesses = predict(candidates, incoming, frames, body,
                                            {r["start"] for r in rows} | RAW)
    predictions = {}
    for v, (name, target, choices) in helpers.items():
        predictions[v] = dict(id=f"node115-rawvec-grow-{v:x}", source_symbol=name,
                              method="nearest verified finish_grow", options=choices, binding=target)
    for v, q in selected.items():
        aliases = candidates[v][q]
        name = growth[v]["source_symbol"]
        if name not in aliases:
            name = aliases[0]
        require(digest(templates[name][0]) == growth[v]["source_body_sha256"], "growth source")
        predictions[v] = dict(id=growth[v]["id"], source_symbol=name, all_matching_symbols=aliases,
                              method="cleanup order" if rejected[v] else "unique cleanup",
                              options=sorted(candidates[v]), binding=q)

    records, linked, source = [], bytearray(), bytearray()
    for v, entry in sorted(predictions.items()):
        tpl = raw, fields = templates[entry["source_symbol"]]
        bindings = {f[3]: fixed.get(f[3], entry["binding"]) for f in fields}
        code = G["place"](tpl, v, bindings)
        native = body(v)
        require(code == native, f"complete FDE comparison {v:x}")
        before = sum(a == b for a, b in zip(raw, native))
        if v in GROW:
            require(growth[v]["target_body_sha256"] == digest(code) and
                    growth[v]["raw_equal_bytes"] == before, "original comparison")
        else:
            require(digest(code) == previous["grow_one"][str(v)]["sha256"], "original raw anchor")

        def diff(other):
            return sum(a != b for a, b in zip(other, native))

        controls = [diff(G["place"](tpl, v, {**bindings, name: slot + 8}))
                    for name, slot in bindings.items()]
        swapped = [diff(G["place"](tpl, v, fixed, slot)) for slot in rejected.get(v, [])]
        require(all(controls + swapped), "wrong binding silently matched")
        records.append(dict(**entry, dependency="rust-alloc", start=v, length=len(raw),
                            offset=len(linked), source_offset=len(source), source_sha256=digest(raw),
                            sha256=digest(code), fields=fields, bindings=bindings,
                            before_raw_equal_bytes=before, wrong_per_reference=controls,
                            wrong_binding_mismatches=sum(controls), swapped_cleanup_mismatches=swapped))
        source.extend(raw)
        linked.extend(code)
    require(len(records) == 14 and len(linked) == 1816, "growth cohort")
    report = dict(target_sha256=A["TARGET"], target="node115", census_sha256=digest(census),
                  anchors_sha256=digest(evidence), linked_sha256=digest(linked), bytes=len(linked),
                  source_sha256=digest(source), raw_equal_before=sum(r["before_raw_equal_bytes"]
                                                                    for r in records),
                  witnesses=witnesses, records=records)
    return {"source-code.bin": source, "linked-code.bin": linked,
            "linked-comparison.json": (json.dumps(report, indent=2) + "\n").encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deps", type=Path)
    parser.add_argument("--cc", default="gcc")
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        deps = args.deps or G["rebuild"](Path(tmp))
        result = generate(deps.resolve(), args.cc)
    for name, data in result.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, f"{name} differs")
        print(digest(data), name)


if __name__ == "__main__":
    main()

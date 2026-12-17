"""Verify Wave 20 allocator, deque growth, drain and cloning bodies in node #115."""
import argparse
from collections import defaultdict
from itertools import product
import json
from pathlib import Path
import runpy
import struct
import tempfile

HERE = Path(__file__).resolve().parent
D = runpy.run_path(str(HERE.parent / "RE-002-node115-wave20-deque-link/rebuild.py"))
R = runpy.run_path(str(HERE.parent / "RE-002-node115-sort-reverse-link/rebuild.py"))
Q = runpy.run_path(str(HERE.parent / "RE-002-node115-wave20-vec-cleanup-link/rebuild.py"))
U, W, A, C, V, digest, require = [D[n] for n in ("U", "W", "A", "C", "V", "digest", "require")]
RAW, GROW, FINISH, ERROR, WRAP = [D[n] for n in ("RAW", "GROW", "FINISH", "ERROR", "WRAP")]
RESERVE = A["RESERVE"].split("17h")[0] + "17h"
CLONE = "_ZN91_$LT$alloc..collections..vec_deque..VecDeque$LT$T$C$A$GT$$u20$as$u20$core..clone..Clone$GT$5clone17h"
DRAIN = "_ZN98_$LT$alloc..collections..vec_deque..drain..Drain$LT$"
ADD = "_RNvNtNtCsgEmfK2I1SDS_4core9panicking11panic_const24panic_const_add_overflow"
PATH = "/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/core/src/iter/adapters/enumerate.rs:141"


def definitions(root, deps):
    docs, rows = W["inputs"](root)
    prior = (V["HERE"] / "linked-comparison.json").read_bytes()
    held = {r["caller"] for r in json.loads(prior)["witnesses"]}
    selected = [(w, r, key, raw) for band, w, r, key, raw in rows if band == "b"
                and r["source_symbol"].startswith((RAW, GROW, RESERVE, DRAIN, CLONE))]
    omitted = [w["id"] for w, *_ in selected if w["start"] in held]
    require(len(omitted) == 1, "held-out growth caller")
    # Bind every STT_FUNC alias to the relocation section of its owning ELF section.
    wanted = {r["source_symbol"] for _, r, *_ in selected}
    members = {}
    for path in sorted(deps.glob("*hl_w20_unb_bin*.rcgu.o")):
        obj = path.read_bytes()
        if not obj.startswith(b"\x7fELF") or b"alloc" not in obj:
            continue
        functions, owners = [], set()
        for names, code, geo in C["object_functions_xindex"](obj):
            names = [D["canonical"](s) for s in names]
            if not any(n in wanted or n.startswith((FINISH, RAW, WRAP)) or
                       "join_head_and_tail_wrapping" in n or "drop_in_place" in n and "VecDeque" in n for n in names):
                continue
            owners.update(names)
            functions.append((names, code, geo))
        named = A["names_by_function"](obj, owners)
        unnamed = {n for n, fields in named.items() if any(not f[3] for f in fields)}
        unnamed.update("unlikely." + n for n in sorted(unnamed))
        resolved = R["local_sections"](obj, unnamed) if unnamed else {}
        local = {(D["canonical"](n), p): D["canonical"](t) for (n, p), t in resolved.items()}
        for names, code, geo in functions:
            matches = sorted(set(names) & named.keys())
            if not matches:
                continue
            owner, = matches
            if any(not n and (owner, p) not in local for p, k, a, n in named[owner]):
                continue
            fields = [(p, k, a, n or local[owner, p]) for p, k, a, n in named[owner]]
            require([f[:3] for f in fields] == sorted(geo), "alias relocation geometry")
            for n in names:
                value = (code, fields, owner)
                require(members.setdefault(n, value) == value, "conflicting definitions")
    work = {}
    for w, r, key, raw in selected:
        if w["start"] in held:
            continue
        name = r["source_symbol"]
        code, fields, _ = members[name]
        require(w["dependency"] == "rust-alloc" and raw == code and
                tuple(f[:3] for f in fields) == key[1], "original Wave 20 section")
        require(all(k in (4, 9) and a == -4 and n and raw[p:p+4] == bytes(4)
                    for p, k, a, n in fields), "object field " + w["id"])
        work[w["start"]] = w, r, code, fields
    require(len(work) == 38, "source scope")
    return work, members, dict(inputs=docs, earlier_sha256=digest(prior), excluded=omitted)


def locations(members, work, frames, body, slots, fixed):
    sizes, evidence, starts = defaultdict(list), {}, {}
    for v, end in sorted(frames.items()):
        if v not in work:
            sizes[end-v].append(v)
    needed = {n for w, r, raw, fields in work.values() for _, _, _, n in fields if n not in fixed}
    lower = {n for n in needed if n.startswith((RESERVE, RAW))}
    joins = {n for n in needed if "join_head_and_tail_wrapping" in n}
    base, = joins
    alternatives = sorted(n for n, (raw, fs, owner) in members.items()
                          if "join_head_and_tail_wrapping" in n and raw == members[base][0] and
                          [f[:3] for f in fs] == [f[:3] for f in members[base][1]])
    wraps = {members[n][1][0][3] for n in alternatives}
    extra = {n for n, (_, _, owner) in members.items() if n.startswith(RAW) and n == owner}
    first = {f[3] for n in lower | extra for f in members[n][1] if f[3].startswith(FINISH)}
    first.update(wraps)
    first.update(n for n in needed if "drop_in_place" in n)
    for group in (first, lower | extra, alternatives):
        for name in sorted(group):
            raw, fields, owner = members[name]
            direct = {f[3] for f in fields} - fixed.keys()
            if direct:
                helper, = direct
                require(helper in starts, "unknown nested helper")
            hits = []
            for v in sizes[len(raw)]:
                choices = [None]
                if direct:
                    choices = starts[helper] if helper.startswith(WRAP) else D["nearest"](starts[helper], v)
                for choice in choices:
                    binding = {helper: choice} if direct else {}
                    linked = U["place"](raw, fields, v, {**fixed, **binding})
                    if linked == body(v):
                        hits.append(dict(start=v, sha256=digest(linked), nested=binding, slots=slots.get(v, [])))
            starts[name] = [entry["start"] for entry in hits]
            evidence[name] = dict(owner=owner, source_sha256=digest(raw), length=len(raw), fields=fields, hits=hits)
    return starts, evidence, alternatives


def clone_pools(tmp, node, frames, body, work, fixed):
    candidates = []
    clones = {v for v, (_, r, _, _) in work.items() if r["source_symbol"].startswith(CLONE)}
    for v, end in sorted(frames.items()):
        if v in work or not (256 <= end-v <= 304 or 480 <= end-v <= 864):
            continue
        if not any(0 < c - v <= 1 << (20 if end-v <= 304 else 24) for c in clones):
            continue
        raw = body(v)
        opcode, dest = (b"\xff\x25", fixed[Q["FREE"]]) if end-v <= 304 else (b"\xff\x15", fixed[ADD])
        if any(raw[i:i+2] == opcode and v+i+6+struct.unpack_from("<i", raw, i+2)[0] == dest
               for i in range(len(raw)-5)):
            candidates.append((v, raw))
    _, _, _, locations, _, _ = C["load_node115_elf"](node)
    cleanups, folds = {}, {}
    for v, seq in Q["L"]["decode"](tmp, candidates):
        refs = []
        for p, b, op in seq:
            if len(b) in (6, 7) and "%rip" in op:
                ref = v + p + len(b) + struct.unpack_from("<i", b, len(b)-4)[0]
                refs.append((v+p, ref, op.split()[0]))
        targets = [s for _, s, _ in refs]
        entry = dict(sha256=digest(body(v)), length=len(body(v)), references=refs)
        if len(body(v)) <= 304:
            if targets == [fixed[Q["FREE"]]] * 3 and [op for _, _, op in refs] == ["mov", "jmp", "mov"]:
                cleanups[v] = entry
        elif (len(targets) in (7, 8) and targets[:4] == [fixed["_rjem_malloc"], fixed["memcpy"]] * 2 and
              locations.get(targets[4]) == PATH and targets[5] == fixed[ADD] and set(targets[6:]) == {fixed[ERROR]}):
            folds[v] = dict(**entry, location=PATH)
    return cleanups, folds


def growth_layouts(tmp, members, evidence):
    # The clone harness emits RawVec wrappers with identical element widths at distinct alignments.
    groups = defaultdict(list)
    items = [(name, members[name][0]) for name in sorted(evidence) if name.startswith(RAW)]
    for name, seq in Q["L"]["decode"](tmp, items):
        refs = members[name][1]
        fields = [p for p, k, _, n in refs if n.startswith(FINISH) and k == 4]
        require(len(fields) == 1, "grow_one call")
        seen = [(p, b, op) for p, b, op in seq if p < fields[0] - 1]
        align = [(p, b) for p, b, op in seen if op.startswith("mov") and b[:2] == b"\x41\xb8" and len(b) == 6]
        sizes = [(p, b) for p, b, op in seen if op.startswith("mov") and b[:2] == b"\x41\xb9" and len(b) == 6]
        if len(align) != 1 or len(sizes) != 1:
            continue
        (pos, b), = align
        align_value = int.from_bytes(b[2:], "little")
        width = int.from_bytes(sizes[0][1][2:], "little")
        raw = members[name][0]
        require(align_value in (1, 2, 4, 8, 16) and width % align_value == 0, "RawVec layout arguments")
        evidence[name].update(alignment=align_value, element_width=width, argument_pc_offset=pos)
        groups[raw[:pos], raw[pos+6:], tuple(refs)].append(name)
    return {n: group for group in groups.values() for n in group}


def compare(work, starts, evidence, joins, cleanups, folds, layouts, fixed, slots, read, metadata):
    results = {mode: (bytearray(), []) for mode in ("linked", "finite")}
    release_order = sorted(work, key=lambda v: (not work[v][1]["source_symbol"].startswith((RAW, RESERVE)), v))
    for va in release_order:
        w, r, raw, fields = work[va]
        name = r["source_symbol"]
        unknown = list(dict.fromkeys(n for _, _, _, n in fields if n not in fixed))
        opts, rule, baseline = {}, "finite", {}
        if name.startswith((RAW, RESERVE)):
            helper, = unknown
            opts[helper] = D["nearest"](starts[helper], va)
            rule = "nearest complete finish_grow"
        elif name.startswith(GROW):
            helper, = unknown
            specific = sorted(s for v in starts[helper] for s in slots.get(v, ()))
            permitted = layouts.get(helper, [helper])
            opts[helper] = sorted({s for n in permitted for v in starts[n] for s in slots.get(v, ())})
            nearest = D["nearest"](starts[helper], va)
            if nearest and len(slots.get(nearest[0], [])) == 1:
                opts[helper] = slots[nearest[0]]
                rule = "nearest complete grow_one with a single slot"
            baseline = dict(specific_slots=specific, eligible_aliases=permitted)
        elif name.startswith(DRAIN):
            helper, = unknown
            opts[helper] = sorted({v for n in joins for v in starts[n]})
            baseline = dict(specific_joins=starts[helper])
        else:
            reserve, attempt, fold, drop = unknown
            require(reserve.startswith(RESERVE) and "8try_fold" in attempt and "4fold" in fold and
                    "drop_in_place" in drop and len(fields) == 13, "clone references")
            opts[reserve] = [v for v in starts[reserve] if abs(v-va) < 1 << 22]
            opts[attempt] = [v for v, entry in folds.items() if 0 < va-v < 1 << 24 and
                             len(entry["references"]) == 7]
            opts[fold] = [v for v in folds if 0 < va-v < 1 << 24]
            opts[drop] = [v for v in cleanups if 0 < va-v < 1 << 20]
            baseline = dict(nearest_reserve=D["nearest"](starts[reserve], va), specific_drops=starts[drop])
        require(all(opts.values()) and list(opts) == unknown, "candidate pools " + w["id"])
        target = read(w)
        trials, hits = 0, []
        for values in product(*opts.values()):
            if name.startswith(CLONE) and values[2] >= values[1]:
                continue
            trial = dict(zip(unknown, values))
            trials += 1
            if U["place"](raw, fields, va, {**fixed, **trial}) == target:
                hits.append(trial)
        require(len(hits) == 1, f"{w['id']} matches {len(hits)} of {trials}")
        selected, = hits
        if name.startswith(GROW):
            baseline["specific_match"] = selected[helper] in baseline["specific_slots"]
        elif name.startswith(DRAIN):
            baseline["specific_match"] = selected[helper] in baseline["specific_joins"]
        elif name.startswith(CLONE):
            baseline["specific_match"] = selected[drop] in baseline["specific_drops"]
            baseline["nearest_match"] = selected[reserve] in baseline["nearest_reserve"]
        linked = U["place"](raw, fields, va, {**fixed, **selected})
        before = sum(a == b for a, b in zip(raw, target))
        require(linked == target and digest(linked) == w["target_body_sha256"] and before == r["raw_equal_bytes"],
                "raw bytes")
        controls = {}
        for n in unknown:
            different = U["place"](raw, fields, va, {**fixed, **selected, n: fixed["memcmp"]})
            controls[n] = sum(a != b for a, b in zip(different, target))
        require(all(controls.values()), "control not detected")
        mode = "finite" if rule == "finite" else "linked"
        require((trials == 1) == (mode == "linked"), "independence")
        archive, records = results[mode]
        records.append(dict(id=w["id"], dependency=w["dependency"], source_symbol=name, fields=fields,
                            source_sha256=digest(raw), offset=len(archive), length=len(raw), sha256=digest(linked),
                            before_raw_equal_bytes=before, method=rule, baseline=baseline, binding=selected,
                            options=opts, candidate_count=trials, wrong_binding_mismatches=controls[unknown[0]],
                            wrong_per_symbol=controls))
        archive.extend(linked)
        if name.startswith((RAW, RESERVE)):
            # These lower-level exact predictions can support later callers in this same replay.
            for alias, item in evidence.items():
                if item["owner"] != evidence[name]["owner"]:
                    continue
                starts[alias].append(va)
                starts[alias].sort()
                item["hits"].append(dict(start=va, sha256=digest(linked), nested=selected,
                                         slots=slots.get(va, []), prior_row=w["id"]))
    answers = {}
    for mode, (code, records) in results.items():
        report = dict(target_sha256=A["TARGET"], mode=mode, records=records, bytes=len(code),
                      linked_sha256=digest(code), raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records))
        if mode == "linked":
            report.update(metadata, helpers=evidence, joins=joins, cleanups=cleanups, folds=folds)
        else:
            report["witness_report_sha256"] = digest(answers["linked-comparison.json"])
        answers[mode + "-code.bin"] = bytes(code)
        answers[mode + "-comparison.json"] = (json.dumps(report, indent=2) + "\n").encode()
    return answers


def generate(root, deps, cc):
    node = (C["ROOT"] / C["TARGET"]).read_bytes()
    require(digest(node) == A["TARGET"], "wrong node #115")
    wrapper = A["rallocx_wrapper"](deps, cc)
    fixed, allocator, slots, frames, body, read = V["target"](node, wrapper)
    anchors = U["anchor_table"](*(json.loads((U[n] / "census.json").read_bytes()) for n in ("STD", "THIN")))
    # This alias lives in identical_sources instead of the primary symbol table.
    owner = "_RNvNtNtCsgEmfK2I1SDS_4core3num14overflow_panic3add"
    packet, anchor = anchors[owner]
    require(packet == U["STD"] and ADD in {s["symbol"] for s in anchor["identical_sources"]},
            "addition panic alias")
    anchors[ADD] = packet, anchor
    resolver = U["Resolver"](node, anchors, read, fixed["_Unwind_Resume"])
    fixed[ADD], = resolver.slots[resolver.verify_anchor(ADD)]
    work, members, metadata = definitions(root, deps)
    require(all(frames[v] == w["end"] for v, (w, *_) in work.items()), "FDE boundaries")
    starts, evidence, joins = locations(members, work, frames, body, slots, fixed)
    with tempfile.TemporaryDirectory() as tmp:
        layouts = growth_layouts(Path(tmp), members, evidence)
        cleanups, folds = clone_pools(Path(tmp), node, frames, body, work, fixed)
    metadata.update(wrapper_sha256=digest(wrapper), allocator_helpers=allocator,
                    anchors=resolver.used, fixed_bindings=fixed)
    return compare(work, starts, evidence, joins, cleanups, folds, layouts, fixed, slots, read, metadata)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deps", type=Path)
    parser.add_argument("--evidence-root", type=Path, default=HERE.parent)
    parser.add_argument("--cc", default="gcc")
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    root = args.evidence_root.resolve()
    with tempfile.TemporaryDirectory() as tmp:
        deps = args.deps or W["build"](root / W["CENSUS"].format("b") / "harness", Path(tmp))
        outputs = generate(root, deps.resolve(), args.cc)
    for name, blob in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(blob)
        else:
            require((HERE / name).read_bytes() == blob, name + " differs")
        print(digest(blob), name)


if __name__ == "__main__":
    main()

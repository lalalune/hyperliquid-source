"""Rebuild Wave 20 VecDeque insert and growth calls in complete Rust sections."""
import argparse
from collections import defaultdict
from itertools import product
import json
from pathlib import Path
import re
import runpy
import shutil
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
M = runpy.run_path(str(HERE.parent / "RE-002-node115-wave20-mono-link/rebuild.py"))
V = runpy.run_path(str(HERE.parent / "RE-002-node115-vecdeque-growth-link/rebuild.py"))
U, W, MONO, A, S, C = (M[k] for k in ("U", "W", "MONO", "A", "S", "C"))
digest, require, place = U["digest"], U["require"], U["place"]
INSERT, WRAP = (V["VEC"] + k + "17h" for k in ("10insert_mut", "9wrap_copy"))
FINISH, RAW, GROW, ERROR = (V[k] for k in ("FINISH", "RAW", "GROW", "ERROR"))
L1 = HERE.parent / "RE-002-node115-l1map-alloc-targets"


def select(root):
    _, original = M["select"](root)
    possible = set(original["outside"])
    packet = root / MONO
    doc = json.loads((packet / "windows.json").read_bytes())
    source = (packet / "bodies.bin").read_bytes()
    prior = (V["HERE"] / "linked-comparison.json").read_bytes()
    held = {t["caller"] for t in json.loads(prior)["witnesses"]}
    rows, skipped = [], []
    for x, r in zip(doc["windows"], doc["records"], strict=True):
        if x["id"] not in possible or not r["symbol"].startswith((INSERT, GROW, RAW)):
            continue
        if r["start"] in held:
            skipped.append(x["id"])
            continue
        start = r["source_offset"]
        raw = source[start:start + r["end"] - r["start"]]
        require(digest(raw) == x["source"]["body_sha256"] == r["source_body_sha256"]
                and x["source"]["offset"] == start and r["build"] == "cg16" and
                r["dependency"] == "rust-alloc", "Wave 20 source")
        rows.append((x, r, raw))
    require((len(rows), len(skipped)) == (158, 13), f"cohort {len(rows)} {len(skipped)}")
    return rows, dict(mono_sha256=original["mono_sha256"], l1_sha256=original["l1_sha256"],
                      growth_sha256=digest(prior), excluded_earlier_witnesses=skipped)


def witnesses(read):
    table = json.loads((L1 / "comparisons.json").read_bytes())
    code = (L1 / "bodies.bin").read_bytes()
    result = []
    for r in table["new_windows"]:
        if not r["symbol"].startswith(INSERT):
            continue
        va, target = r["start"], read(r)
        start = r["source_offset"]
        raw = code[start:start + len(target)]
        require(digest(raw) == r["source_body_sha256"] and
                C["compare"](raw, target, r["relocations"])["relocation_qualified"], "L1Map caller")
        pos = [f["offset"] for f in r["relocations"] if f["kind"] == 2 and f["addend"] == -4]
        require(len(pos) == 2 and all(raw[p:p + 4] == bytes(4) for p in pos), "L1Map PC32")
        values = [va + p + 4 + struct.unpack_from("<i", target, p)[0] for p in pos]
        result.append(dict(id=r["id"], va=va, offsets=pos, values=values, source_sha256=digest(raw)))
    require(len(result) == 12, "L1Map coverage")
    return result


def canonical(name):
    return re.sub(r"\.llvm\.\d+$", "", name.removeprefix(".text.").removeprefix("unlikely."))


def sources(deps):
    members = {}
    for p in sorted(deps.glob("hl_w20_sm_bin-*.rcgu.o")):
        blob = p.read_bytes()
        if not blob.startswith(b"\x7fELF") or b"alloc" not in blob:
            continue
        o = U["Object"](blob)
        for name, i in o.functions.items():
            n = canonical(name)
            if n.startswith((INSERT, WRAP, RAW, FINISH, GROW)):
                require(n not in members, "multiple definitions " + n)
                members[n] = o, i
    return members


def template(members, name):
    o, i = members[name]
    raw = o.section(i)
    fields = []
    for p, k, add, ref in sorted(o.fields[i]):
        require(add == -4 and raw[p:p + 4] == bytes(4), "Rust field")
        fields.append((p, k, add, canonical(ref[0] or o.sections[ref[1]])))
    return raw, fields


def nearest(hits, va):
    ls = sorted((abs(x - va), x) for x in hits)
    if ls and (len(ls) == 1 or ls[0][0] < ls[1][0]):
        return [ls[0][1]]
    return []


def link_helpers(members, names, fixed, slots, sizes, body):
    # Bottom-up whole-section comparisons. Every GOT slot has a RELATIVE addend.
    found = {}
    evidence = {}

    def match(name):
        if name in found:
            return found[name]
        raw, fs = template(members, name)
        refs = [f[3] for f in fs]
        if name.startswith(FINISH):
            require(set(refs) == {"_rjem_realloc", "_rjem_rallocx", "_rjem_mallocx", "_rjem_malloc"},
                    "allocator calls")
        elif name.startswith(RAW):
            require(len(refs) == 2 and refs[0].startswith(FINISH) and refs[1] == ERROR, "raw growth")
        elif name.startswith(GROW):
            require(refs[0].startswith(RAW) and refs[1:] == ["memmove", "memcpy"], "deque growth")
        else:
            require(name.startswith(WRAP) and set(refs) == {"memmove"}, "wrap imports")
        dep = refs[0] if name.startswith((RAW, GROW)) else None
        inner = match(dep) if dep else []
        hits = []
        for va in sizes[len(raw)]:
            if name.startswith(GROW) and va not in slots:
                continue
            options = nearest(inner, va) if name.startswith(RAW) else inner if dep else [None]
            for val in options:
                linked = place(raw, fs, va, {**fixed, dep: val})
                if linked == body(va):
                    hits.append(dict(va=va, binding=val, sha256=digest(linked), slots=slots.get(va, [])))
                    break
        evidence[name] = dict(source_sha256=digest(raw), fields=fs, matches=hits)
        if name.startswith((RAW, GROW)):
            found[name] = sorted(s for hit in hits for s in hit["slots"])
        else:
            found[name] = [hit["va"] for hit in hits]
        return found[name]

    for name in sorted(names):
        match(name)
    return found, evidence


def data_refs(members, name, resolver, fixed, data):
    o, i = members[name]
    refs = []
    for p, kind, _, ref in sorted(o.fields[i]):
        n = canonical(ref[0] or o.sections[ref[1]])
        if kind == 2:
            section = o.section(ref[1])
            if not refs:
                require(section == b"index out of bounds", "bounds literal")
            else:
                require(len(section) == 24 and struct.unpack_from("<II", section, 16) == (2431, 9),
                        "VecDeque Location")
            values = resolver.options(o, kind, ref)
            require(values and data.setdefault(n, values) == values, "data choices")
            refs.append(n)
        elif n in resolver.anchors:
            addr, = resolver.options(o, kind, ref)
            require(fixed.setdefault(n, addr) == addr, "sysroot helper")
    return refs


def generate(root, deps, extra, cc):
    node = S["NODE"].read_bytes()
    require(digest(node) == S["TARGET"], "node #115")
    rows, meta = select(root)
    wrapper = A["rallocx_wrapper"](deps, cc)
    fixed, helpers, slots, frames, body, read = V["target"](node, wrapper)
    sizes = defaultdict(list)
    for va, end in frames.items():
        sizes[end - va].append(va)
    anchors = U["anchor_table"](*(json.loads((U[k] / "census.json").read_bytes()) for k in ("STD", "THIN")))
    resolver = U["Resolver"](node, anchors, read, fixed["_Unwind_Resume"])
    prior = witnesses(read)
    require(not {p["va"] for p in prior} & {r["start"] for _, r, _ in rows}, "witness overlap")
    members = sources(deps)
    additional = sources(extra)
    require(additional, "missing layout probe objects")
    data, sources_by_name, needed, extension = {}, {}, set(), defaultdict(list)
    for _, r, raw in rows:
        name = r["symbol"]
        compiled, fields = template(members, name)
        require(compiled == raw and [f[:3] for f in fields] ==
                [(f["offset"], f["kind"], f["addend"]) for f in r["relocations"] if f["width"] == 4],
                "compiler object")
        refs = data_refs(members, name, resolver, fixed, data)
        callees = list(dict.fromkeys(n for _, k, _, n in fields if k != 2 and n not in fixed))
        require(callees and all(n.startswith((FINISH, RAW, GROW, WRAP)) for n in callees), "named calls")
        needed.update(callees)
        sources_by_name[name] = fields, refs, callees
    for name in sorted(n for n in needed if n.startswith(GROW)):
        raw, fs = template(members, name)
        for n in sorted(k for k in additional if k.startswith(GROW)):
            candidate, fields = template(additional, n)
            if candidate == raw and [f[:3] for f in fs] == [f[:3] for f in fields]:
                extension[name].append(n)
    known, original = link_helpers(members, needed, fixed, slots, sizes, body)
    alternate, variants = link_helpers(additional, {n for ns in extension.values() for n in ns},
                                       fixed, slots, sizes, body)
    predictions = {}
    for x, r, raw in rows:
        name, va = r["symbol"], r["start"]
        fields, refs, callees = sources_by_name[name]
        neighbors = [p for p in prior if abs(p["va"] - va) < 65536] if refs else []
        observed = ()
        if refs:
            observed, = {tuple(p["values"]) for p in neighbors}
            require(len(neighbors) >= 2 and len(refs) == 2 and
                    all(v in data[n] for n, v in zip(refs, observed)), "anchors disagree")
        options, expanded = [], []
        for n in callees:
            ch = known[n]
            if n.startswith(FINISH):
                ch = nearest(ch, va)
            if n.startswith(WRAP):
                ch = [h for h in ch if 0 < h - va < 1 << 20]
            options.append(ch)
            expanded.append(sorted(set(ch).union(*(alternate[s] for s in extension[n]))))
        predictions[va] = (fields, refs, observed, neighbors, callees, options, expanded)

    output = {"linked": (bytearray(), []), "finite": (bytearray(), [])}
    failures, misses = [], []
    for x, r, raw in sorted(rows, key=lambda row: row[0]["start"]):
        name, va = r["symbol"], r["start"]
        fields, refs, observed, neighbors, callees, options, expanded = predictions[va]
        base = {**fixed, **dict(zip(refs, observed))}
        target = read(x)
        before = sum(a == b for a, b in zip(raw, target))
        require(before == r["raw_equal_bytes"] < len(raw), "baseline")
        for layout, values in (("original", options), ("expanded", expanded)):
            trial = {place(raw, fields, va, {**base, **dict(zip(callees, v))}): v for v in product(*values)}
            require(len(trial) <= 2048, "finite bound")
            if target in trial:
                break
            misses.append(dict(id=x["id"], layout=layout, candidates=values,
                               trials=len(trial), trials_sha256=digest(b"".join(sorted(trial)))))
        else:
            failures.append(x["id"])
            continue
        label = "linked" if len(trial) == 1 and layout == "original" else "finite"
        bindings = {**base, **dict(zip(callees, trial[target]))}
        linked = place(raw, fields, va, bindings)
        wrong = place(raw, fields, va, {**bindings, callees[0]: fixed["memcmp"]})
        require(linked == target and wrong != target, "raw comparison or control")
        archive, records = output[label]
        records.append(dict(id=x["id"], dependency=r["dependency"], source_symbol=name,
                            source_sha256=digest(raw), fields=fields, locations=observed,
                            witnesses=[p["va"] for p in neighbors], layout=layout,
                            candidates=len(trial), options=values, bindings=dict(zip(callees, trial[target])),
                            offset=len(archive), length=len(linked), sha256=digest(linked),
                            before_raw_equal_bytes=before, control_binding=fixed["memcmp"],
                            wrong_binding_mismatches=sum(a != b for a, b in zip(wrong, target))))
        archive.extend(linked)
    require((len(output["linked"][1]), len(output["finite"][1]), len(misses)) == (33, 125, 15)
            and not failures, "incomplete placement or missing alternate layout build")
    files = {}
    for label, (archive, records) in output.items():
        report = dict(target_sha256=S["TARGET"], linked_sha256=digest(archive), bytes=len(archive),
                      fixed_bindings=fixed, anchors=resolver.used, data=data,
                      raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records))
        if label == "linked":
            report.update(selection=meta, witnesses=prior, allocator_helpers=helpers,
                          wrapper_sha256=digest(wrapper), original_helpers=original)
        else:
            report.update(layout_aliases=extension, alternate_helpers=variants,
                          misses=misses, unresolved=failures)
        report["records"] = records
        files[label + "-code.bin"] = bytes(archive)
        files[label + "-comparison.json"] = (json.dumps(report, indent=2) + "\n").encode()
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-root", type=Path, default=HERE.parent)
    parser.add_argument("--objects", type=Path)
    parser.add_argument("--alternate", type=Path)
    parser.add_argument("--cc", default="gcc")
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    root = args.evidence_root.resolve()
    with tempfile.TemporaryDirectory() as tmp:
        harness = root / MONO / "harness"
        inputs = []
        for obj, name in ((args.objects, "original"), (args.alternate, "alternate")):
            out = obj or Path(tmp) / name
            if not obj:
                h = harness
                if name == "alternate":
                    h = Path(tmp) / "harness"
                    shutil.copytree(harness, h)
                    shutil.copyfile(HERE / "layouts.rs", h / "lib_sm/src/lib.rs")
                subprocess.run(["sh", str(h / "build.sh"), "16", str(out)], check=True)
            inputs.append(out / "cg16" / W["TRIPLE"] / "release/deps")
        files = generate(root, *inputs, args.cc)
    for name, blob in files.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(blob)
        else:
            require((HERE / name).read_bytes() == blob, name + " differs")
        print(digest(blob), name)


if __name__ == "__main__":
    main()

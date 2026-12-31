"""Derive node #115 Rust sysroot placements from other references to the same symbols."""
import argparse
from collections import defaultdict
from itertools import product
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess

HERE = Path(__file__).resolve().parent
T = runpy.run_path(str(HERE.parent / "RE-002-node115-sysroot-thin-link/rebuild.py"))
W = runpy.run_path(str(HERE.parent / "RE-002-node115-wave20-alloc-drop-link/rebuild.py"))
U, S, C, require, digest = [T[n] for n in ("U", "S", "C", "require", "digest")]
HOLD = {0x167e150, 0x167f3d0, 0x1688d50, 0x5c689a0, 0x5c888b0, 0x5ca9340, 0x5cab3b0, 0x5cad2d0}
WAVE = {0x5c73300, 0x5c73ef0, 0x5c740a0, 0x5c74d60}


class Resolver(U["Resolver"]):
    def verify_anchor(self, name):
        packet, row = self.anchors[name]
        if row["start"] not in self.reserved:
            return super().verify_anchor(name)
        # Within the cohort, take only the original symbol-to-FDE assignment.
        # Complete bytes of any measured callees must pass their own comparisons below.
        self.internal[name] = row["start"]
        return row["start"]


def reference(kind, member, obj, ref):
    sym, i, value, size = ref
    n = sym or obj.sections[i].removeprefix(".text.").removeprefix("unlikely.").removeprefix("cold.")
    n = T["canonical"](n)
    require(n, "unnamed reference")
    return (kind, member, n, value, size) if n.startswith(".") else (kind, n)


def definitions(root, members, std, reserved):
    rows = {}
    for r in std["records"]:
        if r["start"] not in reserved:
            continue
        w = dict(r, id=f"node115-std-{r['start']:x}")
        geometry = [(f["offset"], f["kind"], f["addend"]) for f in r["relocations"]]
        rows[w["start"]] = w, r["member"], r["symbol"], r["source_body_sha256"], geometry
    docs, wave = W["inputs"](root)
    for band, w, r, key, raw in wave:
        if band != "b" or w["start"] not in WAVE:
            continue
        name = r["source_symbol"]
        member, = [m for m, obj in members.items() if name in obj.functions and obj.section(obj.functions[name]) == raw]
        rows[w["start"]] = w, member, name, key[0], list(key[1])
    require(set(rows) == reserved | WAVE, "original input cohort")
    result = {}
    for va, (w, member, name, sha, geo) in sorted(rows.items()):
        obj = members[member]
        i = obj.functions[name]
        code = obj.section(i)
        fs = sorted(obj.fields[i])
        require(len(code) == w["end"] - va and digest(code) == sha and [f[:3] for f in fs] == geo,
                "rlib code and field geometry")
        require(all(k in (2, 4, 9) and code[p:p+4] == bytes(4) for p, k, a, ref in fs), "source operands")
        fields = [(p, k, a, reference(k, member, obj, ref)) for p, k, a, ref in fs]
        refs = {f[3]: field[3] for f, field in zip(fields, fs)}
        result[va] = w, member, name, code, fields, refs
    return result, docs


def partition(rows, members, resolver):
    missing, seen = defaultdict(set), defaultdict(set)
    for va, (_, member, _, _, _, refs) in rows.items():
        if va in WAVE:
            continue
        for key, ref in refs.items():
            seen[key].add(va)
            if not T["options"](resolver, members[member], key[0], ref):
                missing[va].add(key)
    possible = {v for v, unknown in missing.items() if all(len(seen[k]) > 1 for k in unknown)}
    require(len(possible) == 55 and HOLD <= possible and len(missing) == 140, "source partition")
    return (possible - HOLD) | WAVE


def witness_table(rows, measured, read, ranges):
    table, evidence = defaultdict(list), {}
    for va, (w, member, name, raw, fields, _) in rows.items():
        if va in measured:
            continue
        original = read(w)
        require(digest(original) == w["target_body_sha256"] and
                C["compare"](raw, original, w["relocations"])["relocation_qualified"], "witness geometry")
        for p, kind, a, key in fields:
            target = va + p + struct.unpack_from("<i", original, p)[0] - a
            if kind == 9:
                lo, hi = ranges[".got"]
                require(lo <= target < hi and target % 8 == 0, "GOT field")
            table[key].append((va, p, target))
        evidence[va] = dict(length=len(original), sha256=digest(original), source_symbol=name,
                            source_sha256=digest(raw), member=member)
    return table, evidence


def ordinal(key):
    if len(key) == 5 and key[0] == 2:
        m = re.fullmatch(r"([.]rodata|[.]data[.]rel[.]ro)[.][.]Lanon[.]([0-9a-f]+)[.](\d+)", key[2])
        if m:
            return (key[1], m[1], m[2]), int(m[3])


def select(key, obj, ref, options, witnesses, resolver):
    observed = witnesses.get(key, ())
    entries = sorted({q for v, p, q in observed})
    if len(options) == 1:
        return options, dict(method="unique import, anchor or payload")
    if len(entries) == 1:
        require(not options or entries[0] in options, "witness outside payload choices")
        return entries, dict(method="disjoint symbol uses", sites=observed)
    require(options, "missing independent options " + str(key))
    if key[0] == 2 and obj.sections[ref[1]] == ".rodata.str1.1":
        non_suffix = [q for q in options if q == resolver.ro_va or resolver.ro[q - resolver.ro_va - 1] == 0]
        if len(non_suffix) == 1:
            return non_suffix, dict(method="start of NUL-delimited literal")
    if item := ordinal(key):
        family, idx = item
        lower, upper = {}, {}
        for other, sites in witnesses.items():
            tag = ordinal(other)
            if not tag or tag[0] != family or len({q for _, _, q in sites}) != 1:
                continue
            order = tag[1]
            if order != idx:
                (lower if order < idx else upper)[order] = dict(key=other, sites=sites)
        if lower:
            left = lower[max(lower)]
            lo = left["sites"][0][2]
            right = upper[min(upper)] if upper else None
            permitted = [q for q in options if q > lo and (not right or q < right["sites"][0][2])]
            if permitted:
                return [min(permitted)], dict(method="next payload in local section order", lower=left, upper=right)
    return options, dict(method="finite payload search")


def generate(root, libdir):
    node = S["NODE"].read_bytes()
    require(digest(node) == S["TARGET"], "node #115")
    earlier = (U["HERE"] / "linked-comparison.json").read_bytes()
    prior = json.loads(earlier)
    std_data, thin_data = [(U[k] / "census.json").read_bytes() for k in ("STD", "THIN")]
    require(prior["target_sha256"] == S["TARGET"] and prior["census_sha256"] == digest(std_data)
            and prior["thinlto_sha256"] == digest(thin_data), "prior census evidence")
    std, thin = json.loads(std_data), json.loads(thin_data)
    reserved = {int(n.rsplit("-", 1)[1], 16) for n in prior["deferred"]}
    members = U["objects"](libdir, std)
    rows, docs = definitions(root, members, std, reserved)
    frames = {f["start"]: f["end"] for f in C["fde_extents"](node)[1] if f["section"] == ".text"}
    ranges = {s["name"]: (s["address"], s["address"]+s["size"]) for s in C["sections"](node)}
    require(all(frames[v] == w["end"] for v, (w, *_) in rows.items()), "FDE extents")
    anchors = U["anchor_table"](std, thin)
    for row in std["records"]:
        for alias in row.get("identical_sources", ()):
            anchors.setdefault(alias["symbol"], (U["STD"], row))
    read, _, fixed = S["index_node"](node)
    resolver = Resolver(node, anchors, read, fixed["_Unwind_Resume"])
    resolver.reserved, resolver.internal = reserved | WAVE, {}
    measured = partition(rows, members, resolver)
    witnesses, evidence = witness_table(rows, measured, read, ranges)
    require(measured.isdisjoint(evidence) and len(measured) == 51, "witness partition")
    prepared = {}
    resolver.used.clear()
    resolver.internal.clear()
    used = set()
    for v in sorted(measured):
        w, member, name, raw, fields, refs = rows[v]
        obj, labels, bindings, details = members[member], {}, [], []
        for key, ref in refs.items():
            options = T["options"](resolver, obj, key[0], ref)
            choices, why = select(key, obj, ref, options, witnesses, resolver)
            for observation in (why, why.get("lower"), why.get("upper")):
                if observation:
                    used.update(t for t, p, q in observation.get("sites", []))
            labels[key] = len(bindings)
            bindings.append(choices)
            details.append(dict(key=key, input_choices=options, choices=choices, **why))
        mapped = [(p, k, a, labels[key]) for p, k, a, key in fields]
        prepared[v] = (mapped, bindings, details)
    require(used <= evidence.keys() and measured.isdisjoint(r["va"] for r in resolver.used.values()),
            "witness or external anchor overlap")
    results = {mode: (bytearray(), []) for mode in ("linked", "finite")}
    failures = []
    for v, (fields, bindings, details) in prepared.items():
        w, member, name, raw, _, _ = rows[v]
        trials = {U["place"](raw, fields, v, values): values for values in product(*bindings)}
        target = read(w)
        if target not in trials:
            failures.append(dict(id=w["id"], initial=[dict(binding=values, sha256=digest(trial),
                                 mismatch_offsets=[j for j, (x, y) in enumerate(zip(trial, target)) if x != y])
                                 for trial, values in trials.items()]))
            # The census labels one shared integer formatter with an uppercase primary symbol.
            # Admit alternatives only for its exact independently compiled digit-table references.
            require(name.endswith("8UpperHex3fmt") and len(fields) == 3 and len(trials) == 1, "unexpected miss")
            obj = members[member]
            original = sorted(obj.fields[obj.functions[name]])
            require(fields[0][1] == 2 and fields[0][3] == 0, "digit reference")
            bodies = {}
            for candidate in [name] + sorted(s["symbol"] for s in w["identical_sources"]):
                idx = obj.functions[candidate]
                fs = sorted(obj.fields[idx])
                require(obj.section(idx) == raw and fs[1:] == original[1:] and fs[0][:3] == original[0][:3],
                        "distinct integer formatter shape")
                digit = fs[0][3]
                key = reference(2, member, obj, digit)
                options = T["options"](resolver, obj, 2, digit)
                choices, why = select(key, obj, digit, options, witnesses, resolver)
                require(len(choices) == 1 and why["method"] == "disjoint symbol uses", "digit witness")
                used.update(t for t, p, q in why["sites"])
                bodies[candidate] = dict(key=key, value=choices[0], evidence=why)
            bindings[0] = sorted({entry["value"] for entry in bodies.values()})
            trials = {U["place"](raw, fields, v, values): values for values in product(*bindings)}
            require(len(trials) == 2 and target in trials, "integer formatter alternatives")
            failures[-1].update(primary=name, variants=bodies)
            name = next(label for label, entry in bodies.items() if entry["value"] == trials[target][0])
            details[0] = dict(key=bodies[name]["key"], choices=bindings[0], method="finite source aliases")
        require(target in trials and digest(target) == w["target_body_sha256"], "comparison " + w["id"])
        chosen = trials[target]
        linked = U["place"](raw, fields, v, chosen)
        bad = []
        for i in range(len(chosen)):
            altered = list(chosen)
            altered[i] += 8
            wrong = U["place"](raw, fields, v, altered)
            bad.append(sum(a != b for a, b in zip(wrong, target)))
        before = sum(a == b for a, b in zip(raw, target))
        require(linked == target and all(bad) and before < len(raw), "corruption control")
        mode = "linked" if len(trials) == 1 else "finite"
        code, records = results[mode]
        records.append(dict(id=w["id"], source_symbol=name, dependency=w["dependency"], member=member,
                            source_sha256=digest(raw), offset=len(code), length=len(linked), sha256=digest(linked),
                            fields=fields, references=details, tested_choices=bindings, binding=chosen, candidate_count=len(trials),
                            before_raw_equal_bytes=before, wrong_binding_mismatches=bad[0], wrong_per_reference=bad))
        code.extend(linked)
    answers = {}
    for mode, (code, records) in results.items():
        report = dict(mode=mode, target_sha256=S["TARGET"], linked_sha256=digest(code), bytes=len(code),
                      raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records)
        if mode == "linked":
            report.update(earlier_sha256=digest(earlier), inputs=docs, holdouts=sorted(HOLD),
                          witnesses={v: evidence[v] for v in sorted(used)}, deferred=sorted(evidence),
                          internal_anchors=resolver.internal, external_anchors=resolver.used)
        else:
            report["initial_failures"] = failures
            report["witness_report_sha256"] = digest(answers["linked-comparison.json"])
        answers[mode+"-code.bin"] = bytes(code)
        answers[mode+"-comparison.json"] = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()
    return answers


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-root", type=Path, default=HERE.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    libdir = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "target-libdir",
                                           "--target", "x86_64-unknown-linux-gnu"], text=True).strip())
    for name, data in generate(args.evidence_root.resolve(), libdir).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, name + " differs")
        print(digest(data), name)


if __name__ == "__main__":
    main()

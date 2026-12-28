"""Recover #115 BTree removal callers from independent leaf displacements and copy widths."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import runpy
import subprocess

from capstone.x86 import X86_OP_MEM

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PARENT = HERE.parent / "RE-002-node115-btree-ancestor-repair"
ANCESTOR = runpy.run_path(str(PARENT / "rebuild.py"))
STRIDE = ANCESTOR["STRIDE"]
OLD, PAIR, TREE, PREV, NAME, only, require, sha, read_va, compare, relocate, cluster = (
    STRIDE[k] for k in ("OLD", "PAIR", "TREE", "PREV", "NAME", "only", "require", "sha",
                        "read_va", "compare", "relocate", "cluster"))
LEAF, TRACK, SEARCH = OLD["LEAF"], "18remove_kv_tracking", "11search_tree"
METHODS = (*OLD["METHODS"], TRACK, SEARCH)
PARENTS = ANCESTOR["PARENTS"]
CLONE = HERE.parent / "RE-002-node115-btree-clone-link/linked-comparison.json"
ARCHIVES = ("unlinked.bin", "linked-code.bin")


def build(out):
    manifest = NAME["HERE"] / "Cargo.toml"
    subprocess.run(["cargo", "+1.95.0", "build", "--manifest-path", manifest, "--offline",
                    "--locked", "--release", "--target-dir", out, "-p", "tikv-jemallocator"],
                   cwd=ROOT, check=True)
    deps = out / "release/deps"
    allocator = only(deps.glob("libtikv_jemallocator-*.rlib"))
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Crelocation-model=pic",
                    "-Coverflow-checks=off", "-Ccodegen-units=16", "-Clto=thin", "-Csave-temps",
                    "-L", f"dependency={deps}", "--extern", f"tikv_jemallocator={allocator}",
                    HERE.relative_to(ROOT) / "probe.rs", "--out-dir", out], cwd=ROOT, check=True)


def definitions(out):
    """Keep whole functions, including duplicate layouts under distinct Rust symbols."""
    result = {}
    for path in sorted(out.glob("probe.probe.*.rcgu.o")):
        obj = NAME["Object"](path.read_bytes())
        for sym in obj.syms:
            if sym[1] != 2 or not sym[2] or not sym[4]:
                continue
            name = sym[0].split(".llvm.")[0]
            if "5btree" not in name:
                continue
            methods = [m for m in METHODS if m + "17h" in name]
            if not methods:
                continue
            method = only(methods)
            raw = obj.symbol_bytes(sym)
            require(not sym[3] and raw == obj.section(sym[2]), "partial section")
            fields = PAIR["helper_fields"](obj, sym)
            for f, (_, kind, _, ref) in zip(fields, obj.rels(sym[2]), strict=True):
                if kind == 2:
                    data, source = obj.section(ref[2]), b""
                    if data.startswith(b"internal error:"):
                        require(not ref[3] and not obj.rels(ref[2]), "assertion string")
                    else:
                        data, source = TREE["data_payload"](obj, ref)
                    f.update(payload=data.hex(), path=source.decode())
            if name in result:
                require((method, raw, fields) == (result[name][0], *result[name][3:]),
                        f"inconsistent duplicate {name}")
                continue
            result[name] = method, obj, sym, raw, fields
    counts = [sum(v[0] == m for v in result.values()) for m in METHODS]
    require(counts == [144, 94, 94, 92, 160, 160], f"method counts {counts}")
    return result


def layout(raw, a):
    """Use ordinary word loads and candidate 11-element arrays, independent of calls."""
    ins = list(TREE["MD"].disasm(raw, a))
    require(sum(i.size for i in ins) == len(raw), "partial layout")
    loads = ANCESTOR["length_loads"](ins)
    d = only(k for k in loads if len(loads[k]) == max(map(len, loads.values())))
    offsets = {op.mem.disp for i in ins for op in i.operands if op.type == X86_OP_MEM
               and i.reg_name(op.mem.base) not in ("rsp", "rip") and 8 < op.mem.disp < d-2
               and (op.mem.disp-8) % 11 == 0}
    return dict(length_field=d, array_offsets=sorted(offsets))


def prior(body, matches):
    previous = {}
    for line in (HERE / "previous.txt").read_text(encoding="utf-8").splitlines():
        va, uid, source, digest = line.split()
        a = int(va, 16)
        require(a in matches and a not in previous and sha(body(a)) == digest, "prior extent")
        previous[a] = uid, source, digest
    require(len(previous) == 328 and len(matches) == 364, "registry intersections")
    return previous


def prepare(out, image, body, frames, links):
    defs = definitions(out)
    matches = OLD["candidates"](defs, frames, body)
    previous = prior(body, matches)
    parent = json.loads((PARENT / "comparison.json").read_bytes())
    docs = [json.loads(p.read_bytes()) for p in PARENTS]
    clone = json.loads(CLONE.read_bytes())
    removal = json.loads(OLD["PARENT"].read_bytes())
    require(all(p["target_sha256"] == PREV["DIGEST"] for p in [parent, clone, removal, *docs]),
            "parent artifact")
    anchors = {tuple(f["key"]) if isinstance(f["key"], list) else f["key"]: f["destination"]
               for f in parent["bindings"]}
    exclude = set(matches) - {a for a, (_, raw, target) in previous.items() if raw == target}
    table, _ = ANCESTOR["bindings"](image, links, body, docs, clone, set(anchors), exclude)
    require(table == anchors, "inherited shared operands")
    witnesses = {}
    for va, w in removal["witnesses"].items():
        a = int(va)
        require(frames[a]["end"] == w["end"] and sha(body(a)) == w["sha256"], "leaf witness")
        shape = layout(body(a), a)
        require(all(w["layout"][k] == v for k, v in shape.items()), "leaf layout")
        witnesses[a] = shape
    require(len(witnesses) == 137, "separate panic witnesses")
    methods, aliases, twins = {}, defaultdict(set), defaultdict(list)
    for a in sorted(matches):
        names = sorted(matches[a])
        method, _, _, raw, fields = defs[names[0]]
        methods[a] = method
        if method == TRACK:
            twins[cluster(a), raw].append(a)
            require(a not in witnesses, "tracking caller used as witness")
        for name in names:
            aliases[cluster(a), name].add(a)
            m, obj, sym, code, fs = defs[name]
            require((m, code) == (method, raw), "compiler alias")
            for f, g in zip(fields, fs, strict=True):
                require(all(f[k] == g[k] for k in ("offset", "kind", "addend")), "alias field")
                require(ANCESTOR["direct"](f) == ANCESTOR["direct"](g) and
                        (ANCESTOR["direct"](f) or OLD["key"](a, f) == OLD["key"](a, g)), "alias data")
            PAIR["profile"](image, frames[a], obj, sym, links)
    new_leaves = {a for a, method in methods.items() if method == LEAF and a not in previous}
    missed = set(parent["unmatched_leaves"])
    require(len(new_leaves) == 7 and new_leaves <= missed and len(missed) == 43, "leaf scope")
    return defs, matches, previous, table, methods, aliases, twins, witnesses, sorted(missed-new_leaves)


def predict(a, raw, siblings, edges, witnesses):
    shape = layout(raw, a)
    same_length = sorted(v for v, w in witnesses.items() if a-2**18 <= v < a
                         and w["length_field"] == shape["length_field"])
    same_layout = [v for v in same_length if witnesses[v] == shape]
    require(same_length and all(v in same_length for v in edges), "layout neighborhood")
    candidates = same_layout or same_length
    if len(same_length) == 1:
        reason, target = "length", only(same_length)
    elif len(same_layout) == 1:
        reason, target = "arrays", only(same_layout)
    elif len(siblings) == len(edges) == 1 and only(edges) in candidates:
        reason, target = "unique caller and leaf", only(edges)
    else:
        reason, target = "ambiguous", None
    return dict(start=a, layout=shape, same_length=same_length, same_layout=same_layout,
                siblings=siblings, compiler_edges=edges, candidates=candidates,
                reason=reason, prediction=target)


def trials(a, raw, actual, fields, fixed, decision):
    """Test every remaining leaf hypothesis without using the result to make a prediction."""
    options = []
    for v in sorted(set(decision["candidates"] + decision["compiler_edges"])):
        trial = relocate(raw, a, fixed + [dict(f, destination=v) for f in fields])
        diff = [i for i, (b, c) in enumerate(zip(trial, actual, strict=True)) if b != c]
        options.append(dict(destination=v, sha256=sha(trial), differences=diff))
    require(sum(not t["differences"] for t in options) == 1, "finite layout trial")
    decision["trials"] = options


def run(out):
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha(image) == PREV["DIGEST"], "node #115 digest")
    frames = {f["start"]: f for f in PREV["fde_extents"](image)[1] if f["section"] == ".text"}
    links = PREV["relative_relocations"](image)

    def body(a):
        return read_va(image, a, frames[a]["end"]-a)

    (defs, matches, previous, table, methods, aliases, twins, witnesses,
     missed) = prepare(out, image, body, frames, links)
    print(len(matches), "FDEs,", len(previous), "previous,", len(witnesses), "panic witnesses",
          flush=True)
    original, linked = bytearray(), bytearray()
    records, decisions, helpers = [], [], set()
    for a in sorted(matches, key=lambda va: (methods[va] == TRACK, methods[va] == LEAF, va)):
        names = sorted(matches[a])
        method, obj, sym, raw, fs = defs[names[0]]
        uid, prior_sha, target_sha = previous.get(a, (f"node115-btree-tracking-{a:x}", None, None))
        if method == LEAF and prior_sha:
            continue
        fixed, calls, pending, options = [], [], [], []
        for j, f in enumerate(fs):
            if not ANCESTOR["direct"](f):
                fixed.append(dict(f, destination=table[OLD["key"](a, f)]))
                continue
            require(method in (LEAF, TRACK) and raw[f["offset"]-1] == 0xe8, "direct call")
            callees = {defs[n][4][j]["symbol"] for n in names}
            addresses = sorted({v for n in callees for v in aliases[cluster(a), n]})
            if method == TRACK:
                require(all(LEAF in n for n in callees), "tracking edge")
                calls.append(f)
            elif all("4drop17h" in n for n in callees):
                require(not addresses, "opaque cleanup")
                pending.append(f)
            else:
                require(set(addresses) <= helpers and all("BalancingContext" in n for n in callees),
                        "balancing helper")
                fixed.append(dict(f, destination=only(addresses)))
            options.append(dict(offset=f["offset"], candidates=addresses,
                                callees=[dict(symbol=n) for n in sorted(callees)]))

        actual = body(a)
        if method == TRACK:
            require(len(calls) == 2 and calls[0]["symbol"] == calls[1]["symbol"]
                    and options[0]["candidates"] == options[1]["candidates"], "paired calls")
            decision = predict(a, raw, twins[cluster(a), raw], options[0]["candidates"], witnesses)
            decision.update(compiler_sha256=sha(raw), target_sha256=sha(actual),
                            fields=calls, shared=fixed.copy())
            decisions.append(decision)
            if decision["prediction"] is not None:
                fixed.extend(dict(f, destination=decision["prediction"]) for f in calls)
            else:
                pending.extend(calls)
            trials(a, raw, actual, calls, decision["shared"], decision)

        code = relocate(raw, a, fixed)
        result = compare(code, actual, pending)
        require(result["relocation_qualified"] and result["raw_equal"] == (not pending),
                f"placement {a:#x}")
        if method in OLD["METHODS"][1:]:
            helpers.add(a)
        if prior_sha and (prior_sha == target_sha or (method == TRACK and pending)):
            continue
        if prior_sha:
            require(sha(raw) == prior_sha and not pending, f"prior raw candidate {a:#x}")
        for field in fixed:
            changed = [dict(g, destination=g["destination"]+8) if g is field else g for g in fixed]
            trial = relocate(raw, a, changed)
            require(not compare(trial, actual, pending)["relocation_qualified"], "operand control")
        require(not compare(bytes([code[0] ^ 1])+code[1:], actual, pending)["relocation_qualified"]
                and not compare(code, read_va(image, a+1, len(raw)), pending)["relocation_qualified"],
                "opcode or boundary control")
        profile = PAIR["profile"](image, frames[a], obj, sym, links)
        records.append(dict(id=uid, status="upgrade" if prior_sha else "new", start=a,
                            end=frames[a]["end"], method=method, dependency="rust-alloc",
                            aliases=[dict(symbol=n) for n in names], source_sha256=sha(raw),
                            offset=len(linked), length=len(raw), sha256=sha(code),
                            source_offset=len(linked), source_body_sha256=sha(code),
                            target_sha256=sha(actual), unlinked=compare(raw, actual, fs),
                            placed=result, fields=fixed, relocations=pending, options=options,
                            wrong_binding_mismatches=len(fixed), unwind=profile))
        original.extend(raw)
        linked.extend(code)

    print(len(records), "measurements,", len(decisions), "tracking calls,", len(helpers), "helpers")
    print(Counter(d["reason"] for d in decisions))
    print(Counter((r["status"], bool(r["relocations"])) for r in records))
    print(len(linked), "bytes,", sum(len(r["fields"]) for r in records), "fixed fields")
    require((len(linked), len(records), len(decisions), len(helpers)) == (48947, 50, 111, 202),
            "comparison scope")
    require(Counter(d["reason"] for d in decisions) ==
            {"length": 19, "arrays": 16, "unique caller and leaf": 9, "ambiguous": 67},
            "prediction scope")
    # Count counterexamples to using a singleton compiler edge unconditionally.
    rejected = [d["start"] for d in decisions if len(d["compiler_edges"]) == 1 and
                any(t["destination"] == d["compiler_edges"][0] and t["differences"]
                    for t in d["trials"])]
    require(all(len(d["siblings"]) > 1 for d in decisions if d["start"] in rejected),
            "unexpected failure outside collisions")
    print(len(rejected), "wrong singleton edges,", sum(len(d["trials"]) for d in decisions),
          "trials,", sum(len(r["relocations"]) for r in records), "open fields")
    inputs = (HERE / "previous.txt", HERE / "probe.rs", PARENT / "rebuild.py",
              PARENT / "comparison.json", *PARENTS, CLONE, OLD["PARENT"],
              NAME["HERE"] / "Cargo.lock", NAME["HERE"] / "Cargo.toml")
    report = dict(target_sha256=sha(image), compiler=subprocess.check_output(
                      ["rustc", "+1.95.0", "-vV"], text=True).strip(),
                  inputs={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in inputs},
                  decisions=decisions, rejected_singletons=rejected, helpers=sorted(helpers),
                  records=records, linked_sha256=sha(linked), unmatched_leaves=missed)
    for name, data in zip(ARCHIVES, (original, linked), strict=True):
        (out / name).write_bytes(data)
    (out / "linked-comparison.json").write_text(json.dumps(report, indent=2)+"\n", encoding="utf-8")
    for status in ("new", "upgrade"):
        for masked in (False, True):
            group = [q for q in records if q["status"] == status and bool(q["relocations"]) == masked]
            print(status, "masked" if masked else "raw", len(group), "FDEs",
                  sum(q["length"] for q in group), "bytes",
                  sum(q["unlinked"]["raw_equal_bytes"] for q in group), "before,",
                  sum(q["placed"]["raw_equal_bytes"] for q in group), "after")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build_dir", type=Path)
    dest = parser.parse_args().build_dir.resolve()
    build(dest)
    result = run(dest)
    NAME["verify_replay"](json.loads((HERE / "linked-comparison.json").read_bytes()), result)
    for filename in ARCHIVES:
        require((dest / filename).read_bytes() == (HERE / filename).read_bytes(), filename)
    print("Compiler archives and comparison reproduced")

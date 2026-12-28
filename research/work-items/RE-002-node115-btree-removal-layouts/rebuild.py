"""Rebuild Rust BTree removal and balancing for the two #115 L1Map carrier sets."""
import argparse
from collections import defaultdict
from itertools import product
import json
from pathlib import Path
import re
import runpy
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TREE = runpy.run_path(str(HERE.parent / "RE-002-node115-l1map-recursion/rebuild.py"))
PAIR, PREV, LIFE, NAME, only, require, sha, read_va, relocate, compare = (
    TREE[k] for k in ("PAIR", "PREV", "LIFE", "NAME", "only", "require", "sha", "read_va",
                      "relocate", "compare"))
LEAF = "14remove_leaf_kv"
METHODS = (LEAF, "15bulk_steal_left", "16bulk_steal_right", "25merge_tracking_child_edge")
PARENT = HERE.parent / "RE-002-node115-btree-remove-link/finite-comparison.json"
DROPS = HERE.parent / "RE-002-node115-l1map-nested-drops/comparison.json"
# Addresses of the same three BTree groups as the leaf and recursive insertion studies.
CLUSTERS = (0x1C64F90, 0x34B0ED0, 0x4C37F80)
ARCHIVES = ("unlinked.bin", "placed.bin", "finite-code.bin")


def build(out):
    base = out / "owner"
    PAIR["build"](base)
    deps = base / "release/deps"
    jem = only(deps.glob("libtikv_jemallocator-*.rlib"))
    inputs = (base / "probe.rs").read_text(encoding="utf-8")
    pairs = re.findall(r"l1::Entry::<(.+)>::or_insert as", inputs)
    require(len(pairs) == 59, "layout carriers")
    source = inputs[:inputs.index("    black_box(l1::Entry")]
    for pair in pairs:
        key = pair.split(",", 1)[0]
        source += f"    black_box(BTreeMap::<{pair}>::remove_entry::<{key}> as *const ());\n"
    (out / "probe.rs").write_text(source + "}\n", encoding="utf-8")
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Crelocation-model=pic",
                    "-Coverflow-checks=off", "-L", f"dependency={deps}", "--extern",
                    f"tikv_jemallocator={jem}", "--extern", f"owner={base}/libowner.rlib",
                    out / "probe.rs", "-Ccodegen-units=16", "-Clto=thin", "-Csave-temps",
                    "--out-dir", out], cwd=ROOT, check=True)


def cluster(a):
    return min(CLUSTERS, key=lambda origin: abs(a-origin))


def definitions(out):
    result = {}
    for path in sorted(out.glob("probe.probe.*.rcgu.o")):
        obj = NAME["Object"](path.read_bytes())
        for sym in obj.syms:
            label = sym[0].split(".llvm.")[0]
            if sym[1] != 2 or not sym[2] or not sym[4] or "5btree" not in label:
                continue
            methods = [k for k in METHODS if k + "17h" in label]
            if not methods:
                continue
            method = only(methods)
            raw = obj.symbol_bytes(sym)
            require(not sym[3] and raw == obj.section(sym[2]), "whole object section")
            fields = PAIR["helper_fields"](obj, sym)
            for f, (_, kind, _, ref) in zip(fields, obj.rels(sym[2]), strict=True):
                if kind == 2:
                    literal, path_bytes = obj.section(ref[2]), b""
                    if literal.startswith(b"internal error:"):
                        require(not ref[3] and not obj.rels(ref[2]), "panic message")
                    else:
                        literal, path_bytes = TREE["data_payload"](obj, ref)
                    f.update(payload=literal.hex(), path=path_bytes.decode())
            require(label not in result, "duplicate compiler symbol")
            result[label] = method, obj, sym, raw, fields
    require([sum(v[0] == k for v in result.values()) for k in METHODS] == [51, 37, 37, 26],
            "compiler method census")
    return result


def candidates(defs, frames, body):
    lengths = defaultdict(list)
    for a, frame in frames.items():
        if abs(a-cluster(a)) <= 2**21:
            lengths[frame["end"]-a].append(a)
    matches = defaultdict(list)
    for label, (_, _, _, raw, fields) in defs.items():
        for a in lengths[len(raw)]:
            masked = bytearray(body(a))
            for field in fields:
                p = field["offset"]
                masked[p:p+4] = bytes(4)
            if raw == masked:
                matches[a].append(label)
    return matches


def key(a, f):
    if f["kind"] == 2:
        return cluster(a), f["payload"], f["path"]
    return f["symbol"]


def bindings(image, frames, body, defs, matches, witnesses, drops, links):
    """Read shared operands only from excluded FDEs."""
    imports = LIFE["dynamic_symbols"](image)
    table, evidence = {}, []
    for a, digest in sorted(witnesses.items()):
        actual = body(a)
        require(sha(actual) == digest, "witness identity")
        label = sorted(matches[a])[0]
        _, obj, sym, raw, fields = defs[label]
        require(compare(raw, actual, fields)["relocation_qualified"], "witness layout")
        PAIR["profile"](image, frames[a], obj, sym, links)
        shared = []
        for f in fields:
            k = key(a, f)
            if f["kind"] == 4:
                continue
            address = TREE["address"](actual, a, f)
            if f["kind"] == 2:
                data = bytes.fromhex(f["payload"])
                if f["path"]:
                    path = f["path"].encode()
                    require(read_va(image, links[address], len(path)) == path
                            and read_va(image, address+8, 16) == data[8:], "source Location")
                else:
                    require(read_va(image, address, len(data)) == data, "assertion bytes")
            elif k in ("memcpy", "memmove"):
                require(imports[address] == k, "memory import")
            else:
                require(links[address] in frames, "internal GOT binding")
            require(table.setdefault(k, address) == address, "conflicting witness")
            shared.append([f["offset"], address])
        evidence.append(dict(start=a, symbol=label, compiler_sha256=sha(raw), target_sha256=digest,
                             shared=shared))

    # The unwinding leaf sections need two additional references. Use a
    # separate, completely linked destructor from the earlier drop study.
    q = next(row for row in drops["records"]
             if any("panic_in_cleanup" in f["symbol"] for f in row["fields"]))
    a = q["start"]
    require(a not in matches and sha(body(a)) == q["target_sha256"] == q["source_body_sha256"],
            "drop witness")
    shared = []
    for f in q["fields"]:
        label = f["symbol"]
        if "panic_in_cleanup" in label or label == "_Unwind_Resume":
            value = TREE["address"](body(a), a, f)
            require(value == f["destination"], "unwind witness operand")
            table[label] = value
            shared.append([f["offset"], value])
    require(len(shared) == 2 and all(sum(isinstance(k, tuple) and k[0] == group for k in table)
                                      == 19 for group in CLUSTERS), "data and unwind coverage")
    evidence.append(dict(start=a, symbol=q["symbol"], target_sha256=q["target_sha256"], shared=shared))
    return table, evidence


def run(out):
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    parent, drops = (json.loads(p.read_bytes()) for p in (PARENT, DROPS))
    require(sha(image) == PREV["DIGEST"] == parent["target_sha256"] == drops["target_sha256"],
            "artifact digest")
    frames = {f["start"]: f for f in PREV["fde_extents"](image)[1] if f["section"] == ".text"}
    links = PREV["relative_relocations"](image)

    def body(a):
        return read_va(image, a, frames[a]["end"]-a)

    defs = definitions(out)
    matches = candidates(defs, frames, body)
    witness_path = HERE / "witnesses.txt"
    witnesses = {int(a, 16): digest for a, digest in
                 (line.split() for line in witness_path.read_text(encoding="utf-8").splitlines())}
    require(len(matches) == 163 and len(witnesses) == 89 and witnesses.keys() < matches.keys(),
            "witnesses and candidates")
    table, evidence = bindings(image, frames, body, defs, matches, witnesses, drops, links)
    print(len(matches), "candidate FDEs,", len(evidence), "disjoint witnesses,", len(table),
          "shared bindings", flush=True)
    leaves = {int(a): v for a, v in parent["witnesses"].items()}
    recovered = {a for a, names in matches.items() if defs[names[0]][0] == LEAF}
    require(len(recovered) == 31 and recovered <= leaves.keys() and len(leaves) == 137,
            "leaf witness population")
    for a, v in leaves.items():
        require(frames[a]["end"] == v["end"] and sha(body(a)) == v["sha256"], "previous leaf")
    helpers = defaultdict(list)
    for a, labels in sorted(matches.items()):
        if a not in recovered:
            for label in labels:
                helpers[cluster(a), label].append(a)

    # Materialize balancing helpers first. Only exact complete placements
    # (including the excluded witnesses) can supply leaf call destinations.
    original, placed, finite = bytearray(), bytearray(), bytearray()
    records, checked, controls = [], set(), 0
    for a in sorted(matches, key=lambda va: (va in recovered, va)):
        labels = sorted(matches[a])
        method, obj, sym, raw, fields = defs[labels[0]]
        profile = PAIR["profile"](image, frames[a], obj, sym, links)
        for alias in labels[1:]:
            m, o, s, data, specs = defs[alias]
            require((method, raw) == (m, data) and
                    [(f["offset"], f["kind"], f["addend"]) for f in specs] ==
                    [(f["offset"], f["kind"], f["addend"]) for f in fields], "layout aliases")
            PAIR["profile"](image, frames[a], o, s, links)
        if a in witnesses and a in recovered:
            continue
        fixed, pending, options = [], [], {}
        for j, field in enumerate(fields):
            if field["kind"] != 4 or field["symbol"] == "_Unwind_Resume":
                k = key(a, field)
                require(all(key(a, defs[n][4][j]) == k for n in labels), "alias data mismatch")
                fixed.append(dict(field, destination=table[k]))
                continue
            require(a in recovered and raw[field["offset"]-1] == 0xe8, "direct leaf call")
            callees = {defs[n][4][j]["symbol"] for n in labels}
            if all("BalancingContext" in name for name in callees):
                choices = sorted({va for name in callees for va in helpers[cluster(a), name]})
                require(choices and set(choices) <= checked, "complete balancing definitions")
            else:
                require(all("drop" in name for name in callees), "unknown leaf call")
                choices = []
            if len(choices) == 1:
                fixed.append(dict(field, destination=only(choices)))
            else:
                pending.append(field)
                require(options.setdefault(field["symbol"], choices) == choices, "repeated reference")
        code = relocate(raw, a, fixed)
        actual = body(a)
        result = compare(code, actual, pending)
        require(result["relocation_qualified"] and result["raw_equal"] == (not pending),
                f"placed function {a:#x}")
        if a not in recovered:
            require(not pending, "balancing calls")
            checked.add(a)
        if a in witnesses:
            continue
        rec = dict(start=a, end=frames[a]["end"], method=method, cluster=cluster(a),
                   aliases=[dict(symbol=name) for name in labels], compiler_sha256=sha(raw),
                   source_offset=len(placed), source_body_sha256=sha(code), target_sha256=sha(actual),
                   unlinked=compare(raw, actual, fields), placed=result, fields=fixed,
                   relocations=pending, options=[dict(symbol=k, candidates=v) for k, v in options.items()],
                   unwind=profile)
        if options and all(options.values()):
            trials, winners = [], []
            for values in product(*options.values()):
                assignment = dict(zip(options, values, strict=True))
                plan = [dict(f, destination=assignment[f["symbol"]]) for f in pending]
                trial = relocate(code, a, plan)
                mismatch = [i for i, (x, y) in enumerate(zip(trial, actual, strict=True)) if x != y]
                trials.append(dict(destinations=list(values), sha256=sha(trial), differences=mismatch))
                if not mismatch:
                    winners.append(trial)
            rec.update(trials=trials, finite_offset=len(finite))
            finite.extend(only(winners))
        for f in fixed:
            changed = [dict(g, destination=g["destination"]+8) if g is f else g for g in fixed]
            require(not compare(relocate(raw, a, changed), actual, pending)["relocation_qualified"],
                    "perturbed operand still matched")
            controls += 1
        require(not compare(bytes([code[0] ^ 1])+code[1:], actual, pending)["relocation_qualified"]
                and not compare(code, read_va(image, a+1, len(raw)), pending)["relocation_qualified"],
                "opcode and start controls")
        original.extend(raw)
        placed.extend(code)
        records.append(rec)
    require(len(records) == 74 and len(checked) == 132, "comparison scope")
    inputs = (PAIR["W5"], PAIR["W20"], PAIR["L1"], TREE["PARENT"] / "rebuild.py",
              NAME["HERE"] / "Cargo.lock", NAME["HERE"] / "Cargo.toml", witness_path, PARENT, DROPS)
    report = dict(target_sha256=sha(image), compiler=subprocess.check_output(
                      ["rustc", "+1.95.0", "-vV"], text=True).strip(),
                  inputs={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in inputs},
                  witnesses=evidence, unmatched_leaves=sorted(leaves.keys()-recovered),
                  records=records, operand_controls=controls)
    for name, data in zip(ARCHIVES, (original, placed, finite), strict=True):
        (out / name).write_bytes(data)
    (out / "comparison.json").write_text(json.dumps(report, indent=2)+"\n", encoding="utf-8")
    for group in ("raw", "masked"):
        group_rows = [q for q in records if bool(q["relocations"]) == (group == "masked")]
        print(group, len(group_rows), "FDEs", sum(q["end"]-q["start"] for q in group_rows),
              "bytes", sum(q["placed"]["raw_equal_bytes"] for q in group_rows), "equal")
    print("finite only", len(finite), "bytes,", controls, "operand controls")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build_dir", type=Path)
    dest = parser.parse_args().build_dir.resolve()
    build(dest)
    result = run(dest)
    NAME["verify_replay"](json.loads((HERE / "comparison.json").read_bytes()), result)
    for filename in ARCHIVES:
        require((dest / filename).read_bytes() == (HERE / filename).read_bytes(), filename)
    print("Compiler archives and comparison reproduced")

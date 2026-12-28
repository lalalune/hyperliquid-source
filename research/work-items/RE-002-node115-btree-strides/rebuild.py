"""Test alternate node strides for the #115 BTree removal witnesses."""
import argparse
from collections import defaultdict
from itertools import product
import json
from pathlib import Path
import runpy
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PARENT = HERE.parent / "RE-002-node115-btree-removal-layouts"
OLD = runpy.run_path(str(PARENT / "rebuild.py"))
PAIR, TREE, PREV, NAME, only, require, sha, read_va, compare, relocate, cluster = (
    OLD[k] for k in ("PAIR", "TREE", "PREV", "NAME", "only", "require", "sha", "read_va",
                     "compare", "relocate", "cluster"))
METHODS = (*OLD["METHODS"], "drop_in_place")


def build(out):
    manifest = NAME["HERE"] / "Cargo.toml"
    subprocess.run(["cargo", "+1.95.0", "build", "--manifest-path", manifest, "--locked",
                    "--offline", "--release", "--target-dir", out, "-p", "tikv-jemallocator"],
                   cwd=ROOT, check=True)
    deps = out / "release/deps"
    jem = only(deps.glob("libtikv_jemallocator-*.rlib"))
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Crelocation-model=pic",
                    "-Coverflow-checks=off", "-L", f"dependency={deps}", "--extern",
                    f"tikv_jemallocator={jem}", HERE.relative_to(ROOT) / "probe.rs", "-Ccodegen-units=16",
                    "-Clto=thin", "-Csave-temps", "--out-dir", out], cwd=ROOT, check=True)


LEAF, DROP = METHODS[0], METHODS[-1]
ARCHIVES = ("unlinked.bin", "linked-code.bin", "finite-code.bin")
PAIR_LEAF = 0x35A7830
WITNESS = 0x3517560


def definitions(out):
    """Keep whole functions, including duplicate layouts under distinct Rust symbols."""
    result = {}
    for path in sorted(out.glob("probe.probe.*.rcgu.o")):
        obj = NAME["Object"](path.read_bytes())
        for sym in obj.syms:
            if sym[1] != 2 or not sym[2] or not sym[4]:
                continue
            name = sym[0].split(".llvm.")[0]
            if "drop_in_place$LT$probe..Pair$LT$" in name or (
                    "drop_in_place$LT$alloc..vec..Vec$LT$u8$GT$$GT$17h" in name):
                method = DROP
            elif "5btree" in name:
                matches = [m for m in OLD["METHODS"] if m + "17h" in name]
                if not matches:
                    continue
                method = only(matches)
            else:
                continue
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
    require(counts == [299, 149, 149, 149, 15], f"method counts {counts}")
    return result


def layout(raw, start):
    """Find 20-byte keys after eleven 88-byte values, independently of calls."""
    from capstone.x86 import X86_OP_MEM, X86_OP_IMM

    ins = list(TREE["MD"].disasm(raw, start))
    require(sum(i.size for i in ins) == len(raw), "incomplete layout disassembly")
    keys, lengths, strides = [], [], []
    for i in ins:
        for op in i.operands:
            if op.type == X86_OP_MEM and i.mnemonic == "movzx" and op.size == 2 and op.mem.disp == 1198:
                lengths.append(i.address)
            if op.type == X86_OP_MEM and i.mnemonic == "lea" and op.mem.disp == 976:
                keys.append(i.address)
            if op.type == X86_OP_IMM and i.mnemonic == "imul" and op.imm == 88:
                strides.append(i.address)
    return dict(key_array=keys, length=lengths, value_stride=strides), ins


def pair_drop(body, raw, choices, matches):
    """Use a separate insertion caller. Never read the removal leaf call operand."""
    from capstone.x86 import X86_OP_IMM

    require(WITNESS not in matches and len(choices) == 3, "pair witness independence")
    source = body(WITNESS)
    shape, ins = layout(source, WITNESS)
    leaf, _ = layout(raw, PAIR_LEAF)
    require(all(shape.values()) and all(leaf.values()), "20/88 layout")
    calls = [[i.address, i.operands[0].imm] for i in ins if i.mnemonic == "call"
             and i.operands[0].type == X86_OP_IMM and i.operands[0].imm in choices]
    require(len(calls) == 7, "insertion cleanup calls")
    chosen = only(set(target for _, target in calls))
    return chosen, dict(start=WITNESS, end=WITNESS+len(source), target_sha256=sha(source),
                        layout=shape, compiler_leaf=leaf, candidates=choices, calls=calls)


def survey(out, image, frames, body, links):
    defs = definitions(out)
    matches = OLD["candidates"](defs, frames, body)
    previous = {}
    witnesses = {}
    for line in (HERE / "previous.txt").read_text(encoding="utf-8").splitlines():
        va, uid, status, original, digest = line.split()
        a = int(va, 16)
        require(a in matches and a not in previous and sha(body(a)) == digest, "prior body")
        if status == "placed":
            require(original == digest, "masked witness")
            witnesses[a] = digest
        else:
            require(status == "masked" and original != digest, "prior placement")
        previous[a] = uid, original
    require((len(matches), len(previous), len(witnesses)) == (246, 178, 162), "survey")
    drops = json.loads(OLD["DROPS"].read_bytes())
    require(drops["target_sha256"] == sha(image), "drop study artifact")
    table, evidence = OLD["bindings"](image, frames, body, defs, matches, witnesses, drops, links)
    print(len(matches), "FDEs,", len(evidence), "separate witnesses,", len(table),
          "bindings", flush=True)
    return defs, matches, previous, witnesses, table, evidence


def run(out):
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    parent = json.loads((PARENT / "comparison.json").read_bytes())
    require(sha(image) == PREV["DIGEST"] == parent["target_sha256"], "node #115 digest")
    frames = {f["start"]: f for f in PREV["fde_extents"](image)[1] if f["section"] == ".text"}
    links = PREV["relative_relocations"](image)

    def body(a):
        return read_va(image, a, frames[a]["end"]-a)

    defs, matches, previous, witnesses, table, evidence = survey(out, image, frames, body, links)
    leaves = {a for a, names in matches.items() if defs[names[0]][0] == LEAF}
    missed = set(parent["unmatched_leaves"])
    require(len(leaves) == 32 and len(missed) == 106 and len(leaves & missed) == 23, "leaf census")
    helpers = defaultdict(set)
    original, placed, finite = bytearray(), bytearray(), bytearray()
    records, drop_binding = [], None
    for a in sorted(matches, key=lambda va: (va in leaves, va)):
        names = sorted(matches[a])
        method, obj, sym, raw, fields = defs[names[0]]
        profile = PAIR["profile"](image, frames[a], obj, sym, links)
        aliases = []
        for name in names:
            m, o, s, code, specs = defs[name]
            require((method, raw) == (m, code), "inconsistent alias")
            for x, y in zip(fields, specs, strict=True):
                require(all(x[k] == y[k] for k in ("offset", "kind", "addend")), "alias field")
                if x["kind"] != 4 or x["symbol"] == "_Unwind_Resume":
                    require(OLD["key"](a, x) == OLD["key"](a, y), "alias data")
            if name != names[0]:
                PAIR["profile"](image, frames[a], o, s, links)
            aliases.append(dict(symbol=name))
        if a in witnesses and a in leaves:
            continue
        fixed, pending, options = [], [], {}
        for j, f in enumerate(fields):
            if f["kind"] != 4 or f["symbol"] == "_Unwind_Resume":
                fixed.append(dict(f, destination=table[OLD["key"](a, f)]))
                continue
            require(method == LEAF and raw[f["offset"]-1] == 0xE8, "leaf call")
            callees = {defs[name][4][j]["symbol"] for name in names}
            destinations = [helpers[cluster(a), name] for name in sorted(callees)]
            require(all(destinations), "missing helper")
            choices = sorted(set.union(*destinations))
            if any("drop_in_place" in name for name in callees):
                require(a == PAIR_LEAF and "Pair$LT$5_usize" in only(callees), "pair destructor")
                chosen, drop_binding = pair_drop(body, raw, choices, matches)
                choices = [chosen]
            else:
                require(all("BalancingContext" in name for name in callees), "balancing helper")
            if len(choices) == 1:
                fixed.append(dict(f, destination=only(choices)))
            else:
                pending.append(f)
                require(options.setdefault(f["symbol"], choices) == choices, "conflicting call")
        code = relocate(raw, a, fixed)
        actual = body(a)
        result = compare(code, actual, pending)
        require(result["relocation_qualified"] and result["raw_equal"] == (not pending),
                f"placement {a:#x}")
        if method != LEAF:
            require(not pending, "incomplete helper")
            for name in names:
                helpers[cluster(a), name].add(a)
        if a in witnesses:
            continue
        uid, prior = previous.get(a, (f"node115-btree-stride-{a:x}", None))
        status = "new"
        if prior:
            if prior == sha(code):
                status = "unchanged"
                require(bool(pending), "duplicate exact credit")
            else:
                status = "upgrade"
                if a == PAIR_LEAF:
                    old = only(r for r in parent["records"] if r["start"] == a)
                    require(prior == old["source_body_sha256"] and len(old["relocations"]) == 1,
                            "prior partial destructor")
                    offset = old["relocations"][0]["offset"]
                    require(sha(code[:offset]+bytes(4)+code[offset+4:]) == prior,
                            "single changed destructor")
                else:
                    require(prior == sha(raw), "earlier unlinked compiler code")

        failures = []
        for field in fixed:
            changed = [dict(g, destination=g["destination"]+8) if g is field else g for g in fixed]
            trial = relocate(raw, a, changed)
            require(not compare(trial, actual, pending)["relocation_qualified"], "operand control")
            failures.append(field["offset"])
        require(not compare(bytes([code[0] ^ 1])+code[1:], actual, pending)["relocation_qualified"]
                and not compare(code, read_va(image, a+1, len(raw)), pending)["relocation_qualified"],
                "opcode or boundary control")
        rec = dict(id=uid, status=status, method=method, aliases=aliases, start=a, length=len(code),
                   dependency="rust-core" if method == DROP else "rust-alloc", offset=len(placed),
                   source_sha256=sha(raw), prior_sha256=prior, sha256=sha(code), target_sha256=sha(actual),
                   unlinked=compare(raw, actual, fields), placed=result, fields=fixed,
                   relocations=pending, unwind=profile, wrong_binding_mismatches=len(failures))
        if options:
            rec.update(end=frames[a]["end"], source_offset=len(placed), source_body_sha256=sha(code))
            # Trial winners are measured after the direct comparison. Their call
            # operands remain zero in the registered source archive.
            rec["options"] = [dict(symbol=k, candidates=v) for k, v in options.items()]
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
        if a == PAIR_LEAF:
            drop = only(f for f in fixed if "drop_in_place" in f["symbol"])
            controls = []
            for other in drop_binding["candidates"]:
                if other == drop["destination"]:
                    continue
                changed = [dict(f, destination=other) if f is drop else f for f in fixed]
                trial = relocate(raw, a, changed)
                differences = [i for i, (x, y) in enumerate(zip(trial, actual, strict=True)) if x != y]
                require(bool(differences), "wrong destructor")
                controls.append(dict(destination=other, sha256=sha(trial), differences=differences))
            drop_binding["rejected"] = controls
        original.extend(raw)
        placed.extend(code)
        records.append(rec)

    require(len(records) == 84 and drop_binding is not None and len(table) == 64, "comparison scope")
    inputs = (HERE / "previous.txt", HERE / "probe.rs", PARENT / "rebuild.py", PARENT / "comparison.json",
              OLD["DROPS"], NAME["HERE"] / "Cargo.lock", NAME["HERE"] / "Cargo.toml")
    report = dict(target_sha256=sha(image), compiler=subprocess.check_output(
                      ["rustc", "+1.95.0", "-vV"], text=True).strip(),
                  inputs={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in inputs},
                  witnesses=evidence, pair_drop=drop_binding, records=records, linked_sha256=sha(placed),
                  unmatched_leaves=sorted(missed-leaves), recovered_leaves=sorted(missed & leaves))
    for name, data in zip(ARCHIVES, (original, placed, finite), strict=True):
        (out / name).write_bytes(data)
    (out / "linked-comparison.json").write_text(json.dumps(report, indent=2)+"\n", encoding="utf-8")
    for status in ("new", "upgrade", "unchanged"):
        for masked in (False, True):
            group = [q for q in records if q["status"] == status and bool(q["relocations"]) == masked]
            print(status, "masked" if masked else "raw", len(group), "FDEs",
                  sum(q["length"] for q in group), "bytes",
                  sum(q["placed"]["raw_equal_bytes"] for q in group), "equal")
    print(len(placed), "source bytes,", len(finite), "finite only,",
          sum(q["wrong_binding_mismatches"] for q in records), "operand controls")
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

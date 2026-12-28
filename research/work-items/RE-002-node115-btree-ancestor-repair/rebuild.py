"""Test #115 BTree ancestor repair, shared and inline leaf removal, and cleanup edges."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import re
import runpy
import subprocess

from capstone.x86 import X86_OP_MEM, X86_OP_IMM

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PREVIOUS = HERE.parent / "RE-002-node115-btree-strides"
STRIDE = runpy.run_path(str(PREVIOUS / "rebuild.py"))
OLD, PAIR, TREE, PREV, NAME, only, require, sha, read_va, compare, relocate, cluster = (
    STRIDE[k] for k in ("OLD", "PAIR", "TREE", "PREV", "NAME", "only", "require", "sha",
                        "read_va", "compare", "relocate", "cluster"))
LEAF, FIX, SEARCH = OLD["LEAF"], "31fix_node_and_affected_ancestors", "11search_tree"
METHODS = (*OLD["METHODS"], FIX, SEARCH)
PARENTS = (STRIDE["PARENT"] / "comparison.json", PREVIOUS / "linked-comparison.json")
CLONE = HERE.parent / "RE-002-node115-btree-clone-link/linked-comparison.json"
ARCHIVES = ("unlinked.bin", "placed.bin")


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
    require(counts == [156, 103, 103, 50, 46, 107], f"method counts {counts}")
    return result


def validate_payload(image, links, key, va):
    _, payload, path = key
    data = bytes.fromhex(payload)
    if path:
        return (va in links and read_va(image, links[va], len(path.encode())) == path.encode()
                and read_va(image, va+8, 16) == data[8:])
    return read_va(image, va, len(data)) == data


def copies(image, links, key):
    """All equal records in the appropriate ELF section, including duplicate locations."""
    _, payload, path = key
    section = ".data.rel.ro" if path else ".rodata"
    s = only(x for x in PREV["sections"](image) if x["name"] == section)
    skip = 8 if path else 0
    needle = bytes.fromhex(payload)[skip:]
    raw = image[s["offset"]:s["offset"]+s["size"]]
    starts = [s["address"] + m.start()-skip for m in re.finditer(re.escape(needle), raw)
              if m.start() >= skip]
    return [v for v in starts if validate_payload(image, links, key, v)]


def direct(f):
    return f["kind"] == 4 and f["symbol"] != "_Unwind_Resume"


def bindings(image, links, body, parents, clone, required, measured):
    table, evidence = {}, []
    imports = OLD["LIFE"]["dynamic_symbols"](image)
    for parent in parents:
        for rec in parent["records"]:
            if rec["relocations"]:
                continue
            a = rec["start"]
            require(a not in measured and sha(body(a)) == rec["target_sha256"] ==
                    rec.get("source_body_sha256", rec.get("sha256")), "disjoint placed body")
            for f in rec["fields"]:
                if direct(f):
                    continue
                k = OLD["key"](a, f)
                va = TREE["address"](body(a), a, f)
                require(va == f["destination"], "earlier operand")
                if k in table:
                    require(table[k] == va, "earlier disagreement")
                    continue
                if isinstance(k, tuple):
                    require(validate_payload(image, links, k, va), "payload")
                elif k in ("memmove", "memcpy"):
                    require(imports[va] == k, "import")
                table[k] = va
                evidence.append(dict(start=a, offset=f["offset"], target_sha256=rec["target_sha256"],
                                     key=list(k) if isinstance(k, tuple) else k, destination=va))
    require(len(table) == 63, f"prior bindings {len(table)}")
    for k, slot in clone["fixed_bindings"].items():
        if k == "memcmp":
            require(imports[slot] == k, "memcmp import")
        elif k.endswith(("13unwrap_failed", "16panic_in_cleanup")):
            require(links[slot] == (0x1680C10 if k.endswith("13unwrap_failed") else 0x1680CAB),
                    "panic GOT slot")
        else:
            continue
        table[k] = slot
        evidence.append(dict(key=k, destination=slot, relative=links.get(slot)))
    # Always measure distance from the pre-existing records of the same kind.
    anchors = defaultdict(list)
    for k, va in table.items():
        if isinstance(k, tuple):
            anchors[k[0], bool(k[2])].append(va)
    for key in sorted(required-table.keys()):
        require(isinstance(key, tuple), f"unbound {key}")
        base = min(anchors[key[0], bool(key[2])])
        options = copies(image, links, key)
        close = only(v for v in options if abs(base-v) <= 144)
        require(close not in table.values() and len(options) > 1, "payload copies")
        table[key] = close
        evidence.append(dict(key=list(key), destination=close, candidates=options, anchor=base))
    require(len(table) == 75, f"data bindings {len(table)}")
    return table, evidence


def length_loads(ins):
    loads = defaultdict(list)
    for i in ins:
        if i.mnemonic != "movzx":
            continue
        op = i.operands[-1]
        if (op.type == X86_OP_MEM and op.size == 2 and op.mem.disp > 8
                and i.reg_name(op.mem.base) not in ("rsp", "rip")):
            loads[op.mem.disp].append(i.address)
    return loads


def cleanup_candidates(frames, body, layouts, excluded, repeat):
    """Find independent callers by length displacement, then count their direct calls."""
    patterns = defaultdict(dict)
    for group, disp in layouts:
        patterns[group][disp] = disp.to_bytes(4, "little")
    witnesses, choices = [], defaultdict(set)
    for a, frame in sorted(frames.items()):
        g = cluster(a)
        if a in excluded or abs(a-g) > 2**21 or not 300 < frame["end"]-a < 16000:
            continue
        raw = body(a)
        possible = [d for d, pat in patterns[g].items() if raw.count(pat) >= 2]
        if not possible:
            continue
        ins = list(TREE["MD"].disasm(raw, a))
        loads = length_loads(ins)
        for d in possible:
            if len(loads[d]) != 8:
                continue
            require(sum(i.size for i in ins) == len(raw), "partial cleanup witness")
            calls = defaultdict(list)
            for i in ins:
                if i.mnemonic == "call" and i.operands[0].type == X86_OP_IMM:
                    dst = i.operands[0].imm
                    if dst in frames:
                        calls[dst].append(i.address)
            for dst, sites in sorted(calls.items()):
                if len(sites) < repeat-1:
                    continue
                selected = len(sites) == repeat
                if selected:
                    choices[g, d].add(dst)
                witnesses.append(dict(start=a, end=frame["end"], target_sha256=sha(raw),
                                      group=g, displacement=d, loads=loads[d], sites=sites,
                                      destination=dst, selected=selected))
    return choices, witnesses


def survey(out, image, frames, body, links):
    parents = [json.loads(p.read_bytes()) for p in PARENTS]
    clone = json.loads(CLONE.read_bytes())
    baseline = json.loads(OLD["PARENT"].read_bytes())
    require(all(doc["target_sha256"] == PREV["DIGEST"] for doc in [*parents, clone, baseline]),
            "parent digest")
    defs = definitions(out)
    matches = OLD["candidates"](defs, frames, body)
    previous = {}
    for line in (HERE / "previous.txt").read_text(encoding="utf-8").splitlines():
        va, uid, source, digest = line.split()
        a = int(va, 16)
        require(a in matches and a not in previous and sha(body(a)) == digest, "prior FDE")
        previous[a] = uid, source, digest
    measured = set(matches)-{a for a, (_, s, t) in previous.items() if s == t}
    require((len(matches), len(previous), len(measured)) == (181, 130, 52), "survey")
    missed = set(parents[1]["unmatched_leaves"])
    leaves = {a for a, ns in matches.items() if defs[ns[0]][0] == LEAF}
    require(len(missed) == 83 and len(leaves) == 40 and leaves <= missed, "outstanding leaves")
    required = {OLD["key"](a, f) for a, ns in matches.items() for f in defs[ns[0]][4]
                if not direct(f)}
    table, evidence = bindings(image, links, body, parents, clone, required, measured)
    print("Shared bindings", len(table), flush=True)
    witnesses = {int(a): w for a, w in baseline["witnesses"].items()}
    layouts = {}
    for a in sorted(leaves):
        _, _, _, raw, fields = defs[matches[a][0]]
        if not any("4drop17h" in f["symbol"] for f in fields):
            continue
        ins = list(TREE["MD"].disasm(raw, a))
        require(sum(i.size for i in ins) == len(raw), "partial compiler disassembly")
        loads = length_loads(ins)
        d = only(k for k in loads if len(loads[k]) == max(map(len, loads.values())))
        require(sha(body(a)) == witnesses[a]["sha256"] and
                d == witnesses[a]["layout"]["length_field"], "layout")
        layouts[a] = cluster(a), d
    anchor = parents[1]["pair_drop"]
    require(len(layouts) == 24 and len(anchor["calls"]) == 7 and
            len(anchor["layout"]["length"]) == 8, "cleanup study")
    choices, callers = cleanup_candidates(frames, body, set(layouts.values()),
                                         set(matches) | witnesses.keys(), len(anchor["calls"]))
    for a, key in layouts.items():
        print(hex(a), key[1], [hex(dst) for dst in sorted(choices[key])], flush=True)
    return defs, matches, measured, previous, missed-leaves, table, evidence, layouts, choices, callers


def run(out):
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha(image) == PREV["DIGEST"], "node #115 digest")
    frames = {f["start"]: f for f in PREV["fde_extents"](image)[1] if f["section"] == ".text"}
    links = PREV["relative_relocations"](image)

    def body(a):
        return read_va(image, a, frames[a]["end"]-a)

    (defs, matches, measured, previous, missed, table, evidence, layouts, choices,
     callers) = survey(out, image, frames, body, links)
    helpers = defaultdict(set)
    original, placed = bytearray(), bytearray()
    records, witnesses = [], []

    def order(a):
        method = defs[matches[a][0]][0]
        return method == LEAF, method == FIX, a

    for a in sorted(matches, key=order):
        aliases = sorted(matches[a])
        method, obj, sym, raw, fields = defs[aliases[0]]
        profile = PAIR["profile"](image, frames[a], obj, sym, links)
        for name in aliases[1:]:
            m, o, s, code, specs = defs[name]
            require((method, raw) == (m, code), "alias body")
            for x, y in zip(fields, specs, strict=True):
                require(all(x[k] == y[k] for k in ("offset", "kind", "addend")), "alias field")
                require(direct(x) == direct(y) and (direct(x) or
                        OLD["key"](a, x) == OLD["key"](a, y)), "alias reference")
            PAIR["profile"](image, frames[a], o, s, links)
        fixed, pending, options = [], [], []
        for j, f in enumerate(fields):
            if not direct(f):
                fixed.append(dict(f, destination=table[OLD["key"](a, f)]))
                continue
            require(method in (LEAF, FIX) and raw[f["offset"]-1] == 0xE8, "repair call")
            callees = sorted({defs[name][4][j]["symbol"] for name in aliases})
            if "4drop17h" in f["symbol"]:
                require(all("4drop17h" in n for n in callees), "mixed cleanup call")
                targets = sorted(choices[layouts[a]])
            else:
                require(all("5btree" in n for n in callees), "unexpected call")
                targets = sorted({x for n in callees for x in helpers[cluster(a), n]})
            options.append(dict(offset=f["offset"], callees=[dict(symbol=n) for n in callees],
                                candidates=targets))
            if len(targets) == 1:
                fixed.append(dict(f, destination=only(targets)))
            else:
                pending.append(f)
        code = relocate(raw, a, fixed)
        actual = body(a)
        result = compare(code, actual, pending)
        require(result["relocation_qualified"] and result["raw_equal"] == (not pending),
                f"placement {a:#x}")
        if method != LEAF:
            require(not pending, f"unresolved helper {a:#x}")
            for name in aliases:
                helpers[cluster(a), name].add(a)
        if a not in measured:
            witnesses.append(dict(start=a, target_sha256=sha(actual),
                                  aliases=[dict(symbol=n) for n in aliases]))
            continue
        uid = f"node115-btree-ancestor-{a:x}"
        if a in previous:
            uid, prior, _ = previous[a]
            require(a == 0x1C62220 and sha(raw) == prior and not pending, "prior compiler body")

        for field in fixed:
            wrong = [dict(g, destination=g["destination"]+8) if g is field else g for g in fixed]
            trial = relocate(raw, a, wrong)
            require(not compare(trial, actual, pending)["relocation_qualified"], "operand control")
        require(not compare(bytes([code[0] ^ 1])+code[1:], actual, pending)["relocation_qualified"]
                and not compare(code, read_va(image, a+1, len(raw)), pending)["relocation_qualified"],
                "opcode or boundary control")
        # A successful trial cannot select a destination for the registered bytes.
        for opt in options:
            if len(opt["candidates"]) <= 1:
                continue
            field = only(f for f in pending if f["offset"] == opt["offset"])
            rest = [g for g in pending if g is not field]
            trials = []
            for dst in opt["candidates"]:
                trial = relocate(code, a, [dict(field, destination=dst)])
                trials.append(dict(destination=dst, sha256=sha(trial),
                                   comparison=compare(trial, actual, rest)))
            opt["trials"] = trials
        records.append(dict(id=uid, status="upgrade" if a in previous else "new",
                            start=a, end=frames[a]["end"], method=method, cluster=cluster(a),
                            length_field=layouts[a][1] if a in layouts else None,
                            aliases=[dict(symbol=n) for n in aliases], compiler_sha256=sha(raw),
                            source_offset=len(placed), source_body_sha256=sha(code),
                            target_sha256=sha(actual), unlinked=compare(raw, actual, fields),
                            placed=result, fields=fixed, relocations=pending, options=options,
                            wrong_binding_mismatches=len(fixed), unwind=profile))
        original.extend(raw)
        placed.extend(code)
    require(len(records) == 52 and len(witnesses) == 129, "comparison scope")
    inputs = (HERE / "previous.txt", HERE / "probe.rs", PREVIOUS / "rebuild.py",
              *PARENTS, CLONE, OLD["PARENT"], NAME["HERE"] / "Cargo.lock", NAME["HERE"] / "Cargo.toml")
    report = dict(target_sha256=sha(image), compiler=subprocess.check_output(
                      ["rustc", "+1.95.0", "-vV"], text=True).strip(),
                  inputs={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in inputs},
                  bindings=evidence, witnesses=witnesses, cleanup_callers=callers,
                  records=records, placed_sha256=sha(placed), unmatched_leaves=sorted(missed))
    for name, data in zip(ARCHIVES, (original, placed), strict=True):
        (out / name).write_bytes(data)
    (out / "comparison.json").write_text(json.dumps(report, indent=2)+"\n", encoding="utf-8")
    for status in ("new", "upgrade"):
        for masked in (False, True):
            group = [q for q in records if q["status"] == status and bool(q["relocations"]) == masked]
            print(status, "masked" if masked else "raw", len(group), "FDEs",
                  sum(q["end"]-q["start"] for q in group), "bytes",
                  sum(q["placed"]["raw_equal_bytes"] for q in group), "equal")
    print(len(placed), "source bytes,", sum(len(q["relocations"]) for q in records), "open calls,",
          sum(q["wrong_binding_mismatches"] for q in records), "operand controls")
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

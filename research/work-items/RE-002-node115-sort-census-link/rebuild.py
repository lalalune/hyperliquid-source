"""Rebuild earlier #115 sort windows with the independent locked collections harness."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import runpy
import tempfile

HERE = Path(__file__).resolve().parent
R = runpy.run_path(str(HERE.parent / "RE-002-node115-sort-reverse-link" / "rebuild.py"))
S, C = R["S"], R["C"]
require, digest = R["require"], R["digest"]
PIVOT, SMALL, QUICK, DRIFT = R["PIVOT"], R["SMALL"], R["QUICK"], R["DRIFT"]
CENSUSES = {
    "thinlto-wave2-census": "w2-thinlto",
    "thinlto-wave3-census": "w3-thinlto-rust-core",
    "thinlto-wave4-census": "w4-thinlto-rust-core",
    "rust-vendor-wave5-census": "rust-vendor-w5-rust-core",
    "rust-vendor-wave7-census": "rust-vendor-w7-rust-core",
    "rust-vendor-wave8-census": "rust-vendor-w8-rust-core",
    "rust-tls-runtime-census": "rust-tls-rt-rust-core",
}


def select(deps):
    templates = R["compile_templates"](deps, [])
    by_hash = defaultdict(list)
    for name, (raw, _) in sorted(templates.items()):
        by_hash[digest(raw)].append(name)
    selected, metadata, missing, checks = [], {}, [], []
    for packet, prefix in CENSUSES.items():
        directory = HERE.parent / ("RE-002-node115-" + packet)
        data = (directory / "census.json").read_bytes()
        metadata[packet] = digest(data)
        code = (directory / "bodies.bin").read_bytes()
        for row in json.loads(data)["records"]:
            old = row["symbol"]
            if row["dependency"] != "rust-core" or not old.startswith((PIVOT, SMALL, QUICK, DRIFT)):
                continue
            if not row["relocations"]:
                continue
            key = f'node115-{prefix}-{row["start"]:x}'
            names = [s for s in by_hash[row["source_body_sha256"]] if s.split("17h")[0] == old.split("17h")[0]]
            if not names:
                missing.append(key)
                continue
            pos = row["source_offset"]
            original = code[pos:pos + row["end"] - row["start"]]
            normalized = dict(row, id=key, relocations=[dict(f, type=f["kind"]) for f in row["relocations"]])
            for name in names:
                require(templates[name][0] == original, "unlinked source differs")
                checks.append(dict(normalized, source_symbol=name))
            selected.append((normalized, names))
    # The second pass resolves any local STT_SECTION references for each eligible alias.
    templates = R["compile_templates"](deps, checks)
    return sorted(selected, key=lambda pair: pair[0]["start"]), templates, metadata, missing


def generate(deps):
    node = S["NODE"].read_bytes()
    require(digest(node) == S["TARGET"], "node #115 SHA-256")
    read, unique_slot, fixed = S["index_node"](node)
    rows, templates, census_hashes, missing = select(deps)
    quick = []
    by_hash = defaultdict(dict)
    helper_names = set()
    for row, names in rows:
        for name in names:
            by_hash[row["source_body_sha256"]][name] = templates[name]
            helper_names.update(f[3] for f in templates[name][1] if name.startswith(SMALL) and f[3].startswith(SMALL))
        if names[0].startswith(QUICK):
            quick.append(dict(row, source_symbol=names[0]))
    reverse = S["reverse_edges"](quick, by_hash, read)
    frames = {x["start"]: x["end"] for x in C["fde_extents"](node)[1] if x["section"] == ".text"}
    text = next(s for s in C["sections"](node) if s["name"] == ".text")
    shift = text["offset"] - text["address"]
    helpers = {}
    for name in sorted(helper_names):
        tpl = templates[name]
        helpers[name] = sorted(va for va, end in frames.items() if end - va == len(tpl[0])
                               and R["place"](tpl, va, fixed) == node[va + shift:end + shift])
        require(helpers[name], "missing small-sort helper")
    independent, finite = bytearray(), bytearray()
    accepted, searched, used, deferred = [], [], {}, []
    for row, names in rows:
        va = row["start"]
        if names[0].startswith(QUICK):
            continue
        candidates, controls, methods, witnesses = defaultdict(list), {}, {}, {}
        for symbol in names:
            tpl = templates[symbol]
            fields = tpl[1]
            refs = {f[3] for f in fields}
            extra = refs - fixed.keys()
            if symbol.startswith(PIVOT):
                if extra != {symbol}:
                    continue
                require(sum(f[3] == symbol for f in fields) == 3, "pivot self-call count")
                variable, bindings, method = symbol, [va], "recursive pivot"
            elif symbol.startswith(DRIFT):
                variable, = extra
                edge = reverse.get((va, symbol, variable))
                if edge is None:
                    continue
                require(variable.startswith(QUICK) and sum(f[3] == variable for f in fields) == 4,
                        "drift callbacks")
                caller, offset = edge
                bindings, method = [unique_slot(caller)], "reverse caller"
                witnesses[symbol] = dict(caller=caller, field=caller + offset, slot=bindings[0],
                                         compiler_symbol=variable)
            elif extra:
                variable, = extra
                bindings, method = helpers[variable], "small-sort helper"
            else:
                variable, method = fields[0][3], "fixed imports"
                bindings = [fixed[variable]]
            for target in bindings:
                linked = R["place"](tpl, va, {**fixed, variable: target})
                candidates[linked].append((symbol, variable, target))
                methods[linked] = method
                if method == "recursive pivot":
                    wrong = next(other["start"] for other, aliases in rows
                                 if aliases[0].startswith(PIVOT) and other["start"] != va)
                elif method == "small-sort helper":
                    wrong = next(v for values in helpers.values() for v in values if v != target)
                else:
                    wrong = fixed["memcmp"] if target != fixed["memcmp"] else fixed["memcpy"]
                controls[linked] = R["place"](tpl, va, {**fixed, variable: wrong})
            used[symbol] = dict(sha256=digest(tpl[0]), fields=fields)
        native = read(row)
        if native not in candidates:
            deferred.append(dict(id=row["id"], trials=len(candidates)))
            continue
        matches = candidates[native]
        symbol, variable, binding = matches[0]
        linked = R["place"](templates[symbol], va, {**fixed, variable: binding})
        control = controls[linked]
        require(linked == native and control != native, "wrong binding control")
        code, items = (independent, accepted) if len(candidates) == 1 else (finite, searched)
        rec = dict(id=row["id"], offset=len(code), length=len(linked), sha256=digest(linked),
                   source_symbol=symbol, previous_symbol=row["symbol"], method=methods[linked],
                   binding=binding, candidate_count=len(candidates), matching_symbols=[n for n, _, _ in matches],
                   before_raw_equal_bytes=sum(a == b for a, b in zip(templates[symbol][0], native)),
                   wrong_binding_mismatches=sum(a != b for a, b in zip(control, native)))
        if symbol in witnesses:
            rec["quicksort_witness"] = witnesses[symbol]
        items.append(rec)
        code.extend(linked)
    require((len(accepted), len(searched), len(deferred), len(missing), len(quick))
            == (186, 15, 0, 78, 2), "sort comparison cohort changed")
    result = {}
    for prefix, code, records in (("linked", independent, accepted), ("finite", finite, searched)):
        output = dict(target_sha256=S["TARGET"], census_hashes=census_hashes, bytes=len(code),
                      raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records),
                      linked_sha256=digest(code))
        if prefix == "linked":
            output.update(fixed_bindings=fixed, source_templates=used, helpers=helpers,
                          unrepresented=missing, deferred=deferred, held_out=[r["id"] for r in quick])
        output.update(records=records)
        result[prefix + "-code.bin"] = bytes(code)
        result[prefix + "-comparison.json"] = (json.dumps(output, indent=2) + "\n").encode()
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deps", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        deps = args.deps or C["rebuild_harness"](Path(tmp))
        result = generate(deps.resolve())
    for name, raw in result.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(raw)
        else:
            require((HERE / name).read_bytes() == raw, f"{name} differs")
        print(digest(raw), name)


if __name__ == "__main__":
    main()

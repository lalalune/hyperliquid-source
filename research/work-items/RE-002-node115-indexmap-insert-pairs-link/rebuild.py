"""Place Wave 13 IndexMap insertions using disjoint ordered grow and rehash pairs."""
from collections import defaultdict
from pathlib import Path
import argparse
import json
import runpy
import struct

import capstone

PACKET = Path(__file__).resolve().parent
I = runpy.run_path(str(PACKET.parent / "RE-002-node115-indexmap-insert-link/rebuild.py"))
P = runpy.run_path(str(PACKET.parent / "RE-002-node115-indexmap-raw-groups-link/rebuild.py"))
V, Z, S, T, F, digest, fields, require, read = (
    P[k] for k in ("V", "Z", "S", "T", "F", "digest", "fields", "require", "read")
)
TRY, RESERVE = "17try_reserve_exact", "13reserve_exact"
GROW, REHASH = "8grow_one", "14reserve_rehash"


W13 = PACKET.parent / "RE-002-node115-wave13-monomorph-census"
CENSUS = "efe4db24f7e37ddce9fd75f49ab721e573148c01dec48187befdeec626aacfb5"
CODE = "86b501e3627aefbdc31d6c3d71ac03c15b1e449e88238b7de2274e7b47df1a58"


def sources(p, args):
    V["versions"](p, args)
    registry = args.registry.read_bytes()
    require(digest(registry) == P["REGISTRY"], "historical registry")
    records = (W13 / "census.json").read_bytes()
    archive = (W13 / "bodies.bin").read_bytes()
    require(digest(records) == CENSUS and digest(archive) == CODE, "Wave 13 source archive")
    windows = json.loads(records)["windows"]
    p.rows, p.got_options, layout = {}, {}, {}
    for row in json.loads(registry)["windows"]:
        if not (row["target"] == "node115" and row["id"].startswith("node115-w13-") and
                "IndexMapCore" in row["label"] and "11insert_full17h" in row["label"]):
            continue
        v = row["start"]
        key = row["source"]["body_sha256"]
        old = windows[row["relocations"]["pointer"][1]]
        offset = row["source"]["offset"]
        body = archive[offset:offset+old["bytes"]]
        require(key == digest(body) == old["source_body_sha256"] and old["id"] == row["id"] and old["start"] == v and
                old["target_body_sha256"] == row["target_body_sha256"], "historical identity")
        refs = [(f["offset"], f["type"], f["addend"], f["width"]) for f in old["relocations"]]
        require(row["end"] == p.frames[v] == v + len(body) and layout.setdefault(key, refs) == refs, "original row")
        p.rows[v] = dict(row, alternate_id=row["id"])
    require(len(p.rows) == 17 and len(layout) == 5, "original Wave 13 insertion family")
    p.excluded = set(p.rows)
    builds = {f.name.split(".")[0] for f in sorted(args.deps.glob("hl_w20_vd_binc-*.hl_w20_vd_libc-*.rcgu.o"))
              if V["CORE"] in f.read_bytes()}
    build, = builds
    files = sorted(f for f in sorted(args.deps.glob(build + ".*.rcgu.o"))
                   if f.name.split(".")[1].startswith(("hl_w20_vd_libc", "hl_w20_vd_binc", "core-", "alloc-")))
    p.symbols, _ = T["objects"](files)
    compiled = {}
    for name, (obj, sym) in sorted(p.symbols.items()):
        if sym["st_info"]["type"] != "STT_FUNC" or "11insert_full17h" not in name:
            continue
        raw = obj.get_section(sym["st_shndx"]).data()
        key = digest(raw)
        if key not in layout or len(raw) == 913:
            continue
        refs = fields(obj, sym)
        require(not sym["st_value"] and sym["st_size"] == len(raw) and
                [(j, k, a, 4) for j, k, a, s in refs] == layout[key] and
                all(raw[j:j+4] == bytes(4) and a == -4 for j, k, a, s in refs), "compiler section and fields")
        item = obj, sym, raw, refs
        try:
            spec = I["helpers"](p, item)
        except ValueError as e:
            require(str(e) == "callee candidates", "unexpected helper error")
            continue
        if all(x["candidates"] for x in spec.values()):
            compiled.setdefault(key, item)
    require(len(compiled) == 4, "four layouts with independently located helpers")
    return dict(sorted(compiled.items()))

def choose(p, compiled, index, sets):
    runs = {g: sorted(events.values(), key=lambda e: e["va"]) for g, events in sets.items() if len(events) >= 12}
    (first, second, third) = sorted(runs, key=lambda g: runs[g][0]["va"])
    require([len(runs[g]) for g in (first, second, third)] == [24, 24, 32], "outside insertion runs")
    slots = {}
    for group, events in runs.items():
        slots[group] = [e["pair"][1][1] for e in events]
        require(len({e["cluster"] for e in events}) == 1, "one source location cluster per run")
    require(slots[first] == sorted(set(slots[first])) and slots[second] != sorted(slots[second]) and
            slots[third] != sorted(slots[third]), "only first run is strictly increasing")
    require(all(e["pair"][0][1] + 8 == e["pair"][1][1] for g in (first, third) for e in runs[g]),
            "adjacent GOT slots")
    low, high = min(slots[third]), max(slots[third])
    run = list(range(low, high+1, 16))
    require(len(run) == 33 and len(set(slots[third])) == 32 and set(slots[first]) <= set(slots[third]),
            "one absent reference layout")
    left = sorted(v for v in p.rows if v < runs[second][0]["va"])
    right = sorted(v for v in p.rows if v >= runs[second][0]["va"])
    require(len(left) == 9 and len(right) == 8 and all(runs[second][0]["va"] < v < runs[second][-1]["va"]
                                                         for v in right), "two measured cohorts")
    order = sorted(left + list(sets[first]))
    assignment = dict(zip(order, run, strict=True))
    require(all(assignment[v] == e["pair"][1][1] for v, e in sets[first].items()), "all 24 outside landmarks")
    plans, held = {}, {}
    per_key = defaultdict(list)
    for group, positions in ((first, left), (second, right)):
        for v in positions:
            row = p.rows[v]
            key = row["source"]["body_sha256"]
            if group == first:
                slot = assignment[v]
                if key not in compiled:
                    require(row["end"] - v == 913 and slot not in slots[third], "distinct unsupported layout")
                    held[v] = "no compatible helper in the measured 1953/1969-byte rehash families"
                    continue
                per_key[key].append(slot)
                basis = "rank among 24 outside landmarks"
            else:
                choices = per_key[key]
                if len(choices) != 1:
                    require(len(choices) == 5 and row["end"] - v == 924, "repeated specialization")
                    held[v] = "five compatible first-run assignments"
                    continue
                slot, = choices
                basis = "single first-run specialization"
            options = sorted(s for s, d in p.got.items() if d in index[key][REHASH]["candidates"])
            require(slot in slots[third] and slot in options and p.got[slot-8] in index[key][GROW]["candidates"],
                    "both compiled helper shapes")
            if group == second:
                require(p.got[slot] not in {p.got[s] for s in slots[group]}, "unused second-run rehash")
            plan = dict(key=key, group=group, slot=slot, cluster=runs[group][0]["cluster"], options=options, basis=basis)
            I["prove"](p, plan, index, sets)
            require(plan["grow"]["source_shape"], "outside grow match")
            plans[v] = plan
    require(len(plans) == 11 and len(held) == 6, "whole scope")
    return plans, held, assignment, runs


def compare(args):
    p = S["Placement"](args.deps)
    p.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    compiled = sources(p, args)
    index, sets, tables = I["clusters"](p, compiled)
    plans, held, assignment, runs = choose(p, compiled, index, sets)
    predicted, alternatives = {}, []
    for v, plan in sorted(plans.items()):
        key = plan["key"]
        obj, sym, raw, refs = compiled[key]
        destinations = dict(zip((TRY, RESERVE), plan["group"], strict=True))
        destinations.update({GROW: plan["slot"] - 8, REHASH: plan["slot"]})
        links = []
        for ref in refs:
            j, kind, addend, s = ref
            roles = [name for name, helper in index[key].items() if helper["offset"] == j]
            if roles:
                role, = roles
                helper = index[key][role]
                field = F["field"](ref, role, destinations[role], helper["source_sha256"])
                options = (helper["candidates"] if kind == 4 else
                           [slot for slot, callee in p.got.items() if callee in helper["candidates"]])
            else:
                field = V["link"](p, obj, ref, tables[plan["cluster"]], None, {})
                options = []
                if field["role"] == "location":
                    location = V["key_for"](p, obj, s)
                    options = [t[location] for t in tables.values() if location in t]
            links.append(field)
            alternatives.extend((v, j, addend, x) for x in sorted(set(options) - {field["destination"]}))
        predicted[v] = links, []
    # Read the caller operands only after all predictions have been frozen.
    for v, plan in plans.items():
        raw = compiled[plan["key"]][2]
        native = read(p.text, v, len(raw))
        p.rows[v]["original_equal"] = sum(a == b for a, b in zip(raw, native, strict=True))
    controls = []
    for v, j, addend, other in alternatives:
        disp = struct.pack("<i", other+addend-v-j)
        require(disp != read(p.text, v+j, 4), "alternative assignment")
        controls.append(dict(va=v, offset=j, other=other, encoded=disp.hex()))
    inputs = dict(lock=V["LOCK"], census=CENSUS, baseline_sha256=P["REGISTRY"], controls=controls, helpers=index,
                  plans=plans, unscored=held, order=assignment, runs=[dict(group=g, events=e) for g, e in sorted(runs.items())])
    result = Z["X"]["score"](p, compiled, predicted, [], inputs)
    records = json.loads(result["linked-comparison.json"])["records"]
    require(len(records) == 11 and len(result["linked-code.bin"]) == 10834 and not result["partial-code.bin"],
            "11 complete FDEs")
    for r in records:
        v = int(r["id"].rsplit("-", 1)[1], 16)
        raw = bytearray(result["linked-code.bin"][r["offset"]:r["offset"]+r["length"]])
        native = read(p.text, v, p.frames[v] - v)
        require(raw == native, "unmasked comparison")
        for i in range(len(raw)):
            raw[i] ^= 1
            require(raw != native, "one-bit corruption")
            raw[i] ^= 1
    print(S["TARGET"], "11 FDEs, 10834 bytes,", len(controls), "alternates and 10834 bit flips rejected")
    return result

if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry",type=Path)
    parser.add_argument("vd",type=Path)
    parser.add_argument("new",type=Path)
    parser.add_argument("archives",type=Path)
    parser.add_argument("deps",type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")

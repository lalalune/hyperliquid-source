"""Close the remaining three Wave 3 hashbrown ranges in the codec harness."""
import argparse
from bisect import bisect_right
import json
from pathlib import Path
import runpy
import struct

import capstone

PACKET = Path(__file__).resolve().parent
N = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-http-map-link/rebuild.py"))
A = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-alloy-link/rebuild.py"))
H, P, Z, S, T, F, digest, fields, read, require = (
    N[k] for k in ("H", "P", "Z", "S", "T", "F", "digest", "fields", "read", "require")
)
R = A["R"]
W3 = N["W3"]
LOCK = "097c3509c4515bb4c86cf1f6df736e843c309cb1f7ba650c3e16f8751ca7b92f"
MANIFEST = "1a04c2e78b49e5159a8ddcc0863e0df1a1162d175a3a6e0d14ba5b6eeeac1acf"
MAIN = "3a6d991a4b025a193cd9830aefe22ac3f3e46ffea7d50b876f3bcedd145dbba0"
RESERVE = "5e8ab0ebeda533c76915a7a24a23d36bdb8ded0df2b3f5ec990032b56cf49506"
DROP = "d84ba75de52431cc94c5ca0d15322663f5fd5c297803a1a1bfd0cfb44e77943e"


def templates(p, args):
    src, records, prior = (W3 / "bodies.bin").read_bytes(), (W3 / "records.json").read_bytes(), args.registry.read_bytes()
    require(digest(src) == N["ARCHIVE"] and digest(records) == N["CENSUS"] and digest(prior) == P["REGISTRY"],
            "pinned census")
    require([digest((W3 / "w3_sys_codec" / f).read_bytes()) for f in ("Cargo.lock", "Cargo.toml", "src/main.rs")]
            == [LOCK, MANIFEST, MAIN], "Wave 3 codec harness")
    registry = {r["start"]: r for r in json.loads(prior)["windows"] if r["target"] == "node115"}
    p.omit = {r["start"] for r in json.loads(records)["records"] if r["crate"] == "hashbrown"}
    paths = sorted(f for f in sorted(args.deps.glob("zforks_w3_sys_codec-*.rcgu.o"))
                   if f.name.split(".")[1].startswith(("log4rs-", "sysinfo-", "hashbrown-", "core-", "alloc-")))
    p.symbols, _ = T["objects"](paths)
    p.got_options, p.rows, compiled, previous = {}, {}, {}, []
    for w in json.loads(records)["records"]:
        if w["bin_name"] != "zforks_w3_sys_codec" or w["crate"] != "hashbrown":
            continue
        key = w["source_body_sha256"]
        v, start = w["start"], w["source_offset"]
        r = registry[v]
        obj, sym = p.symbols[w["symbol"]]
        code = obj.get_section(sym["st_shndx"]).data()
        refs = fields(obj, sym)
        require(not sym["st_value"] and sym["st_size"] == len(code) == w["size"] and
                key in (RESERVE, DROP) and key == digest(code) and code == src[start:start+len(code)] and
                r["end"] == w["end"] == p.frames[v] == v+len(code) and r["target_body_sha256"] == w["target_body_sha256"],
                "full FDE and original compiler body")
        require([(j, k, a, 4) for j, k, a, s in refs] ==
                [(f["offset"], f["kind"], f["addend"], f["width"]) for f in w["relocations"]] and
                all(code[j:j+4] == bytes(4) and a == -4 for j, k, a, s in refs), "compiler field layout")
        if r["source"]["body_sha256"] == r["target_body_sha256"]:
            require(key == DROP, "already linked duplicate drop")
            previous.append(v)
        else:
            require(r["source"]["body_sha256"] == key, "original registry")
            p.rows[v] = dict(r, alternate_id=r["id"])
        compiled[key] = obj, sym, code, refs
    require(len(previous) == 1 and len(p.rows) == 3, "disjoint cohort")
    for key, (o, t, _, _) in compiled.items():
        candidates = {v for v, r in p.rows.items() if r["source"]["body_sha256"] == key}
        require(set(p.function(o, t)[2]) == candidates | (set(previous) if key == DROP else set()),
                "whole-ELF search")
    return compiled, registry, previous


def routes(p, compiled, registry):
    obj, t, raw, refs = compiled[RESERVE]
    allocs = {v for v, r in registry.items() if "fallible_with_capacity" in r["label"]
              and r["end"]-v in (428, 457) and r["source"]["body_sha256"] == r["target_body_sha256"]}
    hashes = {v for v, r in registry.items() if "8hash_one17h" in r["label"] and r["end"]-v in (404, 325)}
    for v in allocs | hashes:
        r = registry[v]
        native = read(p.text, v, p.frames[v]-v)
        require(p.frames[v] == r["end"] and digest(native) == r["target_body_sha256"], "outside helper")
        if v in hashes:
            code, layout = H["archived"](r, None)
            omit = {j+i for j, k, a, w in layout for i in range(w)}
            candidates = [q for q in p.by_length[len(code)]
                          if all(i in omit or x == y for i, (x, y) in
                                 enumerate(zip(code, read(p.text, q, len(code)), strict=True)))]
            require(candidates == [v], "unique hash template")
    direct = [s for j, k, a, s in refs if k == 4]
    constructor, first, second = direct
    require("fallible_with_capacity" in constructor.name and "8hash_one17h" in first.name and
            first.name == second.name, "reserve roles")
    _, callee, hits = p.function(obj, constructor)
    require(callee["st_size"] == 457 and set(hits) <= allocs and len(hits) == 1, "separate compiler variant")
    owner, fn = p.resolve(obj, first)
    body = owner.get_section(fn["st_shndx"]).data()
    omit = {j+i for j, k, a, s in fields(owner, fn) for i in range(4)}
    require(len(body) == 343 and len(hashes) == 2, "compiler hash")
    for q in p.by_length[len(body)]:
        require(any(i not in omit and a != b for i, (a, b) in
                    enumerate(zip(body, read(p.text, q, len(body)), strict=True))), "negative hash template")
    starts = sorted(p.frames)
    _, _, indirect = S["external_refs"](p.text, p.rows, set())
    sites = H["outside"](p, allocs)
    routes = {}
    for v, r in p.rows.items():
        if r["source"]["body_sha256"] != RESERVE:
            continue
        slot = p.slot_for(v)
        site, = indirect[slot]
        parent = starts[bisect_right(starts, site)-1]
        calls, ops = P["G"]["N"]["disassemble"](p, parent)
        require(parent not in p.rows and ops[site][0] == "call" and read(p.text, site, 2) == b"\xff\x15" and
                site+6 + struct.unpack("<i", read(p.text, site+2, 4))[0] == slot, "independent indirect caller")
        hash_fn, = [dst for dst, qs in calls.items() if qs]
        require(hash_fn in hashes and len(calls[hash_fn]) == 1 and calls[hash_fn][0] < site, "single earlier hash")
        near = sorted(sites, key=lambda q: abs(q[0]-v))[:3]
        alloc, = {dst for q, fn, dst in near}
        require(len({fn for q, fn, dst in near}) == 3 and alloc not in hits and
                min(allocs, key=lambda a: abs(a-v)) == alloc, "three nearest other constructor users")
        routes[v] = dict(parent=parent, slot=slot, site=site, hash_call=calls[hash_fn][0], hash=hash_fn,
                         allocation=alloc, witnesses=near)
    require({r["hash"] for r in routes.values()} == hashes, "both distinct hashes")
    return routes, hashes, allocs, dict(compiler_capacity=sorted(hits), unmatched_hash=digest(body))


def compare(args):
    p = S["Placement"](args.deps)
    p.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    compiled, registry, previous = templates(p, args)
    routes_by_va, hashes, allocs, negatives = routes(p, compiled, registry)
    A["imports"](p)
    panic = A["panic"](p, compiled)
    predicted, alternatives, controls = {}, set(), []
    for v, row in sorted(p.rows.items()):
        obj, t, code, refs = compiled[row["source"]["body_sha256"]]
        links = []
        for ref in refs:
            j, k, a, s = ref
            if k == 9:
                f = R["static_link"](p, obj, ref, {})
                opts = [p.imports["_rjem_calloc"]]
            elif k == 4:
                role = "allocation" if j == 109 else "hash"
                opts = allocs if role == "allocation" else hashes
                f = F["field"](ref, "callee", routes_by_va[v][role], role)
            else:
                x, y = p.resolve(obj, s)
                if x.get_section(y["st_shndx"]).name.startswith(".data.rel.ro"):
                    f = F["field"](ref, "descriptor", panic["descriptor"], panic["path"])
                    opts = []
                else:
                    data, opts = p.literal(x, y)
                    if data == R["OVERFLOW"]:
                        require(len(opts) == 7 and panic["literal"] in opts, "outside overflow literal")
                        f = F["field"](ref, "message", panic["literal"], data.decode())
                    else:
                        require(data == b"\x80"*16, "control group")
                        addr, = opts
                        f = F["field"](ref, "literal", addr, data.hex())
            links.append(f)
            alternatives.update((v, j, dst) for dst in opts if dst != f["destination"])
        predicted[v] = links, []
    for v, j, dst in sorted(alternatives):
        value = struct.pack("<i", dst-v-j-4)
        require(value != read(p.text, v+j, 4), "incorrect destination")
        controls.append(dict(va=v, offset=j, other=dst, encoded=value.hex()))
    for v, row in p.rows.items():
        code = compiled[row["source"]["body_sha256"]][2]
        row["original_equal"] = sum(a == b for a, b in zip(code, read(p.text, v, len(code)), strict=True))
    inputs = dict(lock=LOCK, baseline_sha256=P["REGISTRY"], census=N["CENSUS"], archive=N["ARCHIVE"],
                  routes=routes_by_va, controls=controls, rejected=negatives, already_linked=previous, panic=panic)
    result = Z["X"]["score"](p, compiled, predicted, [], inputs)
    linked = result["linked-code.bin"]
    require(len(linked) == 2851, "three complete bodies")
    for row in json.loads(result["linked-comparison.json"])["records"]:
        v = int(row["id"].rsplit("-", 1)[1], 16)
        code = bytearray(linked[row["offset"]:row["offset"]+row["length"]])
        native = read(p.text, v, p.frames[v]-v)
        require(code == native, "unmasked FDE")
        for j in range(len(code)):
            code[j] ^= 1
            require(code != native, "bit mutation")
            code[j] ^= 1
    print(S["TARGET"], "3 FDEs, 22 transfers,", len(controls), "wrong destinations and 2851 bit flips rejected")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("deps", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift " + name)
        print(f"{digest(data)}  {name}")

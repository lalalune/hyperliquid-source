"""Place the Wave 3 table operations from the revm 41 build."""
import argparse
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
L = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-log4rs-map-link/rebuild.py"))
Q, J, A, R, B, S, T, F, digest, fields, read, require = (
    L[k] for k in ("Q", "J", "A", "R", "B", "S", "T", "F", "digest", "fields", "read", "require")
)
W3 = PACKET.parent / "RE-002-node115-thinlto-wave3-census"
BIN = "thinlto_w3_revm41"
CENSUS = "b9807f834400a7801500bced0129b341b8973e7feb388a674678b7d5e28f0f63"
ARCHIVE = "87ea236a3630be1723a4da484667778997fee6e842c4eb7f9e405f73ffc5bbf1"
LOCK = "ff6f323a6e2bf2663985c0fdba04a9c8a82c5dc5c2515078928d9ac0c51034a1"
MANIFEST = "8e90f698f3a72f9c58cd458e9b0467ce2afe13e5cb652e004dd8e87f586fa5f1"
MAIN = "9ba7b693ba67935cdafe82414beef8e7d0651ffa6c10b0af4ef8a80352ad3e8f"
LENGTHS = {1738, 224, 214, 345, 349, 239, 807, 1083, 270, 1085, 1094, 124}


def prepare(p, args, lengths):
    prior = args.registry.read_bytes()
    census = (W3 / "census.json").read_bytes()
    src = (W3 / "bodies.bin").read_bytes()
    require((digest(prior), digest(census), digest(src)) == (Q["PRIOR"], CENSUS, ARCHIVE), "Wave 3 and baseline")
    require([digest((W3 / "w3_revm41" / f).read_bytes()) for f in ("Cargo.lock", "Cargo.toml", "src/main.rs")] ==
            [LOCK, MANIFEST, MAIN], "harness")
    reg = {w["start"]: w for w in json.loads(prior)["windows"] if w["target"] == "node115"}
    p.rows, p.got_options, compiled = {}, {}, {}
    prefixes = (BIN, "hashbrown-", "core-", "alloc-", "foldhash-", "revm_", "alloy_eip7928-", "alloy_trie-",
                "jsonrpsee_core-", "alloy_primitives-")
    paths = sorted(f for f in sorted(args.deps.glob(BIN+"-*.rcgu.o")) if f.name.split(".")[1].startswith(prefixes))
    p.symbols, _ = T["objects"](paths)
    rejected = []
    for w in json.loads(census)["records"]:
        v = w["start"]
        n = w["end"]-v
        if w["crate"] != "hashbrown" or w["bin_name"] != BIN or n not in lengths:
            continue
        r = reg[v]
        if r["source"]["body_sha256"] == r["target_body_sha256"]:
            continue
        start, key = w["source_offset"], w["source_body_sha256"]
        obj, t = p.symbols[w["symbol"]]
        raw = obj.get_section(t["st_shndx"]).data()
        if digest(raw) != key:
            rejected.append(dict(va=v, label=w["symbol"], member=obj.filename, sha256=digest(raw), length=len(raw)))
            path = args.deps / w["cgu"]
            require(path in paths, "original defining codegen unit")
            obj, t = T["objects"]([path])[0][w["symbol"]]
            raw = obj.get_section(t["st_shndx"]).data()
        require(n == len(raw) == t["st_size"] and not t["st_value"] and raw == src[start:start+n] and
                key == digest(raw) == r["source"]["body_sha256"] and
                w["end"] == r["end"] == p.frames[v] and w["target_body_sha256"] == r["target_body_sha256"],
                "unmodified source and complete FDE")
        refs = fields(obj, t)
        layout = [(x["offset"], x["kind"], x["addend"], x["width"]) for x in w["relocations"]]
        require(layout == [(j, k, a, 4) for j, k, a, s in refs] and J["compatible"](p, raw, layout) == [v]
                and all(raw[j:j+4] == bytes(4) for j, k, a, s in refs), "unique complete compiler layout")
        compiled[key] = (obj, t, raw, refs)
        p.rows[v] = dict(r, alternate_id=r["id"],
                         original_equal=sum(x == y for x, y in zip(raw, read(p.text, v, n), strict=True)))
    p.alloc_error, = [v for v, r in reg.items() if r["label"] == "alloc::alloc::handle_alloc_error"]
    row = reg[p.alloc_error]
    require(p.frames[p.alloc_error] == row["end"] == p.alloc_error+19 and row["source"]["body_sha256"] ==
            row["target_body_sha256"] == digest(read(p.text, p.alloc_error, 19)), "external allocation failure")
    A["imports"](p)
    p.omit = set(p.rows)
    _, seed = B["seed"](p)
    facts = dict(baseline_sha256=Q["PRIOR"], census=CENSUS, archive=ARCHIVE, lock=LOCK, seed=seed,
                 rejected_members=rejected, prior_substitutions=[])
    return reg, compiled, facts


def closure_links(p, compiled, facts):
    # 124-byte callbacks differ only at the seed slot and nested array
    # hash. Recover the latter from independent unmeasured callbacks.
    known = {}
    for v, row in p.rows.items():
        obj, t, code, refs = compiled[row["source"]["body_sha256"]]
        if len(code) not in (1083, 1094):
            continue
        ref, = [s for j, k, a, s in refs if k == 2 and j in (141, 143)]
        x, y, opts = p.function(obj, ref)
        require(len(opts) == 3 and y["st_size"] == 124, "unmeasured callback set")
        for q in opts:
            if q in known:
                continue
            require(q not in p.rows, "outside callback")
            for j, k, a, s in fields(x, y):
                dst = q+j-a+struct.unpack("<i", read(p.text, q+j, 4))[0]
                if k == 9:
                    require(dst == facts["seed"]["slot"] and s.name == facts["seed"]["static"], "seed reference")
                else:
                    require(k == 4 and dst in p.frames and p.frames[dst]-dst in (171, 188), "hash reference")
                    known[q] = dst
    require(len(known) == len(set(known.values())) == 3, "three outside pairs")
    facts["outside_pairs"] = known
    result = {}
    for v, row in p.rows.items():
        obj, t, code, refs = compiled[row["source"]["body_sha256"]]
        if len(code) not in (1083, 1085, 1094, 124):
            continue
        possible, = [p.function(obj, s)[2] for j, k, a, s in refs if k == 4 and "4core5array" in s.name]
        if len(code) in (124, 1085):
            chosen, = set(possible)-set(known.values())
            callback, = [q for q in p.rows if p.frames[q]-q == 124]
        else:
            permitted = [q for q in known if known[q] in possible]
            callback = min(permitted, key=lambda q: abs(q-v))
            chosen = known[callback]
        result[v] = (callback, chosen)
    require(len(result) == 5 and len(set(result.values())) == 4, "consistent callback and hash pairs")
    return result

def compare(args):
    p = S["Placement"](args.deps)
    reg, compiled, facts = prepare(p, args, LENGTHS)
    require(len(p.rows) == len(compiled) == 14, "disjoint cohort")
    facts["panic"] = A["panic"](p, compiled)
    facts["pairs"] = closure_links(p, compiled, facts)
    alternatives, predicted = set(), {}
    for v, row in sorted(p.rows.items()):
        obj, t, code, refs = compiled[row["source"]["body_sha256"]]
        links = []
        for ref in refs:
            j, k, a, s = ref
            choices = []
            if s.name in p.imports or "panicking" in s.name or "handle_alloc_error" in s.name:
                f = R["static_link"](p, obj, ref, {})
            elif s.name == facts["seed"]["static"]:
                f = F["field"](ref, "seed", facts["seed"]["slot"], facts["seed"]["storage"])
            elif k == 9:
                x, y, hits = p.function(obj, s)
                dst, = hits
                require("reserve_rehash" in s.name and dst in p.rows, "single reserve slot")
                f = F["field"](ref, "reserve", p.slot_for(dst), dst)
            else:
                x, y = p.resolve(obj, s)
                sec = x.get_section(y["st_shndx"])
                if sec.name.startswith(".text."):
                    _, fn, choices = p.function(obj, s)
                    n = len(sec.data())
                    basis = "direct" if len(choices) == 1 else "nearest"
                    if v in facts["pairs"] and n in (124, 171, 188):
                        addr = facts["pairs"][v][int(n != 124)]
                        basis = "paired"
                    else:
                        addr = min(choices, key=lambda q: abs(q-v))
                    require(addr in choices, "compatible helper")
                    f = F["field"](ref, "helper", addr, dict(length=n, options=sorted(choices)))
                    f["basis"] = basis
                elif sec.name.startswith(".data.rel.ro"):
                    f = F["field"](ref, "location", facts["panic"]["descriptor"], facts["panic"]["path"])
                else:
                    data, choices = p.literal(x, y)
                    if data == R["OVERFLOW"]:
                        f = F["field"](ref, "message", facts["panic"]["literal"], data.decode())
                    else:
                        require(data == bytes([128])*16, "control vector")
                        addr, = choices
                        f = F["field"](ref, "literal", addr, data.hex())
            alternatives.update((v, j, dst) for dst in choices if dst != f["destination"])
            links.append(f)
        predicted[v] = links, []
    return Q["finish"](p, compiled, predicted, facts, alternatives)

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

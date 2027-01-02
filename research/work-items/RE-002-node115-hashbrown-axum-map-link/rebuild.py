"""Place the two remaining Wave 19 hashbrown map functions."""
import argparse
import json
from pathlib import Path
import runpy
import struct

import capstone

PACKET = Path(__file__).resolve().parent
L = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-log4rs-map-link/rebuild.py"))
Q, J, A, R, B, S, T, F, digest, fields, read, require = (
    L[k] for k in ("Q", "J", "A", "R", "B", "S", "T", "F", "digest", "fields", "read", "require")
)
W19 = PACKET.parent / "RE-002-node115-unmined-crates-wave19-census"
BIN = "hl_w19_unm_bin"
PRIOR = "501ba1f3b268e61a3487461018485b858ad19c9a0345588bd7c3bbbb3267e2c4"
CENSUS = "7bb3741f20893fb2f4dc5dd2025b7500ea9dc074b6aa0e2c0914d4be164a1cdc"
ARCHIVE = "4481df4e46aad25db3581ffbd764ad7a72893b40c946ec129e37e71e85e0fb9e"
LOCK = "6f4fc8ba8e9a15a7e51d3e4003eaf8e2b9fd6389e336b949a6c5844f60999f96"
LIB = "cea24b3372c3268ad8c9987cee0af5e664382876b379e769997c3873806787f2"


def prepare(p, args):
    data = args.registry.read_bytes()
    census, archive = (W19 / "census.json").read_bytes(), (W19 / "bodies.bin").read_bytes()
    require((digest(data), digest(census), digest(archive)) == (PRIOR, CENSUS, ARCHIVE), "pinned originals")
    require(digest((W19 / "harness/Cargo.lock").read_bytes()) == LOCK and
            digest((W19 / "harness/lib_w19/src/lib.rs").read_bytes()) == LIB, "pinned harness")
    reg = {r["start"]: r for r in json.loads(data)["windows"] if r["target"] == "node115"}
    prefixes = ("hl_w19_unm_lib-", "core-", "alloc-", "hashbrown-")
    paths = [f for f in sorted((args.build / "build/x86_64-unknown-linux-gnu/release/deps").glob(BIN+"-*.rcgu.o"))
             if f.name.split(".")[1].startswith(prefixes)]
    p.symbols, _ = T["objects"](paths)
    p.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    p.rows, p.got_options, compiled, exact = {}, {}, {}, []
    for w in json.loads(census)["windows"]:
        if w["crate"] != "hashbrown":
            continue
        v, n, key = w["start"], w["bytes"], w["source_body_sha256"]
        r = reg[v]
        if r["source"]["body_sha256"] == r["target_body_sha256"]:
            exact.append(v)
            continue
        obj, t = p.symbols[w["source_symbol"]]
        i = w["source_body_offset"]
        raw = obj.get_section(t["st_shndx"]).data()
        require(w["id"] == r["id"] and r["end"] == w["end"] == p.frames[v] == v+n and n == len(raw) == t["st_size"]
                and not t["st_value"] and raw == archive[i:i+n] and key == digest(raw) == r["source"]["body_sha256"]
                and w["target_body_sha256"] == r["target_body_sha256"], "unchanged Wave 19 FDE")
        refs = fields(obj, t)
        layout = [(f["offset"], f["type"], f["addend"], f["width"]) for f in w["relocations"]]
        require(layout == [(j, k, a, 4) for j, k, a, s in refs] and
                all(raw[j:j+4] == bytes(4) for j, k, a, s in refs) and
                J["compatible"](p, raw, layout) == [v], "single complete template")
        compiled[key] = obj, t, raw, refs
        p.rows[v] = dict(r, alternate_id=r["id"], original_equal=w["raw_equal_bytes"])
    require(len(p.rows) == len(compiled) == 2 and len(exact) == 10, "remaining two functions")
    p.omit = set(p.rows)
    A["imports"](p)
    facts = dict(baseline_sha256=PRIOR, census=CENSUS, archive=ARCHIVE, lock=LOCK, excluded=exact,
                 prior_substitutions=[], panic=A["panic"](p, compiled))
    return reg, compiled, facts


def compare(args):
    p = S["Placement"](args.build)
    registry, compiled, facts = prepare(p, args)
    allocs = {v for v, r in registry.items() if "fallible_with_capacity" in r["label"]
              and r["end"]-v in (428, 457) and r["source"]["body_sha256"] == r["target_body_sha256"]}
    for v in allocs:
        require(p.frames[v] == registry[v]["end"] and
                digest(read(p.text, v, p.frames[v]-v)) == registry[v]["target_body_sha256"], "allocation helper")
    sites = Q["H"]["outside"](p, allocs)
    peers = {v: r for v, r in registry.items() if "drop_in_place" in r["label"] and
             "axum..routing..Endpoint" in r["label"] and r["end"]-v == 147}
    source, = [r for r in peers.values() if r["source"]["path"].startswith(Q["H"]["W20"])]
    raw, layout = Q["H"]["archived"](source, args.wave)
    require(set(J["compatible"](p, raw, layout)) == set(peers), "all endpoint cleanup candidates")
    alternatives, predicted = set(), {}
    for v, row in sorted(p.rows.items()):
        obj, t, code, refs = compiled[row["source"]["body_sha256"]]
        links = []
        for ref in refs:
            j, k, a, s = ref
            opts = []
            if s.name in p.imports or "panicking" in s.name:
                f = R["static_link"](p, obj, ref, {})
            elif k == 9:
                _, fn, hits = p.function(obj, s)
                dst, = hits
                require(dst in p.rows and "reserve_rehash" in fn.name, "named reserve")
                f = F["field"](ref, "GOT", p.slot_for(dst), dst)
            elif k == 4:
                x, y = p.resolve(obj, s)
                section = x.get_section(y["st_shndx"])
                if "Endpoint" in section.name:
                    data = section.data()
                    require(len(data) == 430 and not J["compatible"](p, data, [(i, l, b, 4)
                            for i, l, b, _ in fields(x, y)]), "unmatched inner endpoint")
                    facts["cleanup"] = dict(unmatched=digest(data), alternate=digest(raw), candidates=sorted(peers))
                    opts = peers
                elif "fallible_with_capacity" in section.name:
                    _, fn, hits = p.function(obj, s)
                    require(fn["st_size"] == 457 and len(hits) == 1 and set(hits) <= allocs, "capacity variant")
                    facts["alloc"] = dict(compiler=hits, witnesses=sorted(sites, key=lambda q: abs(q[0]-v))[:3])
                    opts = allocs
                else:
                    require("hash_one" in section.name, "key hash")
                    _, _, opts = p.function(obj, s)
                dst = min(opts, key=lambda x: abs(x-v))
                f = F["field"](ref, "helper", dst, sorted(opts))
                f["basis"] = "nearest"
            elif a == -5:
                addr, proof = B["shuffle"](p, obj, ref, code)
                f = F["field"](ref, "shuffle", addr, proof["value"])
                opts = proof["options"]
                facts["shuffle"] = proof
            else:
                x, y = p.resolve(obj, s)
                if x.get_section(y["st_shndx"]).name.startswith(".data.rel.ro"):
                    f = F["field"](ref, "location", facts["panic"]["descriptor"], facts["panic"]["path"])
                else:
                    data, opts = p.literal(x, y)
                    if data == R["OVERFLOW"]:
                        f = F["field"](ref, "message", facts["panic"]["literal"], data.decode())
                    else:
                        addr, = opts
                        f = F["field"](ref, "literal", addr, data.hex())
            alternatives.update((v, j, q) for q in opts if q != f["destination"])
            links.append(f)
        predicted[v] = links, []
    return Q["finish"](p, compiled, predicted, facts, alternatives)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("wave", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift " + name)
        print(f"{digest(data)}  {name}")

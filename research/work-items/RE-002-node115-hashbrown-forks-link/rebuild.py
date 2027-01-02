"""Link every partial hashbrown body in zforks 1, zforks 4 and vendor Wave 6."""
import argparse
from bisect import bisect_right
import json
from pathlib import Path
import runpy
import struct

import capstone

PACKET = Path(__file__).resolve().parent
I = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-wave21-link/rebuild.py"))
Q, J, A, R, B, S, T, F, digest, fields, read, require = (
    I[k] for k in ("Q", "J", "A", "R", "B", "S", "T", "F", "digest", "fields", "read", "require")
)
BASELINE = "2a9221cabfe5427ab3051f176c2d1c7dc300681f897eed0b7a9ba438e700834b"
CENSUSES = {
    "zforks-thinlto-byte-matches": ("records.json", "72094a52fcf49e02bef297354f3cf132e1f03f40e9fd32e7c8c4d3e53e34c94c",
                                    "e8bc008b237e460c55ceb2bc267d551ef5c7a3a46fd85473585c985d03c689a7"),
    "zforks-wave4-byte-matches": ("records.json", "d07ae385e0a4e92d761b9cd1190876a1c4c8f630da7c3a0d5516d7333b77e508",
                                 "0c5a15d2aa75f16bbcfe2a7f801867fdcc979b42fe304e6af85d97aff9a7bd7d"),
    "rust-vendor-wave6-census": ("census.json", "ddd2349f0fb3032c59eaa9bf945ecc075bdef335e273dc5bf72a75940d999f81",
                                  "e20e8d7cc8dec390943876cd14f34ab8a83faa695f975d0e18b27e6de4a3442f")
}
PROGRAMS = {
    "zforks_zf1": ("zf1", "cb0147dd7a4a12eb157cd3e339ce19288a0253a414a5adbb4febc8c54a703d6f"),
    "zforks_w4_math_serde_rpc": ("zf4", "73ae3e8db4276ab27e46f45b7515571a6c6db7dd506317c40d83237d3b2d1a3e"),
    "w6_alloy_revm_deep": ("w6a", "f3ae26cd43496290a7963df751206c68a17dcd7e48528bca4a765122ba82a308"),
    "w6_h2_hyper_tokio_exact": ("w6h", "33d2a698b1540f51e6d9fa13c6526d966629de4c27840b82c85e31da162eba57")
}


def sources(p, args):
    raw = args.registry.read_bytes()
    require(digest(raw) == BASELINE, "registry")
    reg = {r["start"]: r for r in json.loads(raw)["windows"] if r["target"] == "node115"}
    facts = dict(baseline_sha256=BASELINE, census=CENSUSES, locks=PROGRAMS, prior_substitutions=[],
                 excluded=[], originals={}, indirect={})
    p.rows, p.got_options, programs = {}, {}, {}
    for key, (name, csum, bsum) in CENSUSES.items():
        folder = PACKET.parent / ("RE-002-node115-"+key)
        doc, src = (folder / name).read_bytes(), (folder / "bodies.bin").read_bytes()
        require((digest(doc), digest(src)) == (csum, bsum), "unmodified census")
        for w in json.loads(doc)["records"]:
            if w["crate"] != "hashbrown":
                continue
            v, n = w["start"], w["end"]-w["start"]
            r = reg[v]
            require(w["end"] == p.frames[v] == r["end"] and r["target_body_sha256"] ==
                    w["target_body_sha256"] == digest(read(p.text, v, n)), "complete FDE")
            if r["source"]["body_sha256"] == r["target_body_sha256"]:
                facts["excluded"].append(v)
                continue
            off = w["source_offset"]
            code = src[off:off+n]
            require(w["source_body_sha256"] == digest(code) == r["source"]["body_sha256"], "original compiler")
            prog, = [prog for prog in PROGRAMS if w["cgu"].startswith(prog+"-")]
            lock = folder / prog.removeprefix("zforks_") / "Cargo.lock"
            require(digest(lock.read_bytes()) == PROGRAMS[prog][1], "locked source")
            programs.setdefault(prog, {})[v] = w, code
            facts["originals"][v] = dict(symbol=w["symbol"], member=w["cgu"], versions=w["candidate_versions"])
            equal = sum(a == b for a, b in zip(code, read(p.text, v, n), strict=True))
            p.rows[v] = dict(r, alternate_id=r["id"], original_equal=equal)
    require(len(p.rows) == 15 and len(facts["excluded"]) == 3, "all remaining hashbrown functions")
    p.omit = set(p.rows)
    p.alloc_error, = [v for v, r in reg.items() if r["label"] == "alloc::alloc::handle_alloc_error"]
    r = reg[p.alloc_error]
    require(r["target_body_sha256"] == r["source"]["body_sha256"] == digest(read(p.text, p.alloc_error, 19))
            and p.frames[p.alloc_error] == r["end"] == p.alloc_error+19, "allocation error")
    p.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    A["imports"](p)
    Q["global_slot"](p, "bcmp")
    facts["seed"] = I["seed"](p)
    return programs, facts


def objects(p, args, programs):
    for prog, group in programs.items():
        folder = args.build / (PROGRAMS[prog][0]+"-"+args.n) / "build" / I["DEPS"]
        allowed = (prog, "core-", "alloc-", "foldhash-", "h2-", "hyper-", "http-", "hashbrown-",
                   "alloy_consensus-", "alloy_trie-", "indexmap-")
        paths = sorted(f for f in sorted(folder.glob(prog+"-*.rcgu.o"))
                       if f.name.split(".")[1].startswith(allowed) and f.read_bytes()[:4] == b"\x7fELF")
        p.symbols, _ = T["objects"](paths)
        for v, (w, code) in sorted(group.items()):
            matches = [(o, t) for label, (o, t) in p.symbols.items() if t["st_size"] == len(code)
                       and label.split("17h")[0] == w["symbol"].split("17h")[0]
                       and o.get_section(t["st_shndx"]).data() == code]
            obj, t = matches[0]
            refs = fields(obj, t)
            layout = [(r["offset"], r["kind"], r["addend"], r["width"]) for r in w["relocations"]]
            require(not t["st_value"] and t["st_info"]["type"] == "STT_FUNC" and
                    layout == [(j, k, a, 4) for j, k, a, s in refs] and
                    all(code[j:j+4] == bytes(4) for j, k, a, s in refs) and
                    v in J["compatible"](p, code, layout), "complete compiler section and layout")
            yield v, (obj, t, code, refs)


def overflow(p, labels, desc, choices, v, panic):
    sites = []
    for dst in choices:
        for site in labels[dst]:
            fn = p.starts[bisect_right(p.starts, site)-1]
            if fn in p.rows or site+25 > p.frames[fn]:
                continue
            data = read(p.text, site, 25)
            if data[:3] != b"\x48\x8d\x3d" or data[7:10] != b"\x48\x8d\x15" or data[14:21] != b"\xbe\x39\0\0\0\xff\x15":
                continue
            location, slot = [site+j+4+struct.unpack_from("<i", data, j)[0] for j in (10, 21)]
            if desc.get(location) == (R["RAW"], 35, 40) and slot == panic:
                sites.append((site, fn, dst, location))
    trial = min(sites, key=lambda r: abs(r[0]-v))
    near, site = S["closest_reference"](labels, choices, v)
    missing, = [q for q, key in desc.items() if key == (R["RAW"], 35, 40) and not labels[q]]
    chosen, = [q for q in choices if not labels[q]]
    require(len(choices) == 7 and len({s[-1] for s in sites}) == len({s[-2] for s in sites}) == 5,
            "five other vendor sites and literal copies")
    return chosen, dict(rejected_nearest=near, site=site, rejected_panic=trial, witnesses=sorted(sites),
                        descriptor=missing, counts={q: len(labels[q]) for q in choices})

def compare(args):
    p = S["Placement"](args.build)
    programs, facts = sources(p, args)
    p.starts = sorted(p.frames)
    labels, _, indirect = S["external_refs"](p.text, p.rows, set())
    desc = I["locations"](p)
    alternatives, predicted, compiled = set(), {}, {}
    for v, item in objects(p, args, programs):
        obj, t, code, refs = item
        compiled[digest(code)] = item
        links = []
        for ref in refs:
            j, k, a, s = ref
            choices = []
            if s.name in p.imports or "panicking" in s.name or "handle_alloc_error" in s.name:
                f = R["static_link"](p, obj, ref, {})
            elif "GLOBAL_SEED_STORAGE" in s.name:
                x, y = p.resolve(obj, s)
                require(y["st_size"] == 56 and x.get_section(y["st_shndx"])["sh_type"] == "SHT_NOBITS" and
                        s.name.split("17h")[0] == facts["seed"]["static"].split("17h")[0], "global seed")
                f = F["field"](ref, "seed", facts["seed"]["slot"], facts["seed"]["storage"])
            elif k in (4, 9):
                x, y, hits = p.function(obj, s)
                dst = min(hits, key=lambda q: abs(q-v))
                if "eq_ignore_ascii_case_chunks" in y.name:
                    outside = Q["H"]["outside"](p, set(hits))
                    nearest = sorted(outside, key=lambda r: abs(r[0]-v))[:6]
                    facts.setdefault("ascii", {})[v] = dict(rejected_nearest=dst, witnesses=nearest)
                    dst, = {r[2] for r in nearest}
                if k == 9:
                    choices = [p.slot_for(q) for q in hits]
                    addr = p.slot_for(dst)
                    if len(hits) > 1:
                        near, site = S["closest_reference"](indirect, choices, v)
                        facts["indirect"].setdefault(v, {})[j] = dict(near=near, site=site, chosen=addr)
                else:
                    addr, choices = dst, hits
                f = F["field"](ref, "GOT" if k == 9 else "callee", addr,
                               dict(symbol=T["report_name"](y.name), candidates=sorted(hits), chosen=dst))
                if len(hits) > 1:
                    f["basis"] = "nearest user" if "eq_ignore_ascii_case_chunks" in y.name else "nearest"
            elif a == -5:
                addr, proof = B["shuffle"](p, obj, ref, code)
                f = F["field"](ref, "shuffle", addr, proof["value"])
                choices = proof["options"]
                require(facts.setdefault("shuffle", proof) == proof, "same vector")
            else:
                x, y = p.resolve(obj, s)
                if x.get_section(y["st_shndx"]).name.startswith(".data.rel.ro"):
                    path, line, col = S["R"]["source_location"](x, y)
                    key, = [name for name in R["PATHS"] if path.endswith(name)]
                    sites = [(site, q) for q, val in desc.items() if val[0] == R["RAW"] for site in labels[q]]
                    site, anchor = min(sites, key=lambda r: abs(r[0]-v))
                    choices = [q for q, tag in desc.items() if tag == (key, line, col)]
                    addr = min(choices, key=lambda q: abs(q-anchor))
                    f = F["field"](ref, "location", addr, R["display"]((key, line, col)))
                    f["basis"] = "nearest"
                    facts["anchor"] = dict(site=site, descriptor=anchor)
                else:
                    data, choices = p.literal(x, y)
                    if data == R["OVERFLOW"]:
                        panic, = [R["static_link"](p, obj, x, {})["destination"] for x in refs
                                  if x[3].name.endswith("9panic_fmt")]
                        addr, facts["overflow"] = overflow(p, labels, desc, choices, v, panic)
                        f = F["field"](ref, "overflow", addr, data.decode())
                        f["basis"] = "unreferenced"
                    else:
                        addr, = choices
                        f = F["field"](ref, "vector", addr, data.hex())
            alternatives.update((v, j, dst) for dst in choices if dst != f["destination"])
            links.append(f)
        if len(code) == 1953:
            loc, = [q for q in links if q["offset"] == 1697]
            require(loc["destination"] == facts["overflow"]["descriptor"], "unused location pair")
        predicted[v] = links, []
    return Q["finish"](p, compiled, predicted, facts, alternatives)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("n", choices=("1", "2"))
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift " + name)
        print(f"{digest(data)}  {name}")

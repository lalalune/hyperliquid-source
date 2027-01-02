"""Place all partial Wave 21 hb_small IndexMap destructors."""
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
BASELINE = "dd612a2fccdc0467aea8521252d41e95dfa47b5ba1478ece672eda947970c33f"
LOCKS = {"hb_small": "01f88dcfb0a073ef7f00f60a5d8a4db1cdc5725f6de929c668922174ad584b25",
         "hb_mid": "ad37c59f14956805308abf87793dd36b28f79f2639199a5161d37d53e77c9d8a",
         "im_small": "a175ff5ed0d7df56b5dd44a83a6d050c74881f7e0f00fce82c0ee6755530a8ef",
         "mix": I["LOCKS"]["mix"]}


def prepare(p, args, select):
    data = args.registry.read_bytes()
    census, archive = (args.wave / "windows.json").read_bytes(), (args.wave / "bodies.bin").read_bytes()
    require((digest(data), digest(census), digest(archive)) == (BASELINE, I["C21"], I["A21"]), "Wave 21 and registry")
    registry = {r["start"]: r for r in json.loads(data)["windows"] if r["target"] == "node115"}
    p.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    p.rows, p.got_options = {}, {}
    p.alloc_error, = [v for v, r in registry.items() if r["label"] == "alloc::alloc::handle_alloc_error"]
    r = registry[p.alloc_error]
    require(p.frames[p.alloc_error] == r["end"] == p.alloc_error+19 and r["source"]["body_sha256"] ==
            r["target_body_sha256"] == digest(read(p.text, p.alloc_error, 19)), "external allocation failure")
    A["imports"](p)
    facts = dict(baseline_sha256=BASELINE, census=I["C21"], archive=I["A21"], harnesses={},
                 excluded=[], prior_substitutions=[], witnesses={})
    programs = {}
    for w in json.loads(census)["records"]:
        if w["crate"] != "indexmap" or not select(w):
            continue
        v, n, key = w["start"], w["bytes"], w["source_body_sha256"]
        r = registry[v]
        require(r["id"] == w["id"] and r["end"] == p.frames[v] == w["end"] == v+n and
                r["target_body_sha256"] == digest(read(p.text, v, n)), "complete original FDE")
        if r["source"]["body_sha256"] == r["target_body_sha256"]:
            facts["excluded"].append(v)
            continue
        off = w["source_offset"]
        code = archive[off:off+n]
        require(key == digest(code) == r["source"]["body_sha256"] and not w["non_relocation_difference_offsets"],
                "unmodified compiler bytes")
        p.rows[v] = dict(r, alternate_id=r["id"], original_equal=w["raw_equal_bytes"])
        programs.setdefault(w["harness_program"], {})[v] = (w, code)
    p.omit = set(p.rows)
    return registry, programs, facts


def compiler(p, args, programs, facts):
    for prog, records in sorted(programs.items()):
        lane, = [h for h in LOCKS if prog.startswith("hl_w21_ihb_bin_"+h)]
        require(digest((args.wave / "harness" / lane / "Cargo.lock").read_bytes()) == LOCKS[lane], "locked harness")
        facts["harnesses"][prog] = LOCKS[lane]
        prefixes = ("hl_w21", "core-", "alloc-", "indexmap-", "hashbrown-", "serde_json-", "foldhash-")
        paths = sorted(f for f in sorted((args.build / lane / I["DEPS"]).glob(prog+"-*.rcgu.o"))
                       if f.name.split(".")[1].startswith(prefixes) and f.read_bytes()[:4] == b"\x7fELF")
        p.symbols, _ = T["objects"](paths)
        names = {T["report_name"](name): (o, t) for name, (o, t) in p.symbols.items()
                 if t["st_info"]["type"] == "STT_FUNC"}
        compiled = {}
        for v, (w, code) in records.items():
            obj, t = names[w["source_symbol"]]
            require(obj.get_section(t["st_shndx"]).data() == code and
                    t["st_size"] == len(code) and not t["st_value"], "complete compiler body")
            refs = fields(obj, t)
            layout = [(f["offset"], f["kind"], f["addend"], f["width"]) for f in w["relocations"]]
            require(layout == [(j, k, a, 4) for j, k, a, s in refs] and
                    all(code[j:j+4] == bytes(4) for j, k, a, s in refs) and
                    v in J["compatible"](p, code, layout), "complete relocation layout")
            compiled[v] = obj, t, code, refs
        yield compiled


def witness(p, labels, locations, v, path):
    site, addr = min(((site, dst) for dst, key in locations.items() if key[0] == path
                      for site in labels[dst]), key=lambda pair: abs(pair[0]-v))
    fn = p.starts[bisect_right(p.starts, site)-1]
    require(fn not in p.rows and site+7 <= p.frames[fn] and
            site+7+struct.unpack("<i", read(p.text, site+3, 4))[0] == addr, "outside location reference")
    return dict(site=site, parent=fn, descriptor=addr)


def helpers(p, obj, refs, v):
    # A sibling Vec destructor often calls the same payload as its parent.
    # Match the named symbol and preserve all failed compiler specializations.
    candidates = {}
    for j, k, a, s in refs:
        if k != 4 or s.name in p.imports:
            continue
        x, y = p.resolve(obj, s)
        raw = x.get_section(y["st_shndx"]).data()
        opts = J["compatible"](p, raw, [(i, h, b, 4) for i, h, b, z in fields(x, y)])
        candidates[j] = (x, y, sorted(opts))
    prior = {}
    for j, (x, y, opts) in candidates.items():
        raw = x.get_section(y["st_shndx"]).data()
        evidence = dict(options=opts, length=len(raw), source=digest(raw))
        nested = []
        for i, (o, t, hits) in candidates.items():
            if i == j or not hits:
                continue
            selected = min(hits, key=lambda q: abs(q-v))
            for u, k, a, s in fields(o, t):
                if k != 4 or s.name in p.imports:
                    continue
                member, name = p.resolve(o, s)
                if member is x and name["st_shndx"] == y["st_shndx"]:
                    require(a == -4 and selected not in p.rows and selected+u+4 <= p.frames[selected] and
                            read(p.text, selected+u-1, 1) in (b"\xe8", b"\xe9"), "outside call or tail call")
                    dst = selected+u+4+struct.unpack("<i", read(p.text, selected+u, 4))[0]
                    require(dst in p.frames and dst not in p.rows, "outside payload")
                    nested.append(dict(sibling=selected, offset=u, destination=dst, length=p.frames[dst]-dst))
        # Prefer the enclosing vector cleanup over the 40-byte bucket adapter.
        if nested:
            largest = max(p.frames[q["sibling"]]-q["sibling"] for q in nested)
            chosen, = {q["destination"] for q in nested if p.frames[q["sibling"]]-q["sibling"] == largest}
            evidence.update(nested=nested, compatible=chosen in opts)
            basis = "sibling"
        else:
            require(opts, f"outside evidence for {v:#x} field {j}")
            chosen = min(opts, key=lambda q: abs(q-v))
            basis = "direct" if len(opts) == 1 else "nearest"
        prior[j] = chosen, evidence, basis
    return prior

def compare(args):
    p = S["Placement"](args.build)
    registry, programs, facts = prepare(p, args, lambda w: w["harness_program"] == "hl_w21_ihb_bin_hb_small")
    require(len(p.rows) == 103 and len(facts["excluded"]) == 2, "all remaining hb_small destructors")
    labels, _, _ = S["external_refs"](p.text, p.rows, set())
    locations = I["locations"](p)
    p.starts = sorted(p.frames)
    alternatives, predicted, compiled = set(), {}, {}
    for group in compiler(p, args, programs, facts):
        for v, (obj, t, code, refs) in sorted(group.items()):
            compiled[digest(code)] = obj, t, code, refs
            require("drop_in_place" in t.name, "only destructors")
            anchor = facts["witnesses"][v] = witness(p, labels, locations, v, R["RAW"])
            callees = helpers(p, obj, refs, v)
            links = []
            for ref in refs:
                j, k, a, s = ref
                choices = []
                if s.name in p.imports or "panicking" in s.name:
                    f = R["static_link"](p, obj, ref, {})
                elif k == 4:
                    addr, evidence, basis = callees[j]
                    choices = evidence["options"]
                    f = F["field"](ref, "helper", addr, evidence)
                    f["basis"] = basis
                else:
                    path, line, col = S["R"]["source_location"](*p.resolve(obj, s))
                    require(k == 2 and a == -4 and path.endswith(R["RAW"])
                            and (line, col) in ((2489, 9), (169, 43)), "raw table descriptor")
                    choices = [q for q, tag in locations.items() if tag == (R["RAW"], line, col)]
                    dst = min(choices, key=lambda q: abs(q-anchor["descriptor"]))
                    f = F["field"](ref, "location", dst, R["display"]((R["RAW"], line, col)))
                    f["basis"] = "nearest"
                alternatives.update((v, j, q) for q in choices if q != f["destination"])
                links.append(f)
            predicted[v] = links, []
    require(len(compiled) == 18, "all distinct compiler templates")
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

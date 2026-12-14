"""Finish the remaining Wave 5, 6 and 8 collections placements."""
import argparse
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
V = runpy.run_path(str(PACKET.parent / "RE-002-node115-indexmap-wave5-collections-link/rebuild.py"))
D = runpy.run_path(str(PACKET.parent / "RE-002-node115-indexmap-wave21-default-link/rebuild.py"))
U, K, W, Q, J, R, S, T, F, digest, fields, read, require = (
    V[k] for k in ("U", "K", "W", "Q", "J", "R", "S", "T", "F", "digest", "fields", "read", "require")
)
INPUTS = {
    "w5_http_h2_tokio_rpc": (U["WAVE"], U["CENSUS"], U["ARCHIVE"],
                             "34901eacb63867773700225be8805e3050d40c6a3996ed1d54c81abe35d29db7"),
    "w6_rayon_hashbrown_indexmap_alloc": (
        PACKET.parent / "RE-002-node115-rust-vendor-wave6-census",
        "ddd2349f0fb3032c59eaa9bf945ecc075bdef335e273dc5bf72a75940d999f81",
        "e20e8d7cc8dec390943876cd14f34ab8a83faa695f975d0e18b27e6de4a3442f",
        "de257f1d46e1075bd820801ad35a4babfe265a8dcc6d3e58fe80e7b53a5e58d2"),
    "w8d_hashbrown_indexmap_foldhash": (
        PACKET.parent / "RE-002-node115-rust-vendor-wave8-census",
        "a6ea2100deb9feec3aaadf6057bb2c8d7380023c5cc74d4a7844a7dd2f9253d6",
        "4c7d9a3e995545dd82ff748e6ceb524fb665f1205b9aff3322d877db7e47d0e6",
        "1927b0b0dc7a3c53206453cc0b78597a5a36fd733f8d5ef71f2eeee02929d2db"),
    "w5_nested_collections_2": (U["WAVE"], U["CENSUS"], U["ARCHIVE"],
                                 "a118dc708120084b81a4070b2566045aa630ee093279b4dbca3381b0fb2fcd9b")
}


def cleanup(p, v, code, raw, candidates):
    ins = [(i.mnemonic, i.op_str) for i in p.md.disasm(code, 0)]
    require(("add", "rdi, 0x30") in ins and ("add", "rcx, 2") in ins, "two 24-byte entries")

    def stride(data):
        ops = [(i.mnemonic, i.op_str) for i in p.md.disasm(data, 0)]
        return (ops.count(("lea", "rsi, [rax + rax*2]")) == ops.count(("shl", "rax, 3")) == 2
                and ("cmp", "rsi, -0x12") in ops)

    require(stride(raw), "compiler cleanup")
    options = {}
    for q, end in p.frames.items():
        if q in p.rows or abs(q-v) > 2**20 or not 154 <= end-q <= 216:
            continue
        data = read(p.text, q, end-q)
        if stride(data):
            _, calls, locations, _ = p.inspect(q)
            if (set(locations) == {(R["RAW"], 2489, 9), (R["RAW"], 169, 43)} and
                    sum(dst == p.imports["_rjem_sdallocx"] for j, dst in calls) == 2):
                options[q] = dict(size=end-q, calls=calls, sha256=digest(data))
    sites = Q["H"]["outside"](p, set(options))
    dst, = set(options)-{q for _, _, q in sites}
    support = dict(compiler=digest(raw), size=len(raw), rejected=candidates, choices=options, sites=sites)
    return dst, sorted(set(options) | set(candidates)), support


def target(p, v, obj, code, refs, symbol, facts):
    x, y = p.resolve(obj, symbol)
    section = x.get_section(y["st_shndx"])
    raw = section.data()
    layout = [(i, h, b, 4) for i, h, b, _ in fields(x, y)]
    choices = sorted(J["compatible"](p, raw, layout))
    if "insert_unique" in section.name:
        require(not choices, "different insert_unique variant")
        selected = D["insertion"](p, v, facts["pool"], obj, refs)
        return selected["selected"], selected["choices"], dict(selected, size=len(raw)), "stride"
    if len(raw) == 180:
        return (*cleanup(p, v, code, raw, choices), "stride")
    require(len(raw) in (233, 436, 471), "expected direct specialization")
    sites = Q["H"]["outside"](p, set(choices))
    near = sorted(sites, key=lambda q: abs(q[0]-v))[:3]
    dst, = {q for _, _, q in near}
    require(dst == min(choices, key=lambda q: abs(q-v)), "nearest external agreement")
    support = dict(compiler=digest(raw), size=len(raw), sites=near)
    if len(raw) == 471:
        require(len(choices) == 16 and len(refs) == 2 and "5write" in section.name and
                all(k == 4 and s.name == symbol.name for _, k, _, s in refs), "two uses of one writer")
        trials = []
        for candidate in choices:
            trial = bytearray(code)
            for j, _, a, _ in refs:
                struct.pack_into("<i", trial, j, candidate-v-j+a)
            trials.append(dict(address=candidate, sha256=digest(trial)))
        hit, = [r["address"] for r in trials if r["sha256"] == p.rows[v]["target_body_sha256"]]
        require(hit != dst, "preserve rejected nearest writer")
        support.update(nearest=dst, trials=trials)
        return hit, choices, support, "whole-body trial"
    return dst, choices, support, "outside"


def compare(args):
    p = S["Placement"](args.build)
    requests, facts = U["vendor"](p, args.registry.read_bytes(), INPUTS, lambda w: w["crate"] in ("indexmap", "hashbrown"))
    require(len(p.rows) == len(requests) == 4, "remaining vendor placements")
    runs, _ = K["outside_runs"](p, D["O"]["reserve_roles"]())
    p.md.detail = True
    facts["pool"] = D["adjacent"](p, runs)
    p.anchors = Q["H"]["outside"](p, set(facts["pool"]))
    p.starts = sorted(p.frames)
    labels, _, _ = S["external_refs"](p.text, p.rows, set())
    desc = W["I"]["locations"](p)
    entries = D["locations"](p)
    compiled, controls, predicted = {}, set(), {}
    for lane, reqs in requests.items():
        key, = reqs
        v = reqs[key]["start"]
        compiled.update(V["members"](p, args.build, lane, reqs, facts))
        obj, t, code, refs = compiled[key]
        links = []
        for ref in refs:
            j, k, a, s = ref
            choices = []
            if s.name in p.imports or "panicking" in s.name:
                f = R["static_link"](p, obj, ref, {})
                choices = [p.imports["_rjem_malloc"]]
            elif k == 9:
                _, y, hits = p.function(obj, s)
                dst, = hits
                f = F["field"](ref, "GOT", p.slot_for(dst), dst)
            elif k == 4:
                dst, choices, support, basis = target(p, v, obj, code, refs, s, facts)
                f = F["field"](ref, "callee", dst, support)
                f["basis"] = basis
            else:
                require(k == 2, "data relocation")
                x, y = p.resolve(obj, s)
                sec = x.get_section(y["st_shndx"])
                if sec["sh_size"] == 32:
                    choices = V["empty"](p, x, y)
                    anchor = facts["witness"] = W["witness"](p, labels, desc, v, R["RAW"])
                    addr = min(choices, key=lambda q: abs(q-anchor["descriptor"]))
                    f = F["field"](ref, "empty", addr, p.slots[addr])
                else:
                    path, line, col = S["R"]["source_location"](x, y)
                    if path.endswith(b"/indexmap-2.7.1/src/map/core/entry.rs"):
                        require((line, col) == (202, 26), "entry coordinate")
                        choices = entries
                    else:
                        require(path.endswith(R["RAW"]) and (line, col) == (1252, 9), "raw table coordinate")
                        choices = [q for q, tag in desc.items() if tag == (R["RAW"], line, col)]
                    addr, site = S["closest_reference"](labels, choices, v)
                    f = F["field"](ref, "location", addr, dict(site=site, line=line, col=col))
                f["basis"] = "nearest"
            links.append(f)
            controls.update((v, j, q) for q in choices if q != f["destination"])
        predicted[v] = links, []
    return Q["finish"](p, compiled, predicted, facts, controls)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift " + name)
        print(f"{digest(data)}  {name}")

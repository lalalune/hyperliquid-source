"""Reconstruct five IndexMap hash calls through disjoint SipHash users."""
from bisect import bisect_left, bisect_right
from collections import defaultdict
from pathlib import Path
import argparse
import json
import runpy
import struct

import capstone

PACKET = Path(__file__).resolve().parent
P = runpy.run_path(str(PACKET.parent / "RE-002-node115-indexmap-raw-groups-link/rebuild.py"))
G, V, Z, S, T, F, digest, fields, read, require = (
    P[k] for k in ("G", "V", "Z", "S", "T", "F", "digest", "fields", "read", "require")
)
W20 = "research/work-items/RE-001-node115-wave20-unattributed-a-census/"
W20_BODIES = "db9ebd7711abad9c7a9fed562fdd2d6c6c1da21f1216b539ea5dffdeec4a1d97"
W20_WINDOWS = "619b4d31f347dcf1c2eec7cf4cfd1478f7367eadd3825bac584ff05c97a91dd0"


def archived(row, wave):
    source, refs = row["source"], row["relocations"]
    def load(path):
        return ((wave / Path(path).name) if path.startswith(W20) else S["ROOT"] / path).read_bytes()
    code, tables = load(source["path"]), load(refs["path"])
    if source["path"].startswith(W20):
        require(digest(code) == W20_BODIES and digest(tables) == W20_WINDOWS, "original Wave 20 inputs")
    body = code[source["offset"]:source["offset"] + row["end"] - row["start"]]
    require(digest(body) == source["body_sha256"], "compiler source hash")
    pos = json.loads(tables)
    for part in refs["pointer"]:
        pos = pos[part]
    return body, [(f["offset"], f["kind"], f["addend"], f["width"]) for f in pos]


def siphash(p, registry, wave):
    # Two complete registered families share the callee ABI. The only
    # instruction difference is in a register at +35. Retain both bodies.
    candidates = {}
    variants = {}
    for v, row in registry.items():
        if row["end"] - v != 471 or "Hasher" not in row["label"]:
            continue
        require("DefaultHasher" in row["label"] or "hash..sip..Hasher" in row["label"], "named implementations")
        body, layout = archived(row, wave)
        key = digest(body)
        require(not layout and row["end"] == p.frames[v] and body == read(p.text, v, 471) and
                key == row["target_body_sha256"], "complete helper")
        candidates[v] = dict(id=row["id"], source=key)
        variants[key] = body
    a, b = variants.values()
    require(len(candidates) == 18 and [j for j, (x, y) in enumerate(zip(a, b)) if x != y] == [35] and
            {a[33:37], b[33:37]} == {bytes.fromhex("4983f804"), bytes.fromhex("4983fb04")}, "both SipHash variants")
    return candidates


def outside(p, candidates):
    _, calls, _ = S["external_refs"](p.text, p.rows, set(candidates))
    starts = sorted(p.frames)
    sites = defaultdict(dict)
    for dest, values in sorted(calls.items()):
        for site in sorted(values):
            start = starts[bisect_right(starts, site) - 1]
            if start not in p.rows and site + 5 <= p.frames[start]:
                sites[start][site] = dest
    refs = []
    for start, hits in sorted(sites.items()):
        direct, _ = G["N"]["disassemble"](p, start)
        for site, dest in sorted(hits.items()):
            if site in direct[dest]:
                refs.append((site, start, dest))
    return sorted(refs)


def compare(args):
    p = S["Placement"](args.deps)
    p.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    V["versions"](p, args)
    reg = args.registry.read_bytes()
    require(digest(reg) == P["REGISTRY"] and
            digest((P["PACKET"] / "probe.rs").read_bytes()) == P["PROBE"], "pinned registry and Rust probe")
    registry = {w["start"]: w for w in json.loads(reg)["windows"] if w["target"] == "node115"}
    candidates = siphash(p, registry, args.wave)
    own, _ = T["objects"](sorted(args.probe.glob("indexmap_probe.indexmap_probe.*.rcgu.o")))
    p.symbols = own
    p.rows, compiled, versions, excluded = {}, {}, defaultdict(list), []
    for name, (obj, t) in sorted(own.items()):
        if t["st_info"]["type"] != "STT_FUNC" or "indexmap3map25IndexMap" not in name or "4hash17h" not in name:
            continue
        body = obj.get_section(t["st_shndx"]).data()
        key = digest(body)
        refs = fields(obj, t)
        require(not t["st_value"] and t["st_size"] == len(body) and len(refs) == 1, "one call per hash method")
        j, k, a, s = refs[0]
        if len(body) == 370:
            for v in p.by_length[len(body)]:
                other = read(p.text, v, len(body))
                require(body[:j] != other[:j] or body[j+4:] != other[j+4:], "u32 candidate")
            excluded.append(dict(length=len(body), symbol=T["report_name"](t.name), source=key, copies=0))
            continue
        require((len(body), j) in ((363, 117), (371, 124)) and k == 4 and a == -4 and
                body[j-1:j+4] == bytes.fromhex("e800000000"), "unlinked call")
        if len(body) == 363:
            require(body[108] == 0xba and struct.unpack_from("<I", body, 109)[0] in (16, 20), "key width")
        o, f, hits = p.function(obj, t)
        oh, fh, matches = p.function(obj, s)
        source = oh.get_section(fh["st_shndx"]).data()
        require(len(source) == 471 and not fields(oh, fh) and
                set(matches) == {v for v, x in candidates.items() if x["source"] == digest(source)},
                "fixed callee shape")
        versions[key].append(dict(symbol=T["report_name"](name), helper=digest(source), hits=sorted(hits)))
        if key in compiled:
            continue
        compiled[key] = obj, t, body, refs
        for v in sorted(hits):
            end = v + len(body)
            require(v not in p.rows and end == p.frames[v], "distinct complete FDE")
            if v in registry:
                row = registry[v]
                original, layout = archived(row, args.wave)
                require(row["end"] == end and row["dependency"] == "vendored-crates" and
                        original == body and layout == [(j, k, a, 4)], "original attribution and field")
            else:
                require(all(r["end"] <= v or r["start"] >= end for r in registry.values()), "new nonoverlapping FDE")
                row = dict(id=f"node115-indexmap-hash-calls-{v:x}", start=v, end=end,
                           dependency="vendored-crates", source=dict(body_sha256=key))
            p.rows[v] = dict(row, alternate_id=row["id"])
    require(len(compiled) == 3 and len(p.rows) == 5 and len(p.rows.keys() - registry.keys()) == 2, "five hashes")
    sites = outside(p, candidates)
    predicted = {}
    supports = {}
    for v, row in sorted(p.rows.items()):
        key = row["source"]["body_sha256"]
        j, k, a, s = ref = compiled[key][3][0]
        i = bisect_left(sites, (v,))
        nearest = sorted(sites, key=lambda r: (abs(r[0]-v), r))
        support = []
        for site in nearest:
            if site[1] not in (r[1] for r in support):
                support.append(site)
            if len(support) == 3:
                break
        chosen, = {r[2] for r in support}
        require(len(support) == 3 and i > 0 and i < len(sites), "three independent nearest users")
        supports[v] = dict(witnesses=support, preceding=sites[i-1], following=sites[i],
                           same_helper=versions[key][0]["helper"] == candidates[chosen]["source"])
        predicted[v] = ([F["field"](ref, "callee", chosen, support)], [])
    # Evaluate the predictions only after the complete batch is fixed.
    rejected = []
    for v, row in sorted(p.rows.items()):
        key = row["source"]["body_sha256"]
        body = compiled[key][2]
        target = read(p.text, v, len(body))
        require(row.setdefault("target_body_sha256", digest(target)) == digest(target), "target hash")
        row["original_equal"] = sum(a == b for a, b in zip(body, target))
        link, = predicted[v][0]
        for dst in sorted(set(candidates) - {link["destination"]}):
            j = link["offset"]
            trial = struct.pack("<i", dst + link["addend"] - j - v)
            require(trial != target[j:j+4], "alternate copy")
            rejected.append(dict(start=v, offset=j, destination=dst, bytes=trial.hex()))
    inputs = dict(baseline_sha256=P["REGISTRY"], lock=V["LOCK"], probe=P["PROBE"], wrappers=versions, excluded=excluded,
                  all_sites=sites, callees=candidates, supports=supports, rejected=rejected)
    result = Z["X"]["score"](p, compiled, predicted, [], inputs)
    report = json.loads(result["linked-comparison.json"])
    require(len(report["records"]) == 5 and len(result["linked-code.bin"]) == 1823 and
            sum(r["same_helper"] for r in supports.values()) == 3, "all predictions")
    for rec in report["records"]:
        v = int(rec["id"].rsplit("-", 1)[1], 16)
        rec.update(start=v, end=p.frames[v], new=v not in registry, component="foundation")
        offset = rec["offset"]
        raw = result["linked-code.bin"][offset:offset+rec["length"]]
        native = read(p.text, v, len(raw))
        require(raw == native and rec["length"] == p.frames[v] - v, "complete FDE")
        for index, byte in enumerate(raw):
            altered = raw[:index] + bytes([byte ^ 1]) + raw[index+1:]
            require(altered != native, "unmasked corruption")
    result["linked-comparison.json"] = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode()
    print(S["TARGET"], len(sites), "outside calls,", len(rejected), "alternates and 1823 bit flips rejected")
    return result


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry",type=Path)
    parser.add_argument("vd",type=Path)
    parser.add_argument("new",type=Path)
    parser.add_argument("archives",type=Path)
    parser.add_argument("deps",type=Path)
    parser.add_argument("probe",type=Path)
    parser.add_argument("wave",type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")

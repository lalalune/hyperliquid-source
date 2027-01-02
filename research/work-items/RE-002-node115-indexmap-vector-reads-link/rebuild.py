"""Test six IndexMap reference-returning methods against outside uses and map descriptors."""
from collections import defaultdict
from pathlib import Path
import argparse
import json
import runpy
import struct

import capstone

PACKET = Path(__file__).resolve().parent
H = runpy.run_path(str(PACKET.parent / "RE-002-node115-indexmap-hash-calls-link/rebuild.py"))
Q = runpy.run_path(str(PACKET.parent / "RE-002-node115-indexmap-insert-pairs-link/rebuild.py"))
P, G, V, Z, S, T, F, digest, fields, require, read = (
    H[k] for k in ("P", "G", "V", "Z", "S", "T", "F", "digest", "fields", "require", "read")
)
PROBE = "a193c711b5118d1a13a71bc72d9c9bf7a51b70b44b12b4049960d0ed12da400e"
VECTOR = "c6e34ea25fc3fa317470ce59a986cd0b5cd97889da8fe520bda20dbb0eb5f25c"
WORDS = "b4d1c973144efe9b2d9241233f74467c5136d9a991b480763516f15452de5d7a"
SCALAR = "30fa1ebda591483896d3378037a01586d64844c86db0dc80f5f0cd7b7379cc96"


def original(row, archive, windows):
    if not row["id"].startswith("node115-w13-mono-"):
        return H["archived"](row, None)[1]
    old = windows[row["relocations"]["pointer"][1]]
    off = row["source"]["offset"]
    require(old["id"] == row["id"] and digest(archive[off:off+old["bytes"]]) == row["source"]["body_sha256"] and
            old["target_body_sha256"] == row["target_body_sha256"], "Wave 13 archive")
    return [(r["offset"], r["type"], r["addend"], r["width"]) for r in old["relocations"]]


def sources(p, args):
    registry = args.registry.read_bytes()
    arch = (Q["W13"] / "bodies.bin").read_bytes()
    census = (Q["W13"] / "census.json").read_bytes()
    require(digest(registry) == P["REGISTRY"] and digest((PACKET / "probe.rs").read_bytes()) == PROBE and
            digest(arch) == Q["CODE"] and digest(census) == Q["CENSUS"], "pinned inputs")
    windows = json.loads(census)["windows"]
    layout, p.rows, p.got_options = {}, {}, {}
    for row in json.loads(registry)["windows"]:
        key = row["source"]["body_sha256"]
        if key not in (VECTOR, WORDS, SCALAR) or row["target"] != "node115":
            continue
        v = row["start"]
        refs = original(row, arch, windows)
        require(row["end"] == p.frames[v] and layout.setdefault(key, refs) == refs, "original FDE layout")
        p.rows[v] = dict(row, alternate_id=row["id"])
    own, _ = T["objects"](sorted(args.probe.glob("indexmap_probe.indexmap_probe.*.rcgu.o")))
    p.symbols, _ = T["objects"]([f for crate in ("core", "alloc")
                                 for f in sorted(args.deps.glob(f"hl_w20_vd_bin*-*.{crate}-*.rcgu.o"))])
    p.symbols.update(own)
    forms, options = {}, {}
    for name, (obj, t) in sorted(own.items()):
        if t["st_info"]["type"] != "STT_FUNC" or not any(word in name for word in ("3get17h", "7get_mut17h")):
            continue
        raw = obj.get_section(t["st_shndx"]).data()
        key = digest(raw)
        if key not in layout:
            continue
        refs = fields(obj, t)
        require(t["st_size"] == len(raw) and not t["st_value"] and
                [(j, k, a, 4) for j, k, a, s in refs] == layout[key] and
                [k for j, k, a, s in refs] == [4, 4, 2, 9] and
                all(raw[j:j+4] == bytes(4) and a == -4 for j, k, a, s in refs), "compiler section")
        spec = []
        for j, kind, addend, s in refs[:2]:
            owner, sym, hits = p.function(obj, s)
            data = owner.get_section(sym["st_shndx"]).data()
            spec.append(dict(sha256=digest(data), length=len(data), candidates=sorted(hits)))
        require(options.setdefault(key, spec) == spec, "one hash and search family per method pair")
        loc = V["key_for"](p, obj, refs[2][3])
        mutable = "7get_mut17h" in name
        require(loc == (V["MAP"], 820, 30) if mutable else loc == (V["MAP"], 762, 26), "method marker")
        forms.setdefault((key, mutable), (obj, t, raw, refs))
    require(len(forms) == 6 and len(p.rows) == 6, "all three template pairs and six FDEs")
    return forms, options


def choose(p, markers, options):
    # Two previously placed wrappers used this cohort for support.
    # Exclude both to avoid relying on any of those placements in return.
    exclusions = {u: dict(end=p.frames[u]) for u in (0x47177c0, 0x4717070)}
    p.rows.update(exclusions)
    try:
        locs = sorted((site, fn, dst, bool(i)) for i in range(2)
                      for site, fn, dst in V["witness"](p, markers[i]["addresses"]))
        hashes = {dst for h, f in options.values() for dst in h["candidates"]}
        lookups = {dst for h, f in options.values() for dst in f["candidates"]}
        sites = H["outside"](p, hashes | lookups | (p.rows.keys() - exclusions.keys()))
    finally:
        for u in exclusions:
            del p.rows[u]
    calls, last, pairs = defaultdict(list), {}, []
    for q, fn, dst in sites:
        if dst in p.rows:
            calls[dst].append((fn, q))
        elif dst in hashes:
            last[fn] = (q, dst)
        elif fn in last:
            prev, h = last[fn]
            if 0 < q-prev < 96:
                pairs.append((fn, prev, h, q, dst))
    decisions = {}
    for v, row in sorted(p.rows.items()):
        key = row["source"]["body_sha256"]
        hs, fs = options[key]
        near = sorted(locs, key=lambda x: abs(x[0]-v))[:3]
        require(len(near) == 3 and abs(near[0][0]-v) < abs(near[1][0]-v), "nearest descriptor")
        _, _, descriptor, mutable = near[0]
        h = min(hs["candidates"], key=lambda x: abs(x-v))
        users = defaultdict(set)
        relevant = [x for x in pairs if x[2] == h and x[4] in fs["candidates"]]
        for fn, _, _, _, f in relevant:
            users[f].add(fn)
        require(calls[v] and users, "outside callers")
        evidence = dict(near=near, hash=h, mutable=mutable, location=descriptor, callers=calls[v])
        if key == WORDS:
            (parent, site), = calls[v]
            _, ops = G["N"]["disassemble"](p, parent)
            require(ops[site+5] == ("mov", "r15, rax") and ops[site+313] == ("cmp", "dword ptr [r15], 1") and
                    ops[site+323] == ("mov", "rcx, qword ptr [r15 + 8]"), "tag and word read")
            # Compare each independent inlined caller group by proximity
            # to the sole outer use. The nearest group must replicate.
            nearest = sorted(relevant, key=lambda r: abs(r[3] - site))
            f = nearest[0][4]
            loads = []
            for fn, _, _, q, dst in nearest:
                _, outside = G["N"]["disassemble"](p, fn)
                if outside.get(q+52) == ("mov", "rax, qword ptr [rcx + rax*8 + 0x10]"):
                    loads.append((q+52, dst))
            require(len(loads) == 3 and {dst for q, dst in loads} == {f}, "three replicated word readers")
            evidence.update(word_loads=loads)
        else:
            # Vote once per outside FDE, even when one contains several
            # occurrences of the same pair.
            count = max(len(u) for u in users.values())
            f, = [dest for dest, u in users.items() if len(u) == count]
        if mutable:
            (parent, site), = calls[v]
            _, ops = G["N"]["disassemble"](p, parent)
            require(ops[site+14] == ("mov", "r13, qword ptr [rax + 8]") and
                    ops[site+26] == ("add", "r13, 0x18") and ops[site+80] == ("add", "r13, 0x40") and
                    ops[site+120] == ("jb", hex(site+491)) and
                    ops[site+512] == ("mov", "qword ptr [r13 - 0x58], rbx"), "mutable vector path")
        evidence.update(find=f, votes={d: sorted(u) for d, u in users.items()})
        decisions[v] = evidence
    return decisions, pairs

def compare(args):
    p = S["Placement"](args.deps)
    p.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    versions, _ = V["versions"](p, args)
    markers = versions["2.10.0"]["markers"][:2]
    forms, options = sources(p, args)
    evidence, pairs = choose(p, markers, options)
    compiled, predicted, alternatives = {}, {}, []
    for v, info in sorted(evidence.items()):
        key = p.rows[v]["source"]["body_sha256"]
        obj, t, body, refs = compiled[key] = forms[key, info["mutable"]]
        info.update(member=obj.filename, symbol=T["report_name"](t.name))
        links = []
        for ref, hs, dst in zip(refs[:2], options[key], (info["hash"], info["find"]), strict=True):
            links.append(F["field"](ref, "callee", dst, hs["sha256"]))
            alternatives.extend((v, ref[0], x) for x in hs["candidates"] if x != dst)
        table = {V["key_for"](p, obj, refs[2][3]): info["location"]}
        alternatives.extend((v, refs[2][0], x) for marker in markers
                            for x in marker["addresses"] if x != info["location"])
        links.extend(V["link"](p, obj, r, table, None, {}) for r in refs[2:])
        predicted[v] = links, []
    # All six assignments are fixed before reading any scored fields.
    controls = []
    for v, j, alt in alternatives:
        raw = struct.pack("<i", alt-v-j-4)
        require(raw != read(p.text, v+j, 4), "alternate call or descriptor")
        controls.append(dict(va=v, offset=j, other=alt, encoded=raw.hex()))
    for v, row in p.rows.items():
        raw = compiled[row["source"]["body_sha256"]][2]
        row["original_equal"] = sum(a == b for a, b in zip(raw, read(p.text, v, p.frames[v]-v), strict=True))
    inputs = dict(baseline_sha256=P["REGISTRY"], lock=V["LOCK"], probe=PROBE, candidates=options,
                  evidence=evidence, pairs=pairs, controls=controls)
    result = Z["X"]["score"](p, compiled, predicted, [], inputs)
    report = json.loads(result["linked-comparison.json"])
    require(len(report["records"]) == 6 and len(result["linked-code.bin"]) == 1109, "six complete methods")
    for rec in report["records"]:
        v = int(rec["id"].rsplit("-", 1)[1], 16)
        # The unlinked sections coincide for shared and exclusive references.
        rec.update(start=v, end=p.frames[v], member=evidence[v]["member"], symbol=evidence[v]["symbol"])
        raw = bytearray(result["linked-code.bin"][rec["offset"]:rec["offset"]+rec["length"]])
        target = read(p.text, v, p.frames[v] - v)
        require(raw == target, "unmasked comparison")
        for i in range(len(raw)):
            raw[i] ^= 1
            require(raw != target, "one-bit corruption")
            raw[i] ^= 1
    result["linked-comparison.json"] = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode()
    print(S["TARGET"], len(pairs), "pairs,", len(controls), "alternates and 1109 bit flips rejected")
    return result
if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry",type=Path)
    parser.add_argument("vd",type=Path)
    parser.add_argument("new",type=Path)
    parser.add_argument("archives",type=Path)
    parser.add_argument("deps",type=Path)
    parser.add_argument("probe",type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")

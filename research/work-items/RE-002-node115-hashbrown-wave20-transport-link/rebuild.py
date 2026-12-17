"""Place transport cleanup calls from independently supported helper pools."""
import argparse
import runpy
import json
import struct
from pathlib import Path

PACKET = Path(__file__).resolve().parent
A = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-wave20-maps-link/rebuild.py"))
I, M, G, F, S, J, PEER, PRIOR, digest, read, require = (
    A[k] for k in ("I", "M", "G", "F", "S", "J", "PEER", "PRIOR", "digest", "read", "require")
)

Z = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-wave20-teardown-link/rebuild.py"))
N = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-wave20-neighbors-link/rebuild.py"))
H = Z["H"]
six_table = N["six_table"]
SITES = {
    0x1470e00, 0x14742d0, 0x14d4620, 0x15aa2d0, 0x15aa630, 0x15bbc80,
    0x15bed80, 0x15d8e50, 0x16cf470, 0x16db7f0, 0x16df6c0, 0x16f2f60,
    0x16f4580, 0x1730b40, 0x29e74c0, 0x2aa47e0, 0x2aa6410, 0x2aa6fd0,
    0x2aa70b0, 0x2aaa5b0, 0x2ab2100, 0x2e71ae0, 0x2e890e0, 0x2e94c60,
}
EXTERNAL = ("close", "SSL_CTX_free", "SSL_free", "BIO_meth_free", "syscall")


def pools(p, args, facts):
    result = {}
    for name in ("drop_in_place", "Drop$GT$4drop", "9drop_slow", "Pool$LT$T$GT$3new"):
        sites = {q for q, r in p.reg.items() if name in r["label"]}
        for q in sites:
            r = p.reg[q]
            require(p.frames[q] == r["end"] and digest(read(p.text, q, r["end"]-q)) == r["target_body_sha256"],
                    "registered helper FDE")
        result[name] = sites
    result["9drop_slow"] = {q for q, dest in p.got.items() if dest in result["9drop_slow"]}
    facts["registered"] = {k: sorted(v) for k, v in result.items()}
    for name in ("drop-loop-link", "deque-cleanup-link"):
        path = args.prior / ("RE-002-node115-wave20-" + name)
        data = (path / "finite-comparison.json").read_bytes()
        doc = json.loads(data)
        require(digest(data) == H["STAMPS"][name]["finite-comparison.json"] and
                doc["target_sha256"] == S["TARGET"], "screened helper packet")
        facts["inputs"][name] = digest(data)
        if name == "drop-loop-link":
            nearby = doc["fallback_pool"]
            require(len(nearby) == 3954 and all(96 <= p.frames[q]-q <= 2048 for q in nearby), "loop pool")
            for key in ("drop_in_place", "Drop$GT$4drop"):
                result[key].update(set(nearby) - SITES)
        else:
            require(len(doc["arc_candidates"]) == 166, "arc slots")
            for slot, item in doc["arc_candidates"].items():
                q = p.got[int(slot)]
                require(q == item["start"] and item["length"] == p.frames[q]-q and
                        digest(read(p.text, q, item["length"])) == item["sha256"] and
                        min(item["decrement"]) < max(item["sdallocx"]), "arc release")
                if q not in SITES:
                    result["9drop_slow"].add(int(slot))
    result["opaque"] = set()
    result["eof"] = set()
    facts["families"] = {name: sorted(options) for name, options in result.items()}
    return result


def neighbor_index(p, facts, guard):
    anchors = set(facts["registered"]["drop_in_place"]) | set(facts["registered"]["Drop$GT$4drop"])
    order = sorted(p.frames)
    rank = {q: i for i, q in enumerate(order)}
    nearby = {order[i] for q in anchors for i in range(max(0, rank[q]-48), min(len(order), rank[q]+49))}
    heads = {read(p.text, q, 6) for q in anchors-guard if p.frames[q]-q>=6}
    return nearby - anchors - guard, anchors, heads


def transport(p, index, facts, fixed):
    _, anchors, _ = index
    family = ("h2..", "hyper..", "tokio_native_tls..", "http..")
    peers = {q for q in anchors if any(key in p.reg[q]["label"] for key in family)}
    order = sorted(p.frames)
    rank = {q: i for i, q in enumerate(order)}
    nearby = {order[i] for q in peers for i in range(max(0, rank[q]-64), min(len(order), rank[q]+65))}
    panic, = [q for k, q in fixed.items() if "panic_in_cleanup" in k]
    known = {fixed["_Unwind_Resume"]: "unwind", fixed["_rjem_sdallocx"]: "release",
             p.imports["close"]: "close", panic: "panic"}
    proofs = {}
    for q in sorted(nearby-SITES-anchors):
        n = p.frames[q]-q
        if not 24 <= n <= 3600:
            continue
        refs = {}
        for ins in p.md.disasm(read(p.text, q, n), q):
            if ins.size == 5 and ins.bytes[0] in (0xe8, 0xe9):
                target = ins.address+5+struct.unpack_from("<i", ins.bytes, 1)[0]
            elif ins.size == 6 and ins.bytes[:2] in (b"\xff\x15", b"\xff\x25"):
                target = ins.address+6+struct.unpack_from("<i", ins.bytes, 2)[0]
            else:
                if ins.mnemonic == "lock dec":
                    refs.setdefault("decrement", (ins.address, ins.op_str))
                continue
            if target in known:
                refs.setdefault(known[target], (ins.address, target))
            if target in anchors or p.got.get(target) in anchors:
                refs.setdefault("registered drop", (ins.address, target))
        if len(refs) >= 2 and ("registered drop" in refs or "decrement" in refs):
            proofs[q] = refs
    facts.update(transport_peers=sorted(peers), transport_cleanup=proofs)

def eof_methods(p, obj, sec, facts):
    """Require multiple ten-byte runs away from compiler relocation fields."""
    raw = sec.data()
    key = digest(raw)
    if key not in facts["streams"]:
        rel = obj.get_section_by_name(".rela"+sec.name)
        offsets = [r["r_offset"] for r in rel.iter_relocations()]
        pieces = [raw[a:b] for a, b in zip([0]+[j+4 for j in offsets], offsets+[len(raw)], strict=True)]
        markers = {word for piece in pieces if len(piece) >= 10 for word in (piece[:10], piece[-10:])}
        compatible = {}
        for n, starts in p.by_length.items():
            if not len(raw) <= 2*n <= 4*len(raw):
                continue
            for q in starts:
                if q in SITES or read(p.text, q, 8) != raw[:8]:
                    continue
                data = read(p.text, q, n)
                hits = {word.hex(): data.index(word) for word in sorted(markers) if word in data}
                if len(hits) >= 3:
                    compatible[q] = hits
        facts["streams"][key] = dict(markers=sorted(w.hex() for w in markers), compatible=compatible)
    return set(facts["streams"][key]["compatible"])


def helper_pool(p, helper, index, facts, fixed, role):
    nearby, anchors, heads = index
    free, resume = fixed["_rjem_sdallocx"], fixed["_Unwind_Resume"]
    panic, = [q for k, q in fixed.items() if "panic_in_cleanup" in k]
    tag = digest(helper)
    if tag in facts["helper_pools"]:
        return facts["helper_pools"][tag]
    matches = []
    for q in sorted(nearby):
        n = p.frames[q]-q
        if not 24 <= n <= 3600 or not len(helper) <= 3*n <= 9*len(helper):
            continue
        head = read(p.text, q, 10)
        if head[:6] not in heads and head[:6] != helper[:6]:
            continue
        if role == "opaque" and (head != helper[:10] or not len(helper) <= 2*n <= 4*len(helper)):
            continue
        if role == "eof" and head[:6] != helper[:6]:
            continue
        if q not in facts["screen"]:
            body = read(p.text, q, n)
            refs = {}
            for ins in p.md.disasm(body, q):
                if ins.size == 6 and ins.bytes[:2] in (b"\xff\x15", b"\xff\x25"):
                    t = ins.address + 6 + struct.unpack_from("<i", ins.bytes, 2)[0]
                    if t in (free, panic):
                        refs.setdefault("release" if t == free else "cleanup", (ins.address, t))
                if ins.size == 5 and ins.bytes[0] in (0xe8, 0xe9):
                    t = ins.address + 5 + struct.unpack_from("<i", ins.bytes, 1)[0]
                    if t == resume or t in anchors:
                        refs.setdefault("unwind" if t == resume else "registered drop", (ins.address, t))
            facts["screen"][q] = refs
        evidence = facts["screen"][q]
        if evidence and (head[:6] == helper[:6] or
                         "cleanup" in evidence and "unwind" in evidence):
            matches.append(q)
    if role == "opaque":
        found = set(matches)
        matches = sorted(slot for slot, q in p.got.items() if q in found)
    facts["helper_pools"][tag] = matches
    return matches


def plans(p, v, group, table, families, facts, index, fixed):
    obj, t, code, refs = group
    options, labels, fields, support, narrow = {}, {}, [], {}, {}
    for ref in refs:
        j, k, a, s = ref
        name = s.name or obj.get_section(s["st_shndx"]).name
        key = next((x for x in families if x in name), None) if k in (4, 9) else None
        if key and (k == 9) != (key == "9drop_slow"):
            key = None
        if k == 9 and "OpaqueStreamRef" in name:
            key = "opaque"
        if k == 4 and "8recv_eof" in name:
            key = "eof"
        if name in EXTERNAL:
            require(k == 9 and a == -4, "external GOT field")
            candidates, role, proof = [p.imports[name]], "import", name
        elif k == 2 and name.startswith(".rodata._ZN4core3ptr"):
            size = obj.get_section(s["st_shndx"])["sh_size"]
            fn = six_table if size == 24 else A["jump_table"]
            base = fn(p, v, group, obj, s, facts)
            candidates, role, proof = [base], "table", facts["jump_tables"][v]
        elif k == 2:
            x, y = p.resolve(obj, s)
            sec = x.get_section(y["st_shndx"])
            if sec.name == ".rodata.cst16":
                candidates, role, proof = A["constant"](p, obj, ref)
            elif sec.name == ".rodata.cst8":
                candidates, role, proof = Z["constant8"](p, obj, ref)
            else:
                candidates, role, proof = J["options"](p, obj, ref, table)
        else:
            try:
                candidates, role, proof = J["options"](p, obj, ref, table)
            except ValueError as exc:
                require(str(exc) == "compiler callee" and key, "unsupported helper " + name)
                x, y = p.resolve(obj, s)
                helper = x.get_section(y["st_shndx"]).data()
                candidates, role = [], "callee" if k == 4 else "GOT"
                proof = dict(size=len(helper), compiler=digest(helper), candidates=[])
        if key:
            proof = dict(family=key, compiler_proof=proof, compiler_candidates=list(candidates))
            pool = families[key]
            if key in ("drop_in_place", "Drop$GT$4drop", "opaque", "eof"):
                x, y = p.resolve(obj, s)
                helper = x.get_section(y["st_shndx"]).data()
                extra = helper_pool(p, helper, index, facts, fixed, key)
                proof["neighbor_key"] = digest(helper)
                pool = pool | set(extra)
                if key == "eof":
                    initial = [q for q in extra if read(p.text, q, 10) == helper[:10] and
                               len(helper) <= 2*(p.frames[q]-q) <= 4*len(helper)]
                    facts["initial_streams"][digest(helper)] = initial
                    narrow[name] = list(candidates) + sorted(set(initial)-set(candidates))
                    pool |= eof_methods(p, x, x.get_section(y["st_shndx"]), facts)
                if key == "drop_in_place":
                    narrow[name] = list(candidates) + sorted(pool-set(candidates))
                    pool |= set(facts["transport_cleanup"])
            candidates = list(candidates) + sorted(pool - set(candidates))
        require(candidates and options.setdefault(name, candidates) == candidates, "consistent options " + name)
        fields.append((j, k, a, name))
        labels[name], support[name] = role, proof
    common = {name: vs[0] for name, vs in options.items() if len(vs) == 1}
    choices = {name: vs for name, vs in options.items() if len(vs) > 1}
    return common, choices, fields, labels, support, narrow


def body_method(p, group):
    obj, _, _, refs = group
    ref = next(s for _, _, _, s in refs if "44drop_in_place$LT$hyper..body..body..Body" in s.name)
    x, y = p.resolve(obj, ref)
    sec = x.get_section(y["st_shndx"])
    data = sec.data()
    rel = x.get_section_by_name(".rela"+sec.name)
    offsets = [r["r_offset"] for r in rel.iter_relocations()]
    require(len(data) == 694 and len(offsets) == 23 and
            all(data[j:j+4] == bytes(4) for j in offsets), "alternate Body specialization")
    return data, dict(name=ref.name, compiler=digest(data), offsets=offsets, witnesses={})


def inspect_variants(p, raw, info, predicted, groups):
    """Compare a sibling helper after placement, without counting helper bytes."""
    masked = {j+k for j in info["offsets"] for k in range(4)}
    for v, (links, _) in predicted.items():
        obj, _, _, refs = groups[v]
        for field, (_, _, _, s) in zip(links, refs, strict=True):
            name = s.name or obj.get_section(s["st_shndx"]).name
            if "RecvStream" not in name and "44drop_in_place$LT$hyper..body..body..Body" not in name:
                continue
            q = field["destination"]
            if q in SITES or p.frames[q]-q != len(raw):
                continue
            code = read(p.text, q, len(raw))
            diffs = [(j, a, b) for j, (a, b) in enumerate(zip(raw, code, strict=True)) if j not in masked and a != b]
            item = info["witnesses"].setdefault(q, dict(sha256=digest(code), differences=diffs, callers=[]))
            item["callers"].append((v, field["offset"], name))


def compare(args):
    p = S["Placement"](args.build)
    facts = M["registry"](p, args)
    facts.update(finite_only=[], first_exact=[], fixed_only=[], internal=[], extended=[], duplicates={}, harnesses={})
    for name in ("memcmp", *EXTERNAL):
        M["U"]["Q"]["global_slot"](p, name)
    facts["global_slots"] = {name: p.imports[name] for name in EXTERNAL}
    table = J["locations"](p)
    rows, raw = A["census"](p, args, facts, lambda r: r["start"] in SITES, 24)
    require(rows.keys() == SITES, "all selected sites")
    compiled, predicted, controls = {}, {}, set()
    families = pools(p, args, facts)
    index = neighbor_index(p, facts, SITES)
    facts.update(screen={}, helper_pools={})
    K = A["K"]
    report = (args.prior / K["CLONE"] / "linked-comparison.json").read_bytes()
    require(digest(report) == K["STAMPS"][K["CLONE"]]["linked-comparison.json"], "runtime slots")
    fixed = json.loads(report)["fixed_bindings"]
    facts["inputs"][K["CLONE"]] = digest(report)
    facts.update(streams={}, initial_streams={}, narrow_misses={})
    transport(p, index, facts, fixed)
    groups, by_site = {}, {}
    for h in sorted({r["harness"] for r in rows.values()}):
        subset = {v: r for v, r in rows.items() if r["harness"] == h}
        facts["harnesses"][h] = len(subset)
        current = A["sections"](p, args.build / h, subset, raw, facts, compiled)
        groups.update(current)
        for v, group in current.items():
            if v == 0x2aa6410:
                example, facts["body_method"] = body_method(p, group)
            by_site[v] = plans(p, v, group, table, families, facts, index, fixed)
    require(rows.keys() == groups.keys(), "all harness sections")
    A["corroborate"](p, args.prior / PEER, PRIOR, facts, compiled, 12)
    facts["screen"] = {q: w for q, w in facts["screen"].items() if w}
    for v, group in groups.items():
        common, choices, fields, labels, support, narrow = by_site[v]
        if narrow:
            previous = dict(choices, **narrow)
            try:
                I["solve"](v, group[2], fields, common, previous, read(p.text, v, len(group[2])))
            except ValueError as error:
                require(str(error).startswith(("no solution at", "tied scores at")), "earlier attempt")
                facts["narrow_misses"][v] = str(error)
        chosen, log = I["solve"](v, group[2], fields, common, choices, read(p.text, v, len(group[2])))
        if not choices:
            facts["fixed_only"].append(v)
        else:
            (facts["finite_only"] if log["baseline_bits"] else facts["first_exact"]).append(v)
        ordered = {}
        for name, candidates in choices.items():
            info = support[name]
            if isinstance(info, dict) and "family" in info:
                ordered[name] = dict(first=info["compiler_candidates"], append_sorted=info["family"],
                                     neighbors=info.get("neighbor_key"))
            else:
                ordered[name] = candidates
        facts["trials"][v] = dict(log, ordered=ordered)
        links = []
        for ref, (j, k, a, name) in zip(group[3], fields, strict=True):
            q = chosen[name] if name in chosen else common[name]
            dest = p.got.get(q) if k == 9 else q
            if dest in groups:
                origin = support[name].get("compiler_proof", support[name])
                if origin["compiler"] != rows[dest]["source_body_sha256"]:
                    require("family" in support[name] and dest in facts["registered"][support[name]["family"]],
                            "internal alternative requires a registered helper")
                    facts.setdefault("layout_edges", []).append(dict(caller=v, offset=j, target=dest,
                        compiler=origin["compiler"], registered=rows[dest]["source_body_sha256"]))
                else:
                    require(origin["size"] == len(groups[dest][2]), "internal compiler extent")
                facts["internal"].append(dict(caller=v, offset=j, target=dest, reference=name,
                                              callee=rows[dest]["source_symbol"]))
            proof = support[name]
            if isinstance(proof, dict) and "compiler_candidates" in proof and q not in proof["compiler_candidates"]:
                facts["extended"].append(dict(caller=v, offset=j, destination=q, function=dest,
                                              family=proof["family"], registered=p.reg.get(dest, {}).get("id")))
            link = F["field"](ref, labels[name], q, support[name])
            if name in choices:
                link["basis"] = "first" if not log["baseline_bits"] else "whole-body trial"
                controls.add((v, j, next(t for t in choices[name] if t != q)))
            controls.add((v, j, q+8))
            links.append(link)
        predicted[v] = links, []
    require(len(facts["narrow_misses"]) == 9, "first screen")
    inspect_variants(p, example, facts["body_method"], predicted, groups)
    return G["finish"](p, compiled, predicted, facts, controls)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("--prior", type=Path, default=PACKET.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift " + name)
        print(f"{digest(data)}  {name}")

"""Place request, response and boxed Body drops from the Wave 20 Hyper compiler probe."""
import argparse
import json
from io import BytesIO
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
U = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-hyper-body-link/rebuild.py"))
I, M, G, F, S, J, A, T, digest, read, require = (
    U[k] for k in ("I", "M", "G", "F", "S", "J", "A", "T", "digest", "read", "require")
)
METHODS = {
    0: (
        "w6_h2_hyper_tokio_exact-5f6d46c231a4382f.hyper-ac2ad4e7a9f2182b.hyper.12d04275b433993-cgu.03.rcgu.o.rcgu.o",
        ("_ZN4core3ptr76drop_in_place$LT$http..response..Response$LT$hyper..body..body..Body$GT$$GT$"
         "17h09a7d7b1514e6aa7E"),
        "fe25ec35a4d9987b1feaa13a19cb99f36711c732a0a57e649762fff3d58c07f4", 19),
    14: (
        "w6_h2_hyper_tokio_exact-5f6d46c231a4382f.w6_h2_hyper_tokio_exact.c4eb5ca882850a3b-cgu.00.rcgu.o",
        ("_ZN4core3ptr119drop_in_place$LT$core..pin..Pin$LT$alloc..boxed..Box$LT$core..option..Optio"
         "n$LT$hyper..body..body..Body$GT$$GT$$GT$$GT$17hc1c11bd1c4be6a79E"),
        "a098944bfd6d9a4ede343dc9f5498c5350e58114f56b4c796e459d1fae191a68", 13),
    27: (
        "w6_h2_hyper_tokio_exact-5f6d46c231a4382f.w6_h2_hyper_tokio_exact.c4eb5ca882850a3b-cgu.02.rcgu.o",
        ("_ZN4core3ptr74drop_in_place$LT$http..request..Request$LT$hyper..body..body..Body$GT$$GT$17"
         "h885d12a1a7211827E"),
        "898565402bcc761a3e9b888db926d8b19505bd5978aa6e3ccd2434d904d0bf3e", 10),
    28: (
        "w6_h2_hyper_tokio_exact-5f6d46c231a4382f.w6_h2_hyper_tokio_exact.c4eb5ca882850a3b-cgu.02.rcgu.o",
        ("_ZN4core3ptr102drop_in_place$LT$core..option..Option$LT$http..request..Request$LT$hyper..b"
         "ody..body..Body$GT$$GT$$GT$17h1e989b999047c2c7E"),
        "b3bf26bb196022362e24dc8266398035cabea59ffa323bb5c35190cd627a604d", 9),
}
ALIASES = {
    0: (
        "w6_h2_hyper_tokio_exact-5f6d46c231a4382f.w6_h2_hyper_tokio_exact.c4eb5ca882850a3b-cgu.04.rcgu.o",
        "_ZN4core3ptr74drop_in_place$LT$http..response..Response$LT$h2..share..RecvStream$GT$$GT$17he2a1d447a2a851baE",
        METHODS[0][2], 19),
    27: (
        METHODS[27][0],
        "_ZN4core3ptr72drop_in_place$LT$http..request..Request$LT$h2..share..RecvStream$GT$$GT$17h136fd7bf9c471ff3E",
        METHODS[27][2], 10),
}

def methods(p, root, files):
    results, required = {}, set()
    # Retain linked imports from both HTTP compiler examples.
    for key, (member, symbol, sha, count) in files.items():
        path, = sorted(root.glob("**/deps/"+member))
        obj = ELFFile(BytesIO(path.read_bytes()))
        obj.filename = member
        t, = obj.get_section_by_name(".symtab").get_symbol_by_name(symbol)
        group, hits = G["section"](p, obj, t)
        require(digest(group[2]) == sha and len(hits) == count, "compiler symbol and full compatible cohort")
        results[key] = group, hits
        for _, _, _, s in group[3]:
            if not isinstance(s["st_shndx"], int) and s.name not in p.imports:
                required.add(s.name)
    for path in sorted(root.glob("**/deps/*.rcgu.o")):
        data = path.read_bytes()
        if not data.startswith(b"\x7fELF") or not any(n.encode() in data for n in required):
            continue
        obj = ELFFile(BytesIO(data))
        obj.filename = path.name
        for t in obj.get_section_by_name(".symtab").iter_symbols():
            if isinstance(t["st_shndx"], int) and t.name in required:
                p.symbols[t.name] = obj, t
    require(required <= p.symbols.keys(), "all references")
    return results


def variants(p, obj, s, facts):
    """Require nonoverlapping compiler markers and an independent unwind edge."""
    x, y, _ = p.function(obj, s)
    (_, _, raw, refs), _ = G["section"](p, x, y)
    stamp = digest(raw)
    if stamp in facts["variants"]:
        return set(facts["variants"][stamp]["methods"])
    cuts = sorted(j for j, k, a, _ in refs)
    spans = [raw[u:v] for u, v in zip([0]+[j+4 for j in cuts], cuts+[len(raw)], strict=True)]
    words = {part[j:j+8] for part in spans for j in range(0, len(part)-7, 8)}
    minimum = max(3, len(words)//5)
    matches = {}
    for n, starts in p.by_length.items():
        if not len(raw)*2 <= 3*n <= len(raw)*4:
            continue
        for q in starts:
            if q in p.rows:
                continue
            code = read(p.text, q, n)
            hits = {part.hex(): code.index(part) for part in sorted(words) if part in code}
            if len(hits) < minimum:
                continue
            ordered = []
            for off in sorted(hits.values()):
                if not ordered or off >= ordered[-1]+8:
                    ordered.append(off)
            if len(ordered) < minimum:
                continue
            edges = []
            for ins in p.md.disasm(code, q):
                if ins.size == 5 and ins.bytes[0] in (0xe8, 0xe9):
                    dest = ins.address+5+struct.unpack_from("<i", ins.bytes, 1)[0]
                    if dest == p.imports["_Unwind_Resume"]:
                        edges.append(ins.address)
            if edges:
                matches[q] = dict(size=n, sha256=digest(code), hits=hits, selected=ordered, unwind=edges)
    facts["variants"][stamp] = dict(markers=sorted(w.hex() for w in words), minimum=minimum, methods=matches)
    return set(matches)

CENSUS = "research/work-items/RE-002-i3929-harness-same-extent-census/"
CLAIMS = {
    "research/byte-windows.json": "328f1a6c1ae1a8f7e52127b33e335aacb82d29425a604b2426a08e59f9bd221c",
    CENSUS+"bodies.bin": "01766d1b81aa41e9eef0f90ca444834740834f6f6b18c74a5d14c208c6b86ae3",
    CENSUS+"census.json": "a0f9ec4bf74ba8482d995cf1cd2d9c840e880ed7c52bfc872291e463311321cf",
    **U["PROOF"], **U["OWNERS"],
    "research/byte-windows/fp-evm-rpc.json": "786bc0a70f226c3331f96c82105bcff260fc5a33073eb70142488b911074e0c7",
}


def archive(args, members):
    content = {}
    for name, sha in CLAIMS.items():
        data = (args.claims / name).read_bytes()
        require(digest(data) == sha, "input digest "+name)
        content[name] = data
    sites = {v for group, hits in members.values() for v in hits}
    rows = {}
    for source in ("research/byte-windows.json", *U["OWNERS"]):
        for w in json.loads(content[source])["windows"]:
            if w["start"] in sites and w["target"] == "node115":
                require(w["start"] not in rows, "single original registration")
                rows[w["start"]] = w
    require(rows.keys() == sites and len(sites) == 51, "registered cohort")
    return rows, content


def earlier(result, owners, content):
    """Recheck original sections and check earlier observations after independent equality."""
    import sys
    sys.path.insert(0, str(PACKET.parents[2]/"tools"))
    from byte_progress import compare as measure
    reports = {name: json.loads(content[name]) for name in (CENSUS+"census.json", U["TWINS"], U["FORWARD"]+"records.json")}
    require(all(doc["target_sha256"] == S["TARGET"] for doc in reports.values()), "prior binary")
    payload = json.loads(result["linked-comparison.json"])
    payload.update(ownership=owners, provenance=CLAIMS, earlier={})
    records = {int(r["id"].rsplit("-", 1)[1], 16): r for r in payload["records"]}
    for v, record in records.items():
        w = owners[v]
        require(w["id"] == record["id"], "earlier registration")
        if "dependency" in w:
            require(w["dependency"] == record["dependency"] and w["component"] == "foundation", "dependency owner")
        else:
            require(record.pop("dependency") is None and w["component"] == "evm-rpc", "component owner")
            record["component"] = w["component"]
        s, ptr = w["source"], w["relocations"]
        key, index, field = ptr["pointer"]
        require(key == "records" and field == "relocations" and w["evidence"] == ptr["path"], "prior pointer")
        rec = reports[w["evidence"]][key][index]
        n, off = record["length"], record["offset"]
        prior = content[s["path"]][s["offset"]:s["offset"]+n]
        local = payload["sources"][str(v)]["offset"]
        compiler = result["compiler-code.bin"][local:local+n]
        native = result["linked-code.bin"][off:off+n]
        require(v == rec["start"] and v+n == w["end"] == rec["end"] and s["offset"] == rec["source_offset"] and
                digest(prior) == s["body_sha256"] == rec["source_body_sha256"] and prior == compiler and
                digest(native) == w["target_body_sha256"] == rec["target_body_sha256"], "original body and extent")
        fields = rec[field]
        require([(f["offset"], f.get("kind", f.get("type")), f["addend"], f["width"]) for f in fields] ==
                [(f["offset"], f["kind"], f["addend"], 4) for f in record["fields"]], "original geometry")
        measured = measure(prior, native, fields)
        saved = rec.get("comparison", rec)
        require(all(saved[k] == measured[k] for k in ("raw_equal_bytes", "relocation_qualified",
                                                      "equal_non_relocation_bytes") if k in saved),
                "original comparison")
        if w["evidence"] == U["TWINS"]:
            canonical = records[rec["canonical_start"]]
            require(canonical["id"] == rec["canonical"] and w["source"] == owners[rec["canonical_start"]]["source"],
                    "unchanged canonical")
            for f, other, prev in zip(record["fields"], canonical["fields"], rec["relocation_destinations"], strict=True):
                require(f["destination"] == int(prev["va"], 16) and other["destination"] ==
                        int(prev["canonical_va"], 16) and f["kind"] == prev["kind"], "prior observations")
        payload["earlier"][str(v)] = measured
    result["linked-comparison.json"] = (json.dumps(payload, indent=2, sort_keys=True)+"\n").encode()
    return result

def bindings(p, group, sibling, table, facts):
    obj, _, code, refs = group
    fields, first, choices, labels, proof = [], {}, {}, {}, {}
    alternate, receivers = {}, set()
    if sibling:
        geom = lambda g: [(j, k, a) for j, k, a, _ in g[3]]
        require(code == sibling[2] and geom(group) == geom(sibling), "identical alias compiler body")
        alternate = {ref[0]: ref for ref in sibling[3]}
    for ref in refs:
        j, k, a, s = ref
        name = s.name or obj.get_section(s["st_shndx"]).name
        pool, role, why = J["options"](p, obj, ref, table)
        extra = set()
        if role == "callee":
            extra = variants(p, obj, s, facts)
            if sibling and U["SYMBOL"] in name:
                other = alternate[j]
                child = other[3]
                label = child.name or sibling[0].get_section(child["st_shndx"]).name
                require("h2..share..RecvStream" in label, "HTTP receiver alias")
                values, r, alias = J["options"](p, sibling[0], other, table)
                require(r == role and len(values) == 24 and all(p.frames[q]-q == 108 for q in values),
                        "receiver cleanup examples")
                receivers.update(values)
                extra.update(values)
                why = dict(primary=why, alternate=alias, symbol=label)
            why = dict(compiler=why, original=list(pool))
        opts = list(pool)+sorted(extra-set(pool))
        fields.append((j, k, a, name))
        labels[name], proof[name] = role, why
        require(pool and first.setdefault(name, list(pool)) == list(pool), "initial alternatives")
        require(opts and choices.setdefault(name, opts) == opts, "complete alternatives")
    return first, choices, fields, labels, proof, receivers


def place(v, group, fields, pools, native):
    common = {name: values[0] for name, values in pools.items() if len(values) == 1}
    choices = {name: values for name, values in pools.items() if len(values) > 1}
    chosen, log = I["solve"](v, group[2], fields, common, choices, native)
    return common | chosen, dict(log, ordered=choices)


def compare(args):
    p = S["Placement"](args.build)
    facts = M["registry"](p, args)
    h = U["PRIMARY"]
    facts.update(finite_only=[], first_exact=[], fixed_only=[], internal=[], initial={}, expanded=[],
                 inputs={h: U["FILES"][h]}, groups={})
    for name, value in U["FILES"][h].items():
        path = args.prior / A["W20"] / "harness" / h / name
        require(digest(path.read_bytes()) == value, "compiler probe source")
    M["U"]["Q"]["global_slot"](p, "memcmp")
    table = J["locations"](p)
    p.symbols = {}
    facts.update(variants={}, aliases={}, used_alias={})
    members = methods(p, args.build / h, METHODS)
    aliases = methods(p, args.build / h, ALIASES)
    owners, content = archive(args, members)
    compiled, controls, predicted = {}, set(), {}
    for key, (group, sites) in members.items():
        facts["groups"][key] = sites
        compiled[digest(group[2])] = group
        for v in sites:
            G["register"](p, v, group, facts, identifier=owners[v]["id"], dependency=owners[v].get("dependency"))
    for key, (group, sites) in members.items():
        sibling = aliases[key][0] if key in aliases else None
        first, choices, fields, labels, support, receivers = bindings(p, group, sibling, table, facts)
        if sibling:
            facts["aliases"][key] = dict(member=sibling[0].filename, symbol=sibling[1].name, candidates=sorted(receivers))
        for v in sites:
            native = read(p.text, v, len(group[2]))
            pools = first
            try:
                chosen, log = place(v, group, fields, first, native)
            except ValueError as exc:
                require(str(exc).startswith(("tied scores at", "no solution at")), "initial placement")
                facts["initial"][v] = dict(ordered=first, failure=str(exc))
            if v in facts["initial"]:
                facts["expanded"].append(v)
                pools = choices
                chosen, log = place(v, group, fields, pools, native)
            if any(chosen[name] in receivers for name in chosen if U["SYMBOL"] in name):
                facts["used_alias"][v] = sibling[1].name
            if not log["ordered"]:
                facts["fixed_only"].append(v)
            else:
                (facts["finite_only"] if log["baseline_bits"] else facts["first_exact"]).append(v)
            facts["trials"][v] = log
            links = []
            for ref, (j, k, a, name) in zip(group[3], fields, strict=True):
                q = chosen[name]
                link = F["field"](ref, labels[name], q, support[name])
                if len(pools[name]) > 1:
                    link["basis"] = "first" if not log["baseline_bits"] else "whole-body trial"
                    controls.add((v, j, next(t for t in pools[name] if t != q)))
                controls.add((v, j, q+8))
                links.append(link)
            predicted[v] = links, []
    require(len(facts["used_alias"]) == 4, "three H2 responses and one request")
    return earlier(G["finish"](p, compiled, predicted, facts, controls), owners, content)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("--prior", type=Path, default=PACKET.parent)
    parser.add_argument("--claims", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift " + name)
        print(f"{digest(data)}  {name}")

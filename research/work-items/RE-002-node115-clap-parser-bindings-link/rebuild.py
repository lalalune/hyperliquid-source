"""Rebuild clap parser, string replacement, allocator and system calls."""
import argparse
from collections import defaultdict
import json
import mmap
from pathlib import Path
import runpy
import tempfile
import struct


HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / "RE-002-node115-clap-alloc-roles-link"
L = runpy.run_path(str(SOURCE / "rebuild.py"))
TARGET, RANGE, digest, require, symbol, relocations, apply = [L[k] for k in
    ("TARGET", "RANGE", "digest", "require", "symbol", "relocations", "apply")]


USAGE = runpy.run_path(str(HERE.parent / "RE-002-node115-clap-usage-link/rebuild.py"))
build, unique, adjacent, PREFIX = [USAGE[k] for k in ("build", "unique", "adjacent", "PREFIX")]


DROPS = runpy.run_path(str(HERE.parent / "RE-002-node115-clap-drop-runs-link/rebuild.py"))


def lookup_data(placement, refs, definitions, image, ro, links, read):
    members = {u: o for o, (u, seq) in placement.items()}
    parser, help_obj, args = [members[u] for u in ("00", "02", "13")]
    placements = {}
    data = dict(sections=[], anchors=[], merged={})

    def anchor(o, i):
        n = o.secs[i]["name"].removeprefix(".data.rel.ro.").removeprefix(".rodata.").removeprefix(".L")
        q, = refs[2, n]
        data["anchors"].append(dict(symbol=n, section=i, address=q, sites=refs[2, n][q]))
        return q

    def verify(o, q, sections):
        for i in sections:
            raw = o.section(i)
            actual = bytearray(read(image, q, len(raw)))
            for p, k, a, f in o.rels(i):
                require(k == 1 and p+q in links, "relative pointer")
                actual[p:p+8] = bytes(8)
            require(raw == actual, f"structured data {i}")
            if len(raw) == 24:
                (p, k, a, f), = o.rels(i)
                n = int.from_bytes(raw[8:16], "little")+1
                path = o.section(f[2])[a+f[3]:a+f[3]+n]
                require(p == 0 and len(path) == n and path.endswith(b"\0") and
                        path == read(image, links[q], n), "source Location")
            data["sections"].append(dict(address=q, length=len(raw), section=i, sha256=digest(raw)))
            placements[o, i] = q
            q += len(raw)
        return q

    # Keep the input order of nonmerged records and require independent
    # references at both ends where the compiler has multiple consumers.
    require(verify(parser, anchor(parser, 222), (222, 224, 227, 230, 232)) == anchor(parser, 235),
            "parser source records")
    verify(parser, anchor(parser, 241), (241, 243))
    verify(parser, anchor(parser, 247), (247, 251, 253, 255, 257))
    verify(parser, anchor(parser, 275)-32, (273, 275))
    verify(parser, anchor(parser, 229)-len(parser.section(226)), (226, 229))
    verify(help_obj, anchor(help_obj, 100), (100, 102))
    verify(help_obj, anchor(help_obj, 136),
           (136, 139, 142, 144, 146, 148, 150, 152, 154, 156, 158, 160, 162, 166, 168, 170))

    literals = image[ro["offset"]:ro["offset"]+ro["size"]]
    path = (PREFIX+"/src/osstringext.rs\0").encode()
    target = unique(literals, path, ro["address"])
    payload = args.section(103)
    q, = [x for x, addr in links.items() if addr == target and
          read(image, x+8, 16) == payload[8:]]
    verify(args, q, (103,))
    name = args.secs[103]["name"].removeprefix(".data.rel.ro.").removeprefix(".L")
    fmt = parser.section(218)[318:322]
    anchors = {}
    for obj in {o for rows in definitions.values() for o, s in rows}:
        for f in obj.syms:
            if not f[2] or f[2] >= len(obj.secs) or f[4] != len(fmt):
                continue
            n = symbol(obj, f)
            if obj.section(f[2])[f[3]:f[3]+f[4]] == fmt and refs[2, n]:
                t, = refs[2, n]
                anchors[n] = dict(address=t, sites=refs[2, n][t])
    merged, = {r["address"] for r in anchors.values()}
    data["merged"] = dict(sorted(anchors.items()))
    require(read(image, merged, len(fmt)) == fmt, "short format string")
    return placements, name, q, merged, data


def named_imports(base, image, sections, reverse, links, refs, read):
    result, proof = {}, {}
    # The preexisting records provide independent identities even when
    # the corresponding helper still has open relocations of its own.
    for key, tails in (("std-census", ("FromStr8from_str", "StrSearcher3new", "panic_bounds_check",
                                     "Write9write_all", "OsStringE8grow_oneBS_")),
                       ("thinlto-std-vendor-census", ("linux9getrandom.llvm.3643936799275306673",)),
                       ("std-float-link", ("str16slice_error_fail",))):
        path = base / ("RE-002-node115-"+key)
        file = "linked-comparison.json" if key.endswith("-link") else "census.json"
        for r in json.loads((path / file).read_bytes())["records"]:
            labels = ([r["symbol"], *r.get("aliases", [])] if "symbol" in r else
                      [b["symbol"] for b in r["builds"]])
            for n in labels:
                if not n.endswith(tails) or "Write9write_all" in n and "StdoutLock" not in n:
                    continue
                v, size = r["start"], r["end"]-r["start"]
                h = r.get("target_body_sha256", r.get("sha256"))
                require(digest(read(image, v, size)) == h, "named helper")
                record = dict(census=key, address=v, length=size, sha256=h)
                if "getrandom." in n:
                    result[n] = v
                elif n.endswith("OsStringE8grow_oneBS_"):
                    pair = []
                    for text in ("ArgMatcher5entry17h", "ArgMatcher21handle_self_overrides17h"):
                        label, = [label for kind, label in refs if kind == 9 and text in label]
                        q, = refs[9, label]
                        pair.append(dict(slot=q, symbol=label, sites=refs[9, label][q]))
                    left, right = (x["slot"] for x in pair)
                    require(right-left == 16 and links[left+8] == v, "grow_one brackets")
                    result[n] = left+8
                    record.update(brackets=pair, alternatives=sorted(set(reverse[v])-{left+8}))
                else:
                    result[n], = reverse[v]
                record.update(binding=result[n])
                proof[n] = record

    # Resolve syscall by the ELF GLOB_DAT entry and its dynamic name.
    dyn, sym, strings = [sections[k] for k in (".rela.dyn", ".dynsym", ".dynstr")]
    rows = []
    for off in range(dyn["offset"], dyn["offset"]+dyn["size"], 24):
        q, k, idx, a = struct.unpack_from("<QIIq", image, off)
        if k != 6:
            continue
        require(24*idx < sym["size"], "dynamic symbol")
        offset = struct.unpack_from("<I", image, sym["offset"]+24*idx)[0]
        require(offset < strings["size"], "dynamic name")
        start = strings["offset"]+offset
        if image[start:start+8] == b"syscall\0":
            rows.append((q, idx))
    (q, idx), = rows
    result["syscall"] = q
    proof["syscall"] = dict(slot=q, dynsym_index=idx, kind=6)
    return result, proof


def generate(base, directory, image):
    require(digest(image) == TARGET, "node #115 target")
    prior = runpy.run_path(str(base / "RE-001-node115-l1map-pairs/rebuild.py"))
    frames = {r["start"]: r for r in prior["PREV"]["fde_extents"](image)[1]
              if r["section"] == ".text" and RANGE[0] <= r["start"] < 0x1678000}
    seeds = {r["start"]: r for r in json.loads((HERE / "windows.json").read_bytes())}
    inputs = L["read_inputs"](base, frames, seeds)
    # Restrict the census to this region, including indirect witnesses.
    def body(v):
        require(v not in seeds, "measured entry used as witness")
        return prior["read_va"](image, v, frames[v]["end"]-v)
    definitions, _ = L["objects_by_name"](prior, directory)
    positions, hits, refs, witnesses = L["local_index"](frames, definitions, inputs, body)
    links = prior["PREV"]["relative_relocations"](image)
    helpers = runpy.run_path(str(base / "RE-002-node115-l1map-queue-cleanups-link/rebuild.py"))
    sections = {s["name"]: s for s in helpers["C"]["sections"](image)}
    got = sections[".got"]
    reverse = defaultdict(list)
    for q, t in links.items():
        if got["address"] <= q < got["address"]+got["size"]:
            reverse[t].append(q)
    placement, runs = DROPS["resolve_runs"](hits, frames)
    placed, external, location, fmt, proof = lookup_data(
        placement, refs, definitions, image, sections[".rodata"], links, prior["read_va"])
    imports, named = named_imports(base, image, sections, reverse, links, refs, prior["read_va"])
    used, references, reference_ids = set(), [], {}
    plans = {}
    for v in sorted(seeds):
        (o, s), = hits[v]
        unit, positions_here = placement.get(o, (None, {}))
        fields = relocations(o, s)
        bindings, evidence = [], []
        for p, k, a, ref in o.rels(s[2]):
            n = symbol(o, ref)
            if k in (4, 9) and n in imports:
                q = imports[n]
                evidence.append(dict(method="named helper", alternatives=named[n].get("alternatives", [])))
            elif k == 2 and (o, ref[2]) in placed:
                q = placed[o, ref[2]]
                evidence.append(dict(method="ordered source data", unit=unit, section=ref[2]))
            elif k == 2 and n == external:
                q = location
                evidence.append(dict(method="external Location"))
            elif k == 2 and unit == "00" and ref[2] == 218 and ref[3] == 318:
                q = fmt
                evidence.append(dict(method="merged format"))
            elif k == 4 and ref[2] in positions_here:
                q = positions_here[ref[2]]
                require(q in positions[n], "local helper")
                evidence.append(dict(method="ordered section", unit=unit, section=ref[2],
                                     alternatives=sorted(positions[n]-{q})))
            elif k == 9 and not refs[k, n] and len(definitions[n]) == 1 and len(positions[n]) == 1:
                t, = positions[n]
                q, = reverse[t]
                evidence.append(dict(method="unique GOT referent", destination=t))
            elif k in (2, 4) and len(definitions[n]) == 1 and len(positions[n]) == 1:
                q, = positions[n]
                method = "compiler section"
                evidence.append(dict(method=method, length=frames[q]["end"]-q))
            else:
                require(len(refs[k, n]) == 1, f'unresolved {v:x} {n}')
                q, = refs[k, n]
                callers = refs[k, n][q]
                if (k, n) not in reference_ids:
                    reference_ids[k, n] = len(references)
                    references.append(dict(kind=k, name=n, address=q, sites=callers))
                evidence.append(dict(method="disjoint compiler references", index=reference_ids[k, n]))
                used.update(t for t, offset in callers)
            bindings.append(q)
        code = apply(v, inputs[v], fields, bindings)
        plans[v] = o, s, fields, bindings, evidence, code

    outputs, sources, records = bytearray(), bytearray(), []
    for v, (o, s, fields, slots, evidence, code) in plans.items():
        r = seeds[v]
        target = prior["read_va"](image, v, r["length"])
        require(code == target and prior["read_va"](image, v+1, len(code)) != code,
                f"unmasked comparison {v:x}")
        controls = []
        for i in range(len(slots)):
            alt = slots.copy()
            alt[i] += 8
            wrong = apply(v, inputs[v], fields, alt)
            controls.append(sum(a != b for a, b in zip(target, wrong)))
        for i, ref in enumerate(evidence):
            if not ref.get("alternatives"):
                continue
            wrong_sites = []
            for q in ref["alternatives"]:
                alt = slots.copy()
                alt[i] = q
                wrong = apply(v, inputs[v], fields, alt)
                wrong_sites.append(sum(a != b for a, b in zip(target, wrong)))
            require(all(wrong_sites), "same-source substitute")
            ref["wrong_alias_mismatches"] = wrong_sites
        require(controls and all(controls), "negative field control")
        unwind = prior["profile"](image, frames[v], o, s, links)
        records.append(dict(id=r["id"], start=v, length=len(code), end=v+len(code), source_symbol=symbol(o, s),
                            dependency=r["dependency"], source_sha256=digest(inputs[v]),
                            sha256=digest(code), offset=len(outputs), source_offset=len(sources),
                            fields=fields, bindings=slots, references=evidence,
                            before_raw_equal_bytes=sum(a == b for a, b in zip(inputs[v], target)),
                            wrong_per_reference=controls, wrong_binding_mismatches=sum(controls),
                            unit=placement.get(o, (None,))[0], section=s[2], source_candidates=len(hits[v]), unwind=unwind))
        outputs.extend(code)
        sources.extend(inputs[v])
    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(sources),
                  linked_sha256=digest(outputs), bytes=len(outputs), lock_sha256=digest((SOURCE / "clap.lock").read_bytes()),
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  reference_groups=references, witnesses={v: witnesses[v] for v in sorted(used)}, aliases={},
                  compiler_runs=runs, data=proof, named=named)
    return {"source-code.bin": sources, "linked-code.bin": outputs,
            "linked-comparison.json": (json.dumps(report, indent=2)+"\n").encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    paths = parser.add_mutually_exclusive_group()
    paths.add_argument("--objects", type=Path)
    paths.add_argument("--build-dir", type=Path)
    parser.add_argument("--evidence-root", type=Path, default=HERE.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    base = args.evidence_root.resolve()
    target = base.parents[1] / "artifacts/node/115/hl-node"
    with tempfile.TemporaryDirectory() as tmp, target.open("rb") as fh:
        directory = args.objects or build(base, (args.build_dir or Path(tmp)).resolve())
        with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as image:
            outputs = generate(base, directory.resolve(), image)
    for name, data in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, name + " differs")
        print(digest(data), name)


if __name__ == "__main__":
    main()

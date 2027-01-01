"""Rebuild clap callers via disjoint helper evidence in node #115."""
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


def textwrap_markers(o, s, read, image, links, ro):
    data = image[ro["offset"]:ro["offset"]+ro["size"]]
    path = (PREFIX.rsplit("/", 1)[0]+"/textwrap/src/lib.rs\0").encode()
    addr = unique(data, path, ro["address"])
    destinations = [t for t, val in links.items() if val == addr]
    markers = {}
    for p, k, a, f in o.rels(s[2]):
        if k != 2 or not f[2] or o.secs[f[2]]["size"] != 24:
            continue
        b = o.section(f[2])
        (z, kind, add, name), = o.rels(f[2])
        size = int.from_bytes(b[8:16], "little")
        src = o.section(name[2])[name[3]+add:name[3]+add+size+1]
        if not src.endswith(b"/textwrap-0.11.0/src/lib.rs\0"):
            continue
        require((z, kind, b[:8]) == (0, 1, bytes(8)), "Location")
        tail = (len(path)-1).to_bytes(8, "little")+b[16:]
        found = sorted(t for t in destinations if read(image, t+8, 16) == tail)
        line, column = struct.unpack_from("<II", tail, 8)
        markers[f[2]] = dict(source_offset=p, line=line, column=column, locations=found)
    require(len(markers) == 20, "source textwrap Locations")
    return addr, markers


def decoded_edges(v, b):
    md = L["cs"].Cs(L["cs"].CS_ARCH_X86, L["cs"].CS_MODE_64)
    md.detail = True
    calls, loads = defaultdict(list), defaultdict(list)
    x86 = L["cs"].x86
    for ins in md.disasm(b, v):
        if ins.mnemonic in ("call", "jmp") and ins.operands[0].type == x86.X86_OP_IMM:
            calls[ins.operands[0].imm].append(ins.address-v)
        if ins.mnemonic == "lea":
            mem = ins.operands[1]
            if mem.type == x86.X86_OP_MEM and mem.mem.base == x86.X86_REG_RIP:
                loads[ins.address+ins.size+mem.mem.disp].append(ins.address-v)
    return calls, loads


def partial_roles(seeds, hits, definitions, positions, frames, body, image, read, links, ro, reverse):
    roles, evidence = {}, {}
    for start, marker, width, count in ((0x16562d0, "Wrapper", 0, 1),
                                       (0x1659140, "App$u20$as$u20$core..clone", 40, 6),
                                       (0x1668fe0, "9quicksort9quicksort", 18, 2)):
        (caller, method), = hits[start]
        n, = {n for p, k, a, n in relocations(caller, method) if marker in n}
        (o, s), = definitions[n]
        raw = o.symbol_bytes(s)
        fields = relocations(o, s)
        excluded = {p+j for p, k, a, name in fields for j in range(4)}
        proof = dict(section=s[2], source_symbol=n, source_length=len(raw), source_sha256=digest(raw),
                     credited=False)
        if width:
            choices = [v for v in frames if v not in seeds and frames[v]["end"]-v >= width and
                       all(x == y or j in excluded for j, (x, y) in enumerate(zip(body(v)[:width], raw)))]
            v, = choices
            proof.update(unique_prefix=width, compared=width-sum(j < width for j in excluded))
        else:
            addr, records = textwrap_markers(o, s, read, image, links, ro)
            candidates = []
            for v in frames:
                if v in seeds:
                    continue
                b = body(v)
                found = {v+p+4+struct.unpack_from("<i", b, p)[0] for p in range(3, len(b)-3)
                         if b[p-3] & 0xf8 == 0x48 and b[p-2] == 0x8d and b[p-1] & 0xc7 == 5}
                candidates.append((sum(bool(found.intersection(item["locations"]))
                                       for item in records.values()), v))
            (best, v), (second, _) = sorted(candidates, reverse=True)[:2]
            require(best == len(records) and second == 0, "unique textwrap references")
            proof.update(path_address=addr, locations=records, runner_up=second)
        b = body(v)
        calls, loads = decoded_edges(v, b)
        if not width:
            for item in records.values():
                item["helper_offsets"] = [p for q in item["locations"] for p in loads[q]]
            require(sum(bool(item["helper_offsets"]) for item in records.values()) == len(records),
                    "decoded textwrap references")
        direct = {}
        for p, k, a, name in fields:
            if k == 4 and len(positions[name]) == 1:
                q, = positions[name]
                if q in seeds:
                    continue
                require(calls[q], "common direct call")
                direct[q] = dict(symbol=name, helper_offsets=calls[q])
                if start == 0x1668fe0:
                    require(p-1 in calls[q] and b[p-1] == raw[p-1], "quicksort callee offset")
        require(len(direct) == count, "direct callee count")
        if start == 0x1668fe0:
            require(len(calls[v]) == 1, "recursive sort")
            proof["recursion"] = calls[v]
        mismatch = [j for j, (x, y) in enumerate(zip(b, raw)) if x != y]
        residual = [j for j in mismatch if j not in excluded]
        require(len(b) != len(raw) and residual and not positions[n], "helper is partial")
        proof.update(address=v, target_length=len(b), target_sha256=digest(b), first_residual=residual[0],
                     common_direct_calls=direct, raw_differences=len(mismatch)+abs(len(b)-len(raw)))
        evidence[n] = proof
        if start == 0x1659140:
            roles[n], = reverse[v]
            proof["unique_slot"] = roles[n]
        else:
            roles[n] = v
    return roles, evidence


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
    roles, proof = partial_roles(seeds, hits, definitions, positions, frames, body, image,
                                 prior["read_va"], links, sections[".rodata"], reverse)
    used, references, reference_ids = set(), [], {}
    plans = {}
    for v in sorted(seeds):
        (o, s), = hits[v]
        fields = relocations(o, s)
        bindings, evidence = [], []
        for p, k, a, ref in o.rels(s[2]):
            n = symbol(o, ref)
            if n in roles:
                q = roles[n]
                require(k == (9 if "unique_slot" in proof[n] else 4), "helper reference type")
                evidence.append(dict(method="disjoint partial helper", symbol=n,
                                     alternatives=[t for t in roles.values() if t != q]))
            elif k == 9 and not refs[k, n] and len(definitions[n]) == 1 and len(positions[n]) == 1:
                t, = positions[n]
                q, = reverse[t]
                evidence.append(dict(method="unique GOT referent", destination=t))
            elif k in (2, 4) and len(definitions[n]) == 1 and len(positions[n]) == 1:
                q, = positions[n]
                method = "compiler section"
                evidence.append(dict(method=method, length=frames[q]["end"]-q))
            else:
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
                            section=s[2], source_candidates=len(hits[v]), unwind=unwind))
        outputs.extend(code)
        sources.extend(inputs[v])
    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(sources),
                  linked_sha256=digest(outputs), bytes=len(outputs), lock_sha256=digest((SOURCE / "clap.lock").read_bytes()),
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  reference_groups=references, witnesses={v: witnesses[v] for v in sorted(used)}, aliases={},
                  helper_evidence=proof)
    return {"source-code.bin": sources, "linked-code.bin": outputs,
            "linked-comparison.json": (json.dumps(report, indent=2, sort_keys=True)+"\n").encode()}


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

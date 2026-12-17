"""Rebuild the clap Validator::validate, missing_required_error and build_err sections."""
import argparse
from collections import defaultdict
import json
import mmap
from pathlib import Path
import runpy
import tempfile


HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / "RE-002-node115-clap-alloc-roles-link"
L = runpy.run_path(str(SOURCE / "rebuild.py"))
TARGET, RANGE, digest, require, symbol, relocations, apply = [L[k] for k in
    ("TARGET", "RANGE", "digest", "require", "symbol", "relocations", "apply")]


USAGE = runpy.run_path(str(HERE.parent / "RE-002-node115-clap-usage-link/rebuild.py"))
build, unique, adjacent, PREFIX = [USAGE[k] for k in ("build", "unique", "adjacent", "PREFIX")]


def data_roles(o, image, sections, links, read, refs, definitions):
    ro = sections[".rodata"]
    literals = image[ro["offset"]:ro["offset"]+ro["size"]]
    strings = (103, 117, 118, 119, 122)
    blob = b"".join(o.section(i) for i in strings)
    base = unique(literals, blob, ro["address"])
    placed, merged = {}, {}
    offset = 0
    for i in strings:
        placed[i] = base+offset
        offset += len(o.section(i))
    # Derive the span from all three table addresses in another validator method.
    anchors = {}
    for i in (107, 109, 111):
        n = o.secs[i]["name"].split(".L", 1)[-1]
        q, = refs[2, n]
        require(len(o.section(i)) == 248, "validator table size")
        anchors[q] = dict(section=i, name=n, sites=refs[2, n][q])
    lo, mid, hi = sorted(anchors)
    require(lo+248 == mid == hi-248, "validator tables")
    start = lo-len(o.section(101))-len(o.section(105))
    offsets = {}
    q = start
    for i in (101, 105, *[anchors[q]["section"] for q in sorted(anchors)], 113, 115, 120, 123,
              125, 127, 129, 131):
        source = o.section(i)
        actual = bytearray(read(image, q, len(source)))
        rels = o.rels(i)
        for p, kind, add, ref in rels:
            require(kind == 1 and q+p in links and source[p:p+8] == bytes(8), "relative pointer")
            actual[p:p+8] = bytes(8)
        require(actual == source, "non-pointer payload")
        if len(source) == 24:
            (p, k, a, ref), = rels
            require(p == 0 and ref[2] == 104, "path source")
            n = int.from_bytes(source[8:16], "little")
            path = o.section(ref[2])[a:a+n+1]
            require(path.endswith(b"\0") and read(image, links[q], len(path)) == path, "location")
            if a:
                require(path == (PREFIX + "/src/app/validator.rs\0").encode(), "vendor path")
        if i == 127:
            require(links[q] == placed[122], "message pointer")
        placed[i] = q
        offsets[i] = dict(address=q, length=len(source), source_sha256=digest(source), pointers=len(rels))
        q += len(source)
    members = {obj for entries in definitions.values() for obj, s in entries}
    neighbors = {}
    for obj in members:
        for f in obj.syms:
            if not f[2] or not f[4] or f[2] >= len(obj.secs):
                continue
            name = symbol(obj, f)
            if not name.removeprefix(".L").startswith("anon."):
                continue
            payload = obj.section(f[2])[f[3]:f[3]+f[4]]
            if "0f6c1055e5c.42.llvm." in name:
                merged[name] = unique(literals, payload, ro["address"])
            if payload == b"\xc0\0" and refs[2, name]:
                addr, = refs[2, name]
                neighbors[name] = dict(address=addr, sites=refs[2, name][addr])
    require(len(neighbors) >= 3, "merged format string aliases")
    address, = {r["address"] for r in neighbors.values()}
    name, = [symbol(o, f) for f in o.syms if f[2] == 104 and f[4] == 2 and
             o.section(104)[f[3]:f[3]+2] == b"\xc0\0"]
    merged[name] = address
    return dict(placed=placed, merged=merged, neighbors=dict(sorted(neighbors.items())), strings_start=base,
                strings_sha256=digest(blob), anchors=anchors, offsets=offsets)


def invalid_helper(definitions, positions, frames, body):
    # Preserve the different unlinked instructions in invalid_value.
    # Two named, unique surrounding compiler sections fix its address.
    name, = [n for n in definitions if "5Error13invalid_value17h" in n]
    (o, s), = definitions[name]
    seq = sorted((f for f in o.syms if f[1] == 2 and f[2] and f[4]), key=lambda f: f[2])
    j = seq.index(s)
    left, right = [symbol(o, seq[x]) for x in (j-1, j+1)]
    lo, = positions[left]
    hi, = positions[right]
    candidate, = [v for v in frames if lo < v < hi]
    raw = o.symbol_bytes(s)
    b = body(candidate)
    require((frames[lo]["end"]+15) & ~15 == candidate and
            (frames[candidate]["end"]+15) & ~15 == hi and
            len(b) == len(raw) == 1870, "helper neighbors")
    fields = relocations(o, s)
    masked = {p+i for p, _, _, _ in fields for i in range(4)}
    different = [i for i, (x, y) in enumerate(zip(raw, b)) if x != y]
    residual = [i for i in different if i not in masked]
    require(residual and not positions[name], "retain the invalid_value mismatch")
    return dict(symbol=name, before=lo, left_symbol=left, after=hi, right_symbol=right,
                start=candidate, length=len(raw), source_sha256=digest(raw), sha256=digest(b),
                compiler_fields=fields, raw_mismatches=len(different), residual_mismatches=len(residual),
                first_residual=residual[0], credited=False)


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
    obj, = {o for v in seeds for o, s in hits[v]}
    data = data_roles(obj, image, sections, links, prior["read_va"], refs, definitions)
    chain = adjacent(obj, (24, 26, 28, 31, 33, 35, 37, 40), frames, body, seeds)
    role, = [n for n in definitions if n.endswith("5f8110aa2be68dbcE")]
    (fmt, _), = definitions[role]
    aliases = adjacent(fmt, (6, 9, 10), frames, body, seeds)
    require(aliases["selected"][6] in positions[role], "format helper")
    other = invalid_helper(definitions, positions, frames, body)
    panic_data = (base / "RE-002-node115-sysroot-call-link/linked-comparison.json").read_bytes()
    panic, = [r for r in json.loads(panic_data)["records"]
              if r["source_symbol"].endswith("23panic_const_rem_by_zero")]
    panic_target = int(panic["id"].split("-")[-1], 16)
    require(digest(prior["read_va"](image, panic_target, panic["length"])) == panic["sha256"],
            "sysroot panic referent")
    used, references, reference_ids = set(), [], {}
    plans = {}
    for v in sorted(seeds):
        (o, s), = hits[v]
        fields = relocations(o, s)
        bindings, evidence = [], []
        for p, k, a, ref in o.rels(s[2]):
            n = symbol(o, ref)
            if k == 2 and ref[2] in data["placed"]:
                q = data["placed"][ref[2]]
                evidence.append(dict(method="validator data block", section=ref[2]))
            elif k == 2 and n in data["merged"]:
                q = data["merged"][n]
                evidence.append(dict(method="merged format string"))
            elif k == 4 and ref[2] in chain["selected"]:
                q = chain["selected"][ref[2]]
                evidence.append(dict(method="adjacent helpers", section=ref[2]))
            elif k == 4 and n == other["symbol"]:
                q = other["start"]
                evidence.append(dict(method="unique bracketed FDE", credited_helper=False))
            elif k == 2 and n == role:
                q = aliases["selected"][6]
                evidence.append(dict(method="adjacent format helper"))
            elif k == 9 and n == panic["source_symbol"]:
                q, = reverse[panic_target]
                evidence.append(dict(method="named sysroot panic", destination=panic_target))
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
        require(controls and all(controls), "negative field control")
        unwind = prior["profile"](image, frames[v], o, s, links)
        records.append(dict(id=r["id"], start=v, length=len(code), end=v+len(code), source_symbol=symbol(o, s),
                            dependency=r["dependency"], source_sha256=digest(inputs[v]),
                            sha256=digest(code), offset=len(outputs), source_offset=len(sources),
                            fields=fields, bindings=slots, references=evidence,
                            before_raw_equal_bytes=sum(a == b for a, b in zip(inputs[v], target)),
                            wrong_per_reference=controls, wrong_binding_mismatches=sum(controls),
                            unwind=unwind))
        outputs.extend(code)
        sources.extend(inputs[v])
    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(sources),
                  linked_sha256=digest(outputs), bytes=len(outputs), lock_sha256=digest((SOURCE / "clap.lock").read_bytes()),
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  reference_groups=references, witnesses={v: witnesses[v] for v in sorted(used)}, aliases={},
                  local_data=data, local_helpers=chain, format_helpers=aliases,
                  invalid_value=other, sysroot_report_sha256=digest(panic_data))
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

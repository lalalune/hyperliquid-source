"""Rebuild node #115 clap parser errors from default-feature ThinLTO objects."""
import argparse
from collections import defaultdict
import json
import mmap
import os
import subprocess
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


def build(base, out):
    sv = base / "RE-002-node115-thinlto-std-vendor-census/sv1"
    w2 = base / "RE-002-node115-thinlto-wave2-census/w2a"
    manifest = (sv / "Cargo.toml").read_text(encoding="utf-8")
    manifest = (manifest.split("anyhow = ", 1)[0] + 'clap = "=2.34.0"\n\n[profile.release]' +
                manifest.split("[profile.release]")[1])
    main = (sv / "src/main.rs").read_text(encoding="utf-8")
    shared = "use tikv_jemallocator"+main.split("use tikv_jemallocator")[1].split("#[inline(never)]")[0]
    part = "#[inline(never)]\nfn touch_clap()"+main.split("fn touch_clap()")[1].split("#[inline(never)]")[0]
    other = (w2 / "src/main.rs").read_text(encoding="utf-8")
    block = other.split("// Deep clap 2.34")[1].split("// Deep bytes,")[0]
    (out / "src").mkdir(exist_ok=True, parents=True)
    (out / "Cargo.toml").write_text(manifest, encoding="utf-8")
    (out / "src/main.rs").write_text(shared+part+"#[inline(never)]\nfn exercise(arg: &str) {"+
                                     block.rstrip()+'\n}\nfn main() { touch_clap(); exercise("1"); }\n', encoding="utf-8")
    (out / "Cargo.lock").write_bytes((HERE / "default.lock").read_bytes())
    flags = ["--locked", "--offline", "--manifest-path", out / "Cargo.toml"]
    info = json.loads(subprocess.check_output(["cargo", "+1.95.0", "metadata",
                      "--filter-platform", "x86_64-unknown-linux-gnu", "--format-version", "1", *flags]))
    crate, = [Path(pkg["manifest_path"]).parent for pkg in info["packages"]
              if pkg["name"] == "clap" and pkg["version"] == "2.34.0"]
    subprocess.run(["cargo", "+1.95.0", "build", "--release", *flags, "--target-dir", out / "target"],
                   env=dict(os.environ, RUSTFLAGS=f"-C save-temps --remap-path-prefix={crate}={PREFIX}"), check=True)
    return out / "target/release/deps"


def objects(prior, directory):
    definitions, units = defaultdict(list), {}
    for path in sorted(directory.glob("thinlto_sv1-*.rcgu.o")):
        if ".clap-" not in path.name and ".thinlto_sv1." not in path.name:
            continue
        u = ("cli" if ".thinlto_sv1." in path.name else "clap")+path.name.split("-cgu.")[-1].split(".")[0]
        require(u not in units, "multiple builds")
        o = units[u] = prior["NAME"]["Object"](path.read_bytes())
        for s in o.syms:
            if s[1] == 2 and s[2] and s[4] >= 2 and s[4] == o.secs[s[2]]["size"]:
                definitions[symbol(o, s)].append((o, s))
    require(len(units) == 24, "clap and exercise units")
    return definitions, units


def location(o, i, read, links, data, ro):
    payload = o.section(i)
    (p, k, a, f), = o.rels(i)
    size = int.from_bytes(payload[8:16], "little")+1
    raw = o.section(f[2])[f[3]+a:f[3]+a+size]
    require((p, k, payload[:8]) == (0, 1, bytes(8)) and len(raw) == size and
            raw.endswith(b"\0") and len(payload) == 24, "Location")
    path = unique(data, raw, ro["address"])
    q, = [q for q, t in links.items() if t == path and read(q+8, 16) == payload[8:]]
    line, column = struct.unpack_from("<II", payload, 16)
    return q, dict(path=raw[:-1].decode(), path_address=path, line=line, column=column, address=q)


def predict(prior, directory, seeds, hits, refs, all_frames, image, ro, links, reverse, units):
    data = image[ro["offset"]:ro["offset"]+ro["size"]]

    def read(q, size):
        require(all(q+size <= v or v+r["length"] <= q for v, r in seeds.items()), "caller as witness")
        return prior["read_va"](image, q, size)

    def occurrences(raw):
        options, pos = [], -1
        while (pos := data.find(raw, pos+1)) >= 0:
            options.append(ro["address"]+pos)
        return options

    bindings, evidence = {}, {}

    def binding(v, name, q, method, alternatives=()):
        bindings[v, name] = q, dict(method=method, alternatives=sorted(set(alternatives)-{q}))

    first = 0x165b410
    (o, s), = hits[first]
    require(o is units["cli1"] and s[2] == 110, "iterator object")
    utf8, = {n for p, k, a, n in relocations(o, s) if n.endswith("9from_utf8")}
    path, = directory.glob("thinlto_sv1-*.core-*.rcgu.o")
    core = prior["NAME"]["Object"](path.read_bytes())
    f, = [f for f in core.syms if f[0] == utf8 and f[2] and f[1] == 2]
    raw = core.symbol_bytes(f)
    fs = relocations(core, f)
    candidates = []
    for v, fr in sorted(all_frames.items()):
        if fr["end"]-v != len(raw):
            continue
        b = read(v, len(raw))
        fields = [v+p-a+struct.unpack_from("<i", b, p)[0] for p, k, a, n in fs]
        if apply(v, raw, fs, fields) == b:
            candidates.append(dict(start=v, fields=fields, sha256=digest(b)))
    helper, = candidates
    slot, = reverse[helper["start"]]
    binding(first, utf8, slot, "unique core body and GOT entry")
    evidence["from_utf8"] = dict(symbol=utf8, length=len(raw), source_sha256=digest(raw),
                                 relocations=fs, destination=helper, slot=slot)
    cli = units["cli7"]
    panic, where = [name for p, k, a, name in relocations(o, s) if k == 2]
    for name, index in ((panic, 60), (where, 62)):
        ref, = [f for f in cli.syms if f[0] == name and f[2]]
        require(ref[2] == index, "imported cli constants")
    loc, detail = location(cli, 62, read, links, data, ro)
    require(detail["path"] == PREFIX+"/src/app/parser.rs", "vendored path")
    binding(first, where, loc, "unique parser location")
    message = cli.section(60)
    options = occurrences(message)
    tail = units["clap11"].section(161)+units["clap11"].section(170)
    addr = unique(data, message+tail, ro["address"])
    require(len(options) == 4, "four invalid UTF-8 messages")
    binding(first, panic, addr, "neighboring clap strings", options)
    evidence["parser"] = dict(location=detail, addresses=options, tail_sha256=digest(tail),
                              address=addr, length=len(message+tail))

    second = 0x1674d30
    (o, s), = hits[second]
    require(o is units["cli2"] and s[2] == 20, "unrecognized subcommand")
    local = units["clap06"]
    leading = b"".join(local.section(i) for i in range(151, 157))
    usage = o.section(35)
    suffix = local.section(159)
    base = unique(data, leading+usage+suffix, ro["address"])
    for p, k, a, ref in o.rels(s[2]):
        if k == 2 and ref[2] in (32, 33):
            delta = 0 if ref[2] == 32 else len(o.section(32))
            require(local.section(ref[2]+119) == o.section(ref[2]) and
                    set(refs[k, symbol(o, ref)]) == {base+delta}, "independent error and help literals")
    ref, = [ref for p, k, a, ref in o.rels(s[2]) if k == 2 and ref[2] == 35]
    options = occurrences(usage)
    require(usage == b"USAGE:" and len(options) == 2, "usage alternatives")
    binding(second, symbol(o, ref), base+len(leading), "flanking clap literals", options)
    fmt, = [ref for p, k, a, ref in o.rels(s[2]) if k == 2 and ref[2] == 26]
    template = o.section(26)[fmt[3]:fmt[3]+fmt[4]]
    where = unique(data, template, ro["address"])
    require(len(template) == 99, "subcommand template")
    binding(second, symbol(o, fmt), where, "unique compiler template")
    evidence["subcommand"] = dict(address=base, leading_sha256=digest(leading), usage_offset=len(leading),
                                  occurrences=options, suffix_sha256=digest(suffix), template=where,
                                  template_sha256=digest(template))
    return bindings, evidence


def generate(base, directory, image):
    require(digest(image) == TARGET, "node #115 target")
    prior = runpy.run_path(str(base / "RE-001-node115-l1map-pairs/rebuild.py"))
    all_frames = {r["start"]: r for r in prior["PREV"]["fde_extents"](image)[1] if r["section"] == ".text"}
    frames = {v: fr for v, fr in all_frames.items() if RANGE[0] <= v < 0x1678000}
    seeds = {r["start"]: r for r in json.loads((HERE / "windows.json").read_bytes())}
    inputs = L["read_inputs"](base, frames, seeds)
    # Restrict the census to this region, including indirect witnesses.
    def body(v):
        require(v not in seeds, "measured entry used as witness")
        return prior["read_va"](image, v, frames[v]["end"]-v)
    definitions, units = objects(prior, directory)
    positions, hits, refs, witnesses = L["local_index"](frames, definitions, inputs, body)
    links = prior["PREV"]["relative_relocations"](image)
    helpers = runpy.run_path(str(base / "RE-002-node115-l1map-queue-cleanups-link/rebuild.py"))
    sections = {s["name"]: s for s in helpers["C"]["sections"](image)}
    got = sections[".got"]
    reverse = defaultdict(list)
    for q, t in links.items():
        if got["address"] <= q < got["address"]+got["size"]:
            reverse[t].append(q)
    roles, proof = predict(prior, directory, seeds, hits, refs, all_frames, image,
                           sections[".rodata"], links, reverse, units)
    used, references, reference_ids = set(), [], {}
    plans = {}
    for v in sorted(seeds):
        (o, s), = hits[v]
        fields = relocations(o, s)
        bindings, evidence = [], []
        for p, k, a, ref in o.rels(s[2]):
            n = symbol(o, ref)
            if (v, n) in roles:
                q, item = roles[v, n]
                evidence.append(item.copy())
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
                  linked_sha256=digest(outputs), bytes=len(outputs), lock_sha256=digest((HERE / "default.lock").read_bytes()),
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  reference_groups=references, witnesses={v: witnesses[v] for v in sorted(used)}, aliases={},
                  literal_evidence=proof)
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

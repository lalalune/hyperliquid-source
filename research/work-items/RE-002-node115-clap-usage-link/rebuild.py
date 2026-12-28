"""Place three clap usage builders with remapped crate source locations."""
import argparse
from collections import defaultdict
import json
import mmap
import os
import subprocess
from pathlib import Path
import runpy
import tempfile


HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / "RE-002-node115-clap-alloc-roles-link"
L = runpy.run_path(str(SOURCE / "rebuild.py"))
TARGET, RANGE, digest, require, symbol, relocations, apply = [L[k] for k in
    ("TARGET", "RANGE", "digest", "require", "symbol", "relocations", "apply")]


WAVE = L["WAVE"]
PREFIX = "/home/ubuntu/hl/code_Mainnet/z_vendor/clap"


def build(base, out):
    project = base / WAVE / "w5_cli_chrono_rayon_rdb"
    manifest = (project / "Cargo.toml").read_text(encoding="utf-8")
    profile = "[profile.release]"
    selected = manifest[:manifest.index("chrono = ")] + manifest[manifest.index(profile):]
    require('clap = { version = "=2.34.0", default-features = false }' in selected, "clap features")
    main = (project / "src/main.rs").read_text(encoding="utf-8").split("fn exercise_chrono_deep()", 1)[0]
    main = main.replace("use std::time::Duration;\n", "") + "fn main(){exercise_clap_nofeat()}\n"
    (out / "src").mkdir(parents=True, exist_ok=True)
    (out / "Cargo.toml").write_text(selected, encoding="utf-8")
    (out / "Cargo.lock").write_bytes((SOURCE / "clap.lock").read_bytes())
    (out / "src/main.rs").write_text(main, encoding="utf-8")
    info = subprocess.check_output(["cargo", "+1.95.0", "metadata", "--offline", "--locked",
                                    "--format-version", "1", "--manifest-path", out / "Cargo.toml"])
    crate, = [Path(pkg["manifest_path"]).parent for pkg in json.loads(info)["packages"]
              if pkg["name"] == "clap" and pkg["version"] == "2.34.0"]
    flags = f"-C save-temps --remap-path-prefix={crate}={PREFIX}"
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release",
                    "--manifest-path", out / "Cargo.toml", "--target-dir", out / "target"],
                   env=dict(os.environ, RUSTFLAGS=flags), check=True)
    return out / "target/release/deps"


def unique(data, payload, base):
    start = data.find(payload)
    require(payload and start >= 0 and data.find(payload, start+1) == -1, "unique source payload")
    return base+start


def data_roles(o, image, sections, links, read):
    ro, dr = sections[".rodata"], sections[".data.rel.ro"]
    literals = image[ro["offset"]:ro["offset"]+ro["size"]]
    strings = (45, 49, 68)
    blob = b"".join(o.section(i) for i in strings)
    base = unique(literals, blob, ro["address"])
    placed, merged = {}, {}
    offset = 0
    for i in strings:
        placed[i] = base+offset
        offset += len(o.section(i))
    fields = tuple(i for i, sec in enumerate(o.secs) if sec["name"].startswith(".data.rel.ro."))
    require(fields == (43, 47, 50, 52, 59, 69, 71), "usage data order")
    block = b"".join(o.section(i) for i in fields)
    normalized = bytearray(image[dr["offset"]:dr["offset"]+dr["size"]])
    for slot in links:
        offset = slot-dr["address"]
        if 0 <= offset <= len(normalized)-8:
            normalized[offset:offset+8] = bytes(8)
    start = unique(normalized, block, dr["address"])
    q, references = start, []
    for i in fields:
        payload = o.section(i)
        placed[i] = q
        for p, k, a, ref in o.rels(i):
            require(k == 1 and q+p in links and payload[p:p+8] == bytes(8),
                    "relative data pointer")
            address = links[q+p]
            references.append(dict(section=i, offset=p, name=symbol(o, ref), destination=address))
            if len(payload) == 24:
                require(p == 0 and ref[2] == 46, "location path")
                n = int.from_bytes(payload[8:16], "little")
                path = o.section(ref[2])[a:a+n+1]
                require(path.endswith(b"\0") and read(image, address, len(path)) == path, "source path")
                if a:
                    require(path == (PREFIX + "/src/app/usage.rs\0").encode(), "vendor path")
        q += len(payload)
    for f in o.syms:
        if f[2] == 46 and f[4] and symbol(o, f).endswith((".8", ".25")):
            data = o.section(f[2])[f[3]:f[3]+f[4]]
            merged[symbol(o, f)] = unique(literals, data, ro["address"])
    return dict(placed=placed, merged=merged, strings_start=base, strings_sha256=digest(blob),
                block_start=start, block_sha256=digest(block), pointers=references)


def adjacent(obj, indices, frames, body, blocked):
    # Each local helper is ambiguous by itself. Require the contiguous
    # compiler order and its 16-byte alignment across the three sections.
    candidates = {}
    for i in indices:
        source = obj.section(i)
        positions = []
        for v, f in frames.items():
            if v in blocked or f["end"]-v != len(source):
                continue
            b = bytearray(body(v))
            for p, k, a, ref in obj.rels(i):
                b[p:p+4] = bytes(4)
            if b == source:
                positions.append(v)
        candidates[i] = sorted(positions)
    runs = []
    for v in candidates[indices[0]]:
        run = {}
        for i in indices:
            if v not in candidates[i]:
                break
            run[i] = v
            v = (frames[v]["end"]+15) & ~15
        if len(run) == len(indices):
            runs.append(run)
    run, = runs
    return dict(candidates=candidates, selected=run)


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
    data = data_roles(obj, image, sections, links, prior["read_va"])
    chain = adjacent(obj, (34, 38, 40), frames, body, seeds)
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
                evidence.append(dict(method="usage data block", section=ref[2]))
            elif k == 2 and n in data["merged"]:
                q = data["merged"][n]
                evidence.append(dict(method="merged format string"))
            elif k == 4 and ref[2] in chain["selected"]:
                q = chain["selected"][ref[2]]
                evidence.append(dict(method="adjacent helpers", section=ref[2]))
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
                  local_data=data, local_helpers=chain)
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

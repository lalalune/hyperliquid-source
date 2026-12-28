"""Replay direct Rust alloc placements in the node #115 clap 2.34.0 region."""
import argparse
from collections import defaultdict
import hashlib
import json
import mmap
import os
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

import capstone as cs

HERE = Path(__file__).resolve().parent
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WAVE = "RE-002-node115-rust-vendor-wave5-census"
RANGE = 0x162c800, 0x1676000


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, label):
    if not ok:
        raise ValueError(label)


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
    (out / "Cargo.lock").write_bytes((HERE / "clap.lock").read_bytes())
    (out / "src/main.rs").write_text(main, encoding="utf-8")
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release",
                    "--manifest-path", out / "Cargo.toml", "--target-dir", out / "target"],
                   env=dict(os.environ, RUSTFLAGS="-C save-temps"), check=True)
    return out / "target/release/deps"


def symbol(o, ref):
    if ref[0]:
        return ref[0]
    n = o.secs[ref[2]]["name"]
    return (n.removeprefix(".text.").removeprefix("unlikely.").removeprefix("cold.")
             .removeprefix(".data.rel.ro.").removeprefix(".rodata.").removeprefix(".L"))


def relocations(o, s):
    return [(p, k, a, symbol(o, ref)) for p, k, a, ref in o.rels(s[2])]


def apply(v, raw, fields, bindings):
    out = bytearray(raw)
    for (p, k, a, name), q in zip(fields, bindings, strict=True):
        require(k in (2, 4, 9) and raw[p:p+4] == bytes(4), "nonzero relocation")
        struct.pack_into("<i", out, p, q+a-v-p)
    return bytes(out)


def objects_by_name(prior, directory):
    definitions, data = defaultdict(list), defaultdict(list)
    paths = sorted(directory.glob("w5_cli*.clap-*.rcgu.o"))
    require(len(paths) == 16, "clap codegen units")
    for path in paths:
        o = prior["NAME"]["Object"](path.read_bytes())
        for s in o.syms:
            if not s[2] or s[3] or s[2] >= len(o.secs):
                continue
            n = symbol(o, s)
            if s[1] == 2 and s[4] >= 2 and s[4] == o.secs[s[2]]["size"]:
                definitions[n].append((o, s))
            elif n.startswith("anon."):
                data[n].append((o, s[2]))
    return definitions, data


def local_index(frames, definitions, inputs, body):
    # The measured ranges supply only the archived, unrelocated compiler
    # sections. No target bytes from them participate in the witness census.
    roots = defaultdict(list)
    for v, frame in frames.items():
        roots[frame["end"]-v].append(v)
    positions, hits = defaultdict(set), defaultdict(list)
    for label, group in definitions.items():
        for o, s in group:
            raw = o.symbol_bytes(s)
            fs = relocations(o, s)
            if any(k not in (2, 4, 9) for _, k, _, _ in fs):
                continue
            for v in roots[len(raw)]:
                if v in inputs:
                    b = inputs[v]
                else:
                    b = bytearray(body(v))
                    for p, k, a, name in fs:
                        b[p:p+4] = bytes(4)
                if b == raw:
                    positions[label].add(v)
                    hits[v].append((o, s))
    refs = defaultdict(lambda: defaultdict(list))
    witnesses = {}
    for v, candidates in sorted(hits.items()):
        if v in inputs or len(candidates) != 1:
            continue
        (o, s), = candidates
        name, fields = symbol(o, s), relocations(o, s)
        if len(positions[name]) != 1 or len(definitions[name]) != 1 or s[4]-4*len(fields) < 16:
            continue
        b = body(v)
        targets = [v+p-a+struct.unpack_from("<i", b, p)[0] for p, k, a, n in fields]
        require(apply(v, o.symbol_bytes(s), fields, targets) == b, "disjoint source witness")
        witnesses[v] = dict(symbol=name, length=s[4], sha256=digest(b))
        for (p, k, a, n), q in zip(fields, targets):
            refs[k, n][q].append((v, p))
    return positions, hits, refs, witnesses


def read_inputs(base, frames, seeds):
    inputs = {}
    for v, r in seeds.items():
        src = r["source"]
        file = base / Path(src["path"]).relative_to("research/work-items")
        with file.open("rb") as fh:
            fh.seek(src["offset"])
            inputs[v] = fh.read(r["length"])
        require(digest(inputs[v]) == src["body_sha256"] and
                frames[v]["end"] == v+len(inputs[v]), "historical body and FDE")
    return inputs

def local_data(n, data, refs, image, links, read):
    # Two neighboring Location references in the compact node.rs
    # cluster and one before the clone assertion.
    compact, = {key[1].split(".llvm")[0] for key in refs
                if key[0] == 2 and "95ab298c8e.4" in key[1]}
    def referenced(suffix):
        q, = {q for (k, name), choices in refs.items() if k == 2 and
              name.split(".llvm")[0].endswith(suffix) for q in choices}
        return q
    if n.split(".llvm")[0].endswith("95ab298c8e.6"):
        q = referenced(compact)+24
        require(q+24 == referenced("95ab298c8e.8"), "bounded node.rs location")
    elif n.split(".llvm")[0].endswith("8c924aff4.88"):
        q = referenced("95ab298c8e.2")-24
    elif n.split(".llvm")[0].endswith("dfcb65557.28"):
        q = referenced("dfcb65557.29")-24
    else:
        raise ValueError("unplaced data " + n)
    members = set(data[n])
    (o, i), = members
    payload = o.section(i)
    (p, k, a, ref), = o.rels(i)
    path = o.section(ref[2])[ref[3]:ref[3]+ref[4]]
    require((p, k, a) == (0, 1, 0) and len(payload) == 24 and
            read(image, q+8, 16) == payload[8:] and
            len(path) == int.from_bytes(payload[8:16], "little")+1 and path.endswith(b"\0") and
            read(image, links[q], len(path)) == path, "location payload and path")
    return q


def generate(base, directory, image):
    require(digest(image) == TARGET, "node #115 target")
    prior = runpy.run_path(str(base / "RE-001-node115-l1map-pairs/rebuild.py"))
    frames = {r["start"]: r for r in prior["PREV"]["fde_extents"](image)[1]
              if r["section"] == ".text" and RANGE[0] <= r["start"] < RANGE[1]}
    seeds = {r["start"]: r for r in json.loads((HERE / "windows.json").read_bytes())}
    inputs = read_inputs(base, frames, seeds)
    # Restrict the census to this region, including indirect witnesses.
    def body(v):
        require(v not in seeds, "measured entry used as witness")
        return prior["read_va"](image, v, frames[v]["end"]-v)
    definitions, data = objects_by_name(prior, directory)
    positions, hits, refs, witnesses = local_index(frames, definitions, inputs, body)
    links = prior["PREV"]["relative_relocations"](image)
    aliases = {}
    # Each of the two duplicate or_insert sections shares a caller
    # with a 206-byte operation that directly drops its element.
    roots = {0x166daf0: 0x1645a00, 0x166dc60: 0x1641950}

    def direct(t):
        code = body(t)
        md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        md.detail = True
        instructions = list(md.disasm(code, t))
        require(instructions[-1].address+instructions[-1].size == t+len(code),
                "witness disassembly")
        return {op.operands[0].imm for op in instructions if op.mnemonic == "call"
                and op.operands[0].type == cs.x86.X86_OP_IMM and op.operands[0].imm in frames}

    for v, parent in roots.items():
        calls = direct(parent)
        require(v in calls, "or_insert call")
        sibling, = [t for t in calls if frames[t]["end"]-t == 206]
        targets = direct(sibling)
        choices = []
        for o, s in hits[v]:
            drops = {n for _, k, _, n in relocations(o, s) if k == 4 and "4drop17h" in n}
            drop, = drops
            if positions[drop] & targets:
                choices.append((o, s))
        selected, = choices
        aliases[v] = dict(parent=parent, parent_sha256=digest(body(parent)), sibling=sibling,
                          sibling_sha256=digest(body(sibling)), targets=sorted(targets),
                          candidates=[symbol(o, s) for o, s in hits[v]])
        hits[v] = [selected]

    used, references, reference_ids = set(), [], {}
    plans = {}
    for v in sorted(seeds):
        choices = hits[v]
        require(choices, f"unmatched compiler section {v:x}")
        if len(choices) > 1:
            require(len({tuple(relocations(o, s)) for o, s in choices}) == 1,
                    "ambiguous source aliases")
            names = sorted(symbol(o, s) for o, s in choices)
            slots = [next(iter(refs[9, n])) for n in names]
            require(all(links[q] == v and len(refs[9, n]) == 1 for q, n in zip(slots, names)),
                    "alias GOT agreement")
            aliases[v] = dict(candidates=names, slots=slots)
        o, s = choices[0]
        fields = relocations(o, s)
        bindings, evidence = [], []
        for p, k, a, n in fields:
            if k in (2, 4) and len(definitions[n]) == 1 and len(positions[n]) == 1:
                q, = positions[n]
                method = "compiler section"
                evidence.append(dict(method=method, length=frames[q]["end"]-q))
            elif k == 2 and not refs[k, n]:
                q = local_data(n, data, refs, image, links, prior["read_va"])
                evidence.append(dict(method="neighbor location", path=links[q]))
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
                  linked_sha256=digest(outputs), bytes=len(outputs), lock_sha256=digest((HERE / "clap.lock").read_bytes()),
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  reference_groups=references, witnesses={v: witnesses[v] for v in sorted(used)}, aliases=aliases)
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

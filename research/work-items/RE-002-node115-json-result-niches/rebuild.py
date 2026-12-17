"""Unmodified Rust output for node #115 Result<T, serde_json::Error> drop glue."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
OLD = "RE-002-i3929-harness-same-extent-census"
ABI = "RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs"
SOURCE = ("Cargo.lock", "Cargo.toml", "jem/Cargo.toml", "src/main.rs")
RELEASE = "1.95.0"


def digest(raw):
    return sha256(raw).hexdigest()


def require(ok, what):
    if not ok:
        raise ValueError(what)


def pinned(path, expected):
    data = path.read_bytes()
    require(digest(data) == expected, str(path))
    return data


def build(base, out):
    root = base.parents[1]
    dest = out / "src" / HERE.name
    for name in SOURCE:
        (dest / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(HERE / name, dest / name)
    (out/"src"/ABI).parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(base/ABI, out/"src"/ABI)
    vendor = root / "src/node-runtime/vendor"
    cargo = ["cargo", "+"+RELEASE, "--config", 'source.crates-io.replace-with="vendored"',
             "--config", f'source.vendored.directory="{vendor}"']
    args = ["--target", "x86_64-unknown-linux-gnu", "--offline", "--locked", "--manifest-path", dest/"Cargo.toml"]
    env = dict(os.environ, CARGO_BUILD_JOBS="2", CARGO_HOME=str(out/"empty"),
               CARGO_TARGET_DIR=str(out/"target"))
    env.pop("RUSTFLAGS", None)
    subprocess.run(cargo+["test"]+args, env=env, check=True)
    env["RUSTFLAGS"] = f"-C save-temps --remap-path-prefix={root}=/src"
    subprocess.run(cargo+["build", "--release"]+args, env=env, check=True)
    return out / "target/x86_64-unknown-linux-gnu/release/deps"


def compiler(base, directory):
    prior = runpy.run_path(str(base/"RE-001-node115-lock-name/rebuild.py"))
    found = {}
    for path in sorted(directory.glob("json_drop_abi-*json_drop_abi*rcgu.o")):
        obj = prior["Object"](path.read_bytes())
        for fn in obj.syms:
            name, typ, sec, off, size = fn
            if not (typ == 2 and sec and "drop_in_place$LT$core..result..Result$LT$json_drop_abi.." in name):
                continue
            require(name.startswith("_ZN4core3ptr") and "$C$serde_json..error..Error$GT$$GT$" in name,
                    "unexpected Result type")
            case = name.split("json_drop_abi..")[1].split("$C$")[0]
            raw = obj.symbol_bytes(fn)
            require(off == 0 and size == 93 and raw == obj.section(sec), "full compiler section")
            rels = sorted(obj.rels(sec))
            fields = [dict(offset=p, width=4, kind=k, addend=a) for p,k,a,s in rels]
            require(len(rels) == 5 and all(a == -4 and raw[p:p+4] == bytes(4) for p,k,a,s in rels),
                    "raw relocation placeholders")
            names = [prior["name"](obj,s) for p,k,a,s in rels]
            require("drop_in_place$LT$json_drop_abi.."+case+"$GT$" in names[2] and
                    "drop_in_place$LT$serde_json..error..ErrorCode" in names[0] and
                    names[1] == names[3] == "_rjem_je_sdallocx" and names[4] == "_Unwind_Resume",
                    "out-of-line drops and allocation ABI")
            require(case not in found, "duplicate layout")
            found[case] = (raw, dict(case=case, symbol=name, sha256=digest(raw), relocations=fields,
                                     reference_names=names))
            print(case, digest(path.read_bytes()), path.name)
    require(set(found) == {"A","B","C"}, "all layouts")
    code = bytearray()
    for case in sorted(found):
        raw, rec = found[case]
        rec["source_offset"] = len(code)
        code.extend(raw)
    return found, bytes(code)


def generate(base, objects, registry):
    root = base.parents[1]
    sys.path.insert(0, str(root/"tools"))
    from byte_progress import compare, load_registry
    from elf_index import sections
    from fde_extents import fde_extents

    image = pinned(root/"artifacts/node/115/hl-node", TARGET)
    pinned(base/ABI, "bb2477df70b87ab336ac26e8416d008cb3d0016eaf70ae9acbff40dc80a72789")
    pinned(root/"src/node-runtime/vendor/serde_json-1.0.154/src/error.rs",
           "a13add05a63adf53d89e37effa03221d897a60486cfe360a5a958c0dd2a7e90d")
    doc = json.loads(pinned(base/OLD/"census.json",
                    "a0f9ec4bf74ba8482d995cf1cd2d9c840e880ed7c52bfc872291e463311321cf"))
    old = pinned(base/OLD/"bodies.bin",
                 "01766d1b81aa41e9eef0f90ca444834740834f6f6b18c74a5d14c208c6b86ae3")
    require(doc["target_sha256"] == TARGET and doc["bodies_sha256"] == digest(old), "earlier archive")
    templates, source = compiler(base, objects)
    path = (registry or root/"research/byte-windows.json").resolve()
    live = {w["start"]:w for w in load_registry(path.parents[1], path)["windows"] if w["target"] == "node115"}
    parts = {s["name"]:s for s in sections(image)}
    frames = {f["start"]:f["end"] for f in fde_extents(image)[1] if f["section"] == ".text"}

    def read(name, v, n):
        sec = parts[name]
        i = v-sec["address"]
        require(0 <= i <= sec["size"]-n, "outside "+name)
        p = sec["offset"]+i
        return image[p:p+n]

    def offsets(target, v, fields):
        return [v+f["offset"]-f["addend"]+struct.unpack_from("<i",target,f["offset"])[0] for f in fields]

    rows = []
    for i, previous in enumerate(doc["records"]):
        if previous["bytes"] != 93 or "serde_json..value..Value$C$serde_json..error..Error" not in previous["source_symbol"]:
            continue
        v = previous["start"]
        n = previous["end"]-v
        w = live[v]
        require(frames[v] == v+n and n == 93 and w["dependency"] == "rust-core" and
                all(w[k] == previous[k] for k in ("id","start","end","target","component",
                                                  "dependency","target_body_sha256")), "active FDE")
        target = read(".text", v, n)
        require(digest(target) == previous["target_body_sha256"], "target digest")
        p = previous["source_offset"]
        rejected = old[p:p+n]
        require(digest(rejected) == previous["source_body_sha256"], "old compiler bytes")
        earlier = compare(rejected, target, previous["relocations"])
        require(not earlier["relocation_qualified"] and earlier["non_relocation_difference_offsets"] == [6]
                and all(earlier[k] == previous[k] for k in ("raw_equal_bytes","equal_non_relocation_bytes",
                                                             "relocation_qualified")), "old negative")

        # Score every candidate on unmodified compiler bytes and its own ELF relocations.
        trials = {k:compare(b,target,r["relocations"]) for k,(b,r) in sorted(templates.items())}
        case, = [k for k, trial in trials.items() if trial["relocation_qualified"]]
        raw, rec = templates[case]
        fields = rec["relocations"]
        require(fields == previous["relocations"] and not trials[case]["raw_equal"], "operand boundary")
        literal = sorted(set(range(n))-{j for f in fields for j in range(f["offset"],f["offset"]+4)})
        for j in literal:
            bad = bytearray(raw)
            bad[j] ^= 1
            require(not compare(bad, target, fields)["relocation_qualified"], "compiler corruption")
        for shift in (-1,1):
            require(not compare(raw, read(".text",v+shift,n), fields)["relocation_qualified"], "shifted start")
        for j in range(len(fields)):
            require(not compare(raw,target,fields[:j]+fields[j+1:])["relocation_qualified"], "missing field")

        # Read target operands only for corroboration. Never write them into compiler output.
        code, alloc, payload, cleanup, unwind = offsets(target,v,fields)
        require(code == 0x1daeb80 and frames[code]-code == 242 and alloc == cleanup == 0x64df4a0
                and unwind == 0x63f0a50, "observed cleanup paths")
        read(".got", alloc, 8)
        read(".plt", unwind, 16)
        require((v,case,payload,frames[payload]-payload) in
                ((0x1d9a920, "B", 0x1db36f0, 789), (0x1d9b0d0, "C", 0x1db40e0, 82)), "payload")
        matches = [t for t,u in frames.items() if u-t == n
                   and compare(raw,read(".text",t,n),fields)["relocation_qualified"]]
        require(matches == [v], "unique same-extent match")
        rows.append(dict(id=w["id"], start=v, end=v+n, dependency="rust-core",
                         target_body_sha256=digest(target), source_offset=rec["source_offset"],
                         source_body_sha256=digest(raw), source_symbol=rec["symbol"], relocations=fields,
                         previous_index=i, previous_sha256=digest(rejected), previous_comparison=earlier,
                         trials=trials, case=case, comparison=trials[case], corrupted=len(literal),
                         same_extent_matches=matches,
                         observed=dict(payload=payload, error_code=code, deallocate_slot=alloc,
                                       unwind=unwind, payload_extent=frames[payload]-payload)))
    require(len(rows) == 2 and {r["case"] for r in rows} == {"B","C"}, "complete former cohort")
    totals = {k:sum(r[key]["raw_equal_bytes"] for r in rows)
              for k,key in (("before","previous_comparison"),("after","comparison"))}
    totals.update(bytes=sum(r["end"]-r["start"] for r in rows),
                  literal=sum(r["corrupted"] for r in rows),
                  raw_exact=sum(r["comparison"]["raw_equal"] for r in rows))
    result = dict(target_sha256=TARGET, source_sha256=digest(source), totals=totals,
                  templates=[templates[k][1] for k in sorted(templates)], records=rows)
    print("node #115", TARGET)
    print(len(rows),"qualified FDEs",totals)
    return {"bodies.bin":source, "comparison.json":(json.dumps(result,separators=(",",":"))+"\n").encode()}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    pick = cli.add_mutually_exclusive_group(required=True)
    pick.add_argument("--objects",type=Path)
    pick.add_argument("--build-dir",type=Path)
    cli.add_argument("--evidence-root",type=Path,default=HERE.parent)
    cli.add_argument("--registry",type=Path)
    cli.add_argument("--output-dir",type=Path)
    args = cli.parse_args()
    base = args.evidence_root.resolve()
    objects = args.objects or build(base,args.build_dir.resolve())
    for name,raw in generate(base,objects,args.registry).items():
        if args.output_dir:
            args.output_dir.mkdir(parents=True,exist_ok=True)
            (args.output_dir/name).write_bytes(raw)
        else:
            require((HERE/name).read_bytes() == raw, "replay "+name)
        print(digest(raw),name)


if __name__ == "__main__":
    main()

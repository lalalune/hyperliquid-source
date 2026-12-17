"""Unmodified Rust output for node #115 Result<T, decode::Error> drop glue."""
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
OLD = "RE-002-i3929-harness-same-extent-wave2"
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
    args = ["--offline", "--locked", "--manifest-path", dest/"Cargo.toml"]
    env = dict(os.environ, CARGO_BUILD_JOBS="2", CARGO_HOME=str(out/"empty"),
               CARGO_TARGET_DIR=str(out/"target"))
    env.pop("RUSTFLAGS", None)
    subprocess.run(cargo+["test"]+args, env=env, check=True)
    env["RUSTFLAGS"] = f"-C save-temps --remap-path-prefix={root}=/src"
    subprocess.run(cargo+["build", "--release"]+args, env=env, check=True)
    return out / "target/release/deps"


def compiler(base, directory):
    prior = runpy.run_path(str(base/"RE-001-node115-lock-name/rebuild.py"))
    found = {}
    for path in sorted(directory.glob("result_drop_abi-*result_drop_abi*rcgu.o")):
        obj = prior["Object"](path.read_bytes())
        for fn in obj.syms:
            name, typ, sec, off, size = fn
            if not (typ == 2 and sec and "drop_in_place$LT$core..result..Result$LT$result_drop_abi.." in name):
                continue
            require(name.startswith("_ZN4core3ptr") and "$C$rmp_serde..decode..Error$GT$$GT$" in name,
                    "unexpected Result type")
            case = name.split("result_drop_abi..")[1].split("$C$")[0]
            raw = obj.symbol_bytes(fn)
            require(off == 0 and size == 76 and raw == obj.section(sec), "full compiler section")
            rels = sorted(obj.rels(sec))
            fields = [dict(offset=p, width=4, kind=k, addend=a) for p,k,a,s in rels]
            require(len(rels) == 4 and all(a == -4 and raw[p:p+4] == bytes(4) for p,k,a,s in rels),
                    "raw relocation placeholders")
            names = [prior["name"](obj,s) for p,k,a,s in rels]
            require("drop_in_place$LT$result_drop_abi.."+case+"$GT$" in names[0] and
                    "drop_in_place$LT$std..io..error..Error" in names[2] and
                    names[3] == "_rjem_je_sdallocx", "out-of-line drops and allocation ABI")
            table = rels[1][3][2]
            entries = sorted(obj.rels(table))
            require(obj.section(table) == bytes(28) and len(entries) == 7 and
                    all(p == 4*i and k == 2 and s[2] == sec for i,(p,k,a,s) in enumerate(entries)),
                    "complete compiler switch table")
            branches = [s[3]+a-p for p,k,a,s in entries]
            require(case not in found and all(0 <= x < size for x in branches), "branch targets")
            found[case] = (raw, dict(case=case, symbol=name, sha256=digest(raw), relocations=fields,
                                     reference_names=names, switch_offsets=branches))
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
    pinned(root/"src/node-runtime/vendor/rmp-serde-1.3.0/src/decode.rs",
           "e09eff4487825feacd3668b227d62ad21bf9047de6d2522b24e404bcc2cd6e68")
    doc = json.loads(pinned(base/OLD/"census.json",
                    "41c6b3bb0ec561d5d4c9395350420bf18436a03c4da2e3fe5e96cbeee33c64c2"))
    old = pinned(base/OLD/"bodies.bin",
                 "b7016cd659bbbb8b289cef467e3db9b6a5942a1a4f49049626ec9adb711eb0f0")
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
        if previous["bytes"] != 76 or "serde_json..value..Value$C$rmp_serde..decode..Error" not in previous["source_symbol"]:
            continue
        v = previous["start"]
        n = previous["end"]-v
        w = live[v]
        require(frames[v] == v+n and n == 76 and w["dependency"] == "rust-core" and
                all(w[k] == previous[k] for k in ("id","start","end","target","component",
                                                  "dependency","target_body_sha256")), "active FDE")
        target = read(".text", v, n)
        require(digest(target) == previous["target_body_sha256"], "target digest")
        p = previous["source_offset"]
        rejected = old[p:p+n]
        require(digest(rejected) == previous["source_body_sha256"], "old compiler bytes")
        earlier = compare(rejected, target, previous["relocations"])
        require(not earlier["relocation_qualified"] and earlier["non_relocation_difference_offsets"] == [2,46,47]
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
        payload, table, io, alloc = offsets(target,v,fields)
        require(payload in frames and io in frames and v not in (payload,io), "outside calls")
        read(".got", alloc, 8)
        observed = [table+x-v for x in struct.unpack("<7i", read(".rodata", table, 28))]
        require(observed == rec["switch_offsets"], "switch semantics")
        rows.append(dict(id=w["id"], start=v, end=v+n, dependency="rust-core",
                         target_body_sha256=digest(target), source_offset=rec["source_offset"],
                         source_body_sha256=digest(raw), source_symbol=rec["symbol"], relocations=fields,
                         previous_index=i, previous_sha256=digest(rejected), previous_comparison=earlier,
                         trials=trials, case=case, comparison=trials[case], corrupted=len(literal),
                         observed=dict(payload_drop=payload, switch=table, io_drop=io,
                                       deallocate_slot=alloc, switch_offsets=observed)))
    require(len(rows) == 28 and len({r["id"] for r in rows}) == len(rows), "complete former cohort")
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

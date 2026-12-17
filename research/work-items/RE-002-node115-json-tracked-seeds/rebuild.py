"""Unmodified Rust output for node #115 serde_json tracked map and sequence seeds."""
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
    cargo = ["cargo", "+"+RELEASE]
    args = ["--target", "x86_64-unknown-linux-gnu", "--offline", "--locked", "--manifest-path", dest/"Cargo.toml"]
    env = dict(os.environ, CARGO_BUILD_JOBS="2",
               CARGO_TARGET_DIR=str(out/"target"))
    env.pop("RUSTFLAGS", None)
    subprocess.run(cargo+["test"]+args, env=env, check=True)
    env["RUSTFLAGS"] = "-C save-temps"
    subprocess.run(cargo+["build", "--release"]+args, env=env, check=True)
    return out / "target/x86_64-unknown-linux-gnu/release/deps"


def compiler(base, directory):
    prior = runpy.run_path(str(base/"RE-001-node115-lock-name/rebuild.py"))
    found = {}
    for path in sorted(directory.glob("json_seed_abi-*json_seed_abi*rcgu.o")):
        obj = prior["Object"](path.read_bytes())
        for fn in obj.syms:
            name, typ, sec, off, size = fn
            if not (typ == 2 and sec and "serde_json..de.." in name):
                continue
            if "MapAccess$GT$15next_value_seed17h" in name:
                role, length, tag_position, count = "map", 243, 113, 8
            elif "SeqAccess$GT$17next_element_seed17h" in name:
                role, length, tag_position, count = "seq", 184, 43, 5
            else:
                continue
            raw = obj.symbol_bytes(fn)
            require(off == 0 and size == length and raw == obj.section(sec), "full compiler section")
            rels = sorted(obj.rels(sec))
            fields = [dict(offset=p, width=4, kind=k, addend=a) for p,k,a,s in rels]
            require(len(rels) == count and all(a == -4 and raw[p:p+4] == bytes(4) for p,k,a,s in rels),
                    "raw relocation placeholders")
            names = [prior["name"](obj,s) for p,k,a,s in rels]
            seed = 2 if role == "map" else 1
            require("serde_path_to_error..de..TrackedSeed" in names[seed] and
                    "serde_core..de..DeserializeSeed$GT$11deserialize" in names[seed] and
                    "drop_in_place$LT$serde_path_to_error..Chain" in names[-2] and
                    names[-1] == "_Unwind_Resume", "tracked seed and cleanup")
            if role == "map":
                require("peek_error" in names[0] and names[0] == names[3] and
                        names[1] == "_rjem_je_sdallocx" and "panic_const_add_overflow" in names[5],
                        "map helper roles")
            else:
                require("has_next_element" in names[0] and names[2] == "_rjem_je_sdallocx",
                        "sequence helper roles")
            case = role + str(raw[tag_position])
            require(case not in found, "duplicate layout")
            found[case] = (raw, dict(case=case, symbol=name, sha256=digest(raw), relocations=fields,
                                     reference_names=names))
            print(case, digest(path.read_bytes()), path.name)
    require(set(found) == {"map1","map6","map22","seq7","seq23"}, "all layouts")
    for m, s in (("map6","seq7"), ("map22","seq23")):
        require(found[m][1]["reference_names"][2] == found[s][1]["reference_names"][1],
                "paired seed symbol")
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
    pinned(root/"src/node-runtime/vendor/serde_json-1.0.154/src/de.rs",
           "cb55666913c47d86130e7bd48a9c35081ea9a4bb0e2c45ab6429912d905629c5")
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
        if not previous["source_symbol"].endswith(("17h91a45a1598085429E", "17h4b72f693a4e776d4E")):
            continue
        v = previous["start"]
        n = previous["end"]-v
        w = live[v]
        require(frames[v] == v+n and n in (243,184) and w["dependency"] == "vendored-crates" and
                all(w[k] == previous[k] for k in ("id","start","end","target","component",
                                                  "dependency","target_body_sha256")), "active FDE")
        target = read(".text", v, n)
        require(digest(target) == previous["target_body_sha256"], "target digest")
        p = previous["source_offset"]
        rejected = old[p:p+n]
        require(digest(rejected) == previous["source_body_sha256"], "old compiler bytes")
        earlier = compare(rejected, target, previous["relocations"])
        require(not earlier["relocation_qualified"] and earlier["non_relocation_difference_offsets"] == ([113] if n == 243 else [43,79,93,98])
                and all(earlier[k] == previous[k] for k in ("raw_equal_bytes","equal_non_relocation_bytes",
                                                             "relocation_qualified")), "old negative")

        # Score every candidate on unmodified compiler bytes and its own ELF relocations.
        trials = {k:compare(b,target,r["relocations"]) for k,(b,r) in sorted(templates.items()) if len(b) == n}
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
        observed = offsets(target,v,fields)
        if n == 243:
            seed, alloc = observed[2], observed[1]
            require(observed == [0x1d75490,0x64df4a0,seed,0x1d75490,0x64229e8,0x64df520,
                                 0x1dae190,0x63f0a50], "map helpers")
            read(".data.rel.ro", observed[4], 24)
            read(".got", observed[5], 8)
        else:
            seed, alloc = observed[1], observed[2]
            require(observed == [0x1dbe830,seed,0x64df4a0,0x1dae190,0x63f0a50], "sequence helpers")
        require(all(p in frames for p in (observed[0], seed, observed[-2])), "helper boundaries")
        read(".got", alloc, 8)
        read(".plt", observed[-1], 16)
        require((v,case,seed) in ((0x1dbc410,"map1",0x26fc780), (0x1dbdb50,"map22",0x26fc5c0),
                                  (0x1de45a0,"seq23",0x26fc5c0)), "map and sequence seeds")
        matches = [t for t,u in frames.items() if u-t == n
                   and compare(raw,read(".text",t,n),fields)["relocation_qualified"]]
        require(matches == [v], "unique same-extent match")
        rows.append(dict(id=w["id"], start=v, end=v+n, dependency="vendored-crates",
                         target_body_sha256=digest(target), source_offset=rec["source_offset"],
                         source_body_sha256=digest(raw), source_symbol=rec["symbol"], relocations=fields,
                         previous_index=i, previous_sha256=digest(rejected), previous_comparison=earlier,
                         trials=trials, case=case, comparison=trials[case], corrupted=len(literal),
                         same_extent_matches=matches,
                         observed=dict(seed=seed, reference_targets=observed)))
    require(len(rows) == 3 and {r["case"] for r in rows} == {"map1","map22","seq23"}, "cohort")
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

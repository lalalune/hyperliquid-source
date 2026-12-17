"""Unmodified Rust output for node #115 Serde pair collectors."""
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
OLD = "RE-002-i3929-harness-same-extent-wave3"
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
    for path in sorted(directory.glob("pair_sequence_abi-*pair_sequence_abi*rcgu.o")):
        obj = prior["Object"](path.read_bytes())
        for fn in obj.syms:
            name, typ, sec, off, size = fn
            if not (typ == 2 and sec and size in (1835,1851) and
                    name.startswith("_ZN10serde_core3ser10Serializer11collect_seq")):
                continue
            raw = obj.symbol_bytes(fn)
            require(off == 0 and size == len(raw) and raw == obj.section(sec), "complete compiler section")
            rels = sorted(obj.rels(sec))
            fields = [dict(offset=p, width=4, kind=k, addend=a) for p,k,a,s in rels]
            require(len(rels) == 24 and all(raw[p:p+4] == bytes(4) for p,k,a,s in rels),
                    "raw relocation placeholders")
            names = [prior["name"](obj,s) for p,k,a,s in rels]
            require("9next_tree" in names[1] and "9serialize" in names[4] and
                    ("9serialize" in names[6] or "11write_group" in names[6]),
                    "pair operations")
            require(name not in found, "duplicate symbol")
            found[name] = (raw,dict(symbol=name, sha256=digest(raw), length=size,
                        relocations=fields, reference_names=names))
        if any(rec["symbol"] in {f[0] for f in obj.syms} for raw,rec in found.values()):
            print(digest(path.read_bytes()), path.name)
    require(len(found) == 10, "control and candidate monomorphs")
    code = bytearray()
    for name in sorted(found):
        raw, rec = found[name]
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
    pinned(root/"src/node-runtime/vendor/serde_json-1.0.154/src/ser.rs",
           "f2b8cc0b97e30c49dbc58698fa22c14a7d56ea616cdb57b067835a59af49a75f")
    pinned(root/"src/node-runtime/vendor/serde_core-1.0.229/src/ser/mod.rs",
           "ec097d92c8545356961e977a4c9650361cadd1d3a243d805ae7b0e0e589ae803")
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    doc = json.loads(pinned(base/OLD/"census.json",
                    "9fd00a10d71ca2d9bfe4a0589d8fe7b19645be98e2ba803675f660a895699ae8"))
    old = pinned(base/OLD/"bodies.bin",
                 "49bde577b926c9d01e93618c215151f39ba18bcd38e27ac061eb4397ed72f2ed")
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
        if previous["bytes"] not in (1835,1851) or "Serializer11collect_seq" not in previous["source_symbol"]:
            continue
        v = previous["start"]
        n = previous["end"]-v
        w = live[v]
        require(frames[v] == v+n and n in (1835,1851) and w["dependency"] == "vendored-crates" and
                all(w[k] == previous[k] for k in ("id","start","end","target","component",
                                                  "dependency","target_body_sha256")), "active FDE")
        target = read(".text", v, n)
        require(digest(target) == previous["target_body_sha256"], "target digest")
        p = previous["source_offset"]
        rejected = old[p:p+n]
        require(digest(rejected) == previous["source_body_sha256"], "old compiler bytes")
        earlier = compare(rejected, target, previous["relocations"])
        require(not earlier["relocation_qualified"] and
                all(earlier[k] == previous[k] for k in ("raw_equal_bytes","equal_non_relocation_bytes",
                                                         "relocation_qualified")), "old negative")
        # Check every same-length symbol. Retain both matching symbols for
        # the short bodies, whose raw sections are identical but RELAs differ.
        trials = {k:compare(b,target,r["relocations"]) for k,(b,r) in sorted(templates.items()) if len(b) == n}
        matches = [k for k, trial in trials.items() if trial["relocation_qualified"]]
        require(len(matches) == (2 if n == 1835 else 1), "compiler shape count")
        require(len({templates[k][0] for k in matches}) == 1, "ambiguous bytes")
        require(all(templates[k][1]["relocations"] == previous["relocations"] for k in matches),
                "relocation layouts")

        # Describe observed callees separately from byte comparison. These
        # observations select a representative label only. No binding is resolved.
        dest = offsets(target,v,previous["relocations"])
        tree, key, value = (dest[j] for j in (1,4,6))
        require(all(t in frames and not v <= t < v+n for t in (tree,key,value)), "outside FDEs")
        def shape(t):
            data = read(".text",t,frames[t]-t)
            insns = list(md.disasm_lite(data,t))
            stores = [[p-t,int(s[-4:],16)] for p,sz,m,s in insns if m == "mov" and
                      s.startswith("byte ptr [") and s.endswith((", 0x7b",", 0x5b"))]
            return dict(start=t, length=len(data), digest=digest(data), stores=stores,
                        early_dispatch=any(p-t < 24 and m == "jmp" and s == "rax" for p,sz,m,s in insns))
        key_shape, value_shape = shape(key), shape(value)
        if n == 1835:
            require(any(x == 91 for _,x in value_shape["stores"]), "nested array")
            tag = key_shape["early_dispatch"]
            require(tag != any(x == 123 for _,x in key_shape["stores"]), "key dispatch or object")
            symbol, = [k for k in matches if ("..Tag$" in templates[k][1]["reference_names"][4]) == tag]
            require(all("11write_group" in templates[k][1]["reference_names"][6] for k in matches),
                    "serializer-first adapter")
            require(len({templates[k][1]["reference_names"][4] for k in matches}) == 2,
                    "different key functions")
        else:
            require(all(any(x == 123 for _,x in shape["stores"]) for shape in (key_shape,value_shape)),
                    "pair of objects")
            symbol, = matches
        raw, rec = templates[symbol]
        fields = rec["relocations"]
        require(not trials[symbol]["raw_equal"], "unresolved references")
        literal = sorted(set(range(n))-{j for f in fields for j in range(f["offset"],f["offset"]+4)})
        for j in literal:
            bad = bytearray(raw)
            bad[j] ^= 1
            require(not compare(bad, target, fields)["relocation_qualified"], "compiler corruption")
        for shift in (-1,1):
            require(not compare(raw, read(".text",v+shift,n), fields)["relocation_qualified"], "shifted start")
        for j in range(len(fields)):
            require(not compare(raw,target,fields[:j]+fields[j+1:])["relocation_qualified"], "missing field")

        rows.append(dict(id=w["id"], start=v, end=v+n, dependency="vendored-crates",
                         target_body_sha256=digest(target), source_offset=rec["source_offset"],
                         source_body_sha256=digest(raw), source_symbol=rec["symbol"], relocations=fields,
                         previous_index=i, previous_sha256=digest(rejected), previous_comparison=earlier,
                         trials=trials, comparison=trials[symbol], corrupted=len(literal),
                         observed=dict(tree=tree, key=key_shape, value=value_shape,
                                       destinations=dest, unresolved=len(fields))))
    require(len(rows) == 4 and len({r["id"] for r in rows}) == len(rows) and
            len({r["source_symbol"] for r in rows}) == len(rows), "complete former cohort")
    duplicates = [r for r in rows if r["end"]-r["start"] == 1835]
    require(len({r["source_body_sha256"] for r in duplicates}) == 1 and
            len({r["observed"]["key"]["start"] for r in duplicates}) == 2,
            "distinct observed key calls")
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

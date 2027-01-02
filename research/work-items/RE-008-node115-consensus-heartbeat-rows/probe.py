#!/usr/bin/env python3
"""Record the unequal sort/build bodies separately from the registered helper."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from replay_heartbeat import HERE, ROOT, Target, Object, SORT, TREE, DEDUP, SHA, check, sha

HARNESS = HERE.parent/"RE-002-node115-collections-monomorph-census/harness"


def compare_probe(folder):
    target = Target()
    cache = ROOT/"work/re008-attach/deps"
    triple = "x86_64-unknown-linux-gnu"
    env = dict(os.environ, RUSTFLAGS="-C save-temps", CARGO_BUILD_JOBS="2",
               CARGO_TARGET_DIR=str(cache))
    check(sha((HARNESS/"Cargo.lock").read_bytes()) ==
          "2668022de517e8a2aa780f7bdea66385b4cdfd107ec109811698ff67655598ee", "lockfile")
    subprocess.run(["cargo", "+1.95.0", "build", "--manifest-path", HARNESS/"Cargo.toml",
                    "-p", "tikv-jemallocator", "--release", "--target", triple,
                    "--offline", "--locked"], env=env, cwd=ROOT, check=True)
    deps = cache/triple/"release/deps"
    allocator, = sorted(deps.glob("libtikv_jemallocator-*.rlib"))
    flags = ["--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes",
             "-Crelocation-model=pie", "--crate-name=query", "--emit=obj", "-Clto=thin",
             "-Ccodegen-units=16"]
    subprocess.run(["rustc", "+1.95.0", *flags, "--extern", f"tikv_jemallocator={allocator}",
                    f"-Ldependency={deps}", HERE/"probe.rs"], cwd=folder, check=True)
    objects = [Object(p.read_bytes()) for p in sorted(folder.glob("query.query.*.o"))]
    results = []
    for va, token, size in [(SORT, "9normalize", 373), (TREE, "9from_iter", 390),
                            (DEDUP, "8dedup_by", 357)]:
        obj, = [o for o in objects if any(k == 2 and n == size and token in nm
                                          for nm, k, _, _, n in o.syms)]
        name, idx = obj.function(token, size)
        if va == DEDUP:
            check(obj.body(idx) == target.body(DEDUP), "same reduction")
            continue
        check(size+1 == len(target.body(va)), "unequal comparison")
        sites = [dict(offset=off, type=typ, addend=add, symbol=sym, value=val)
                 for off, typ, add, sym, _, val in obj.relocs(idx)]
        results.append(dict(start=va, end=target.ends[va], target_sha256=sha(target.body(va)),
                            comparison_mode="extent-mismatch", source_symbol=name,
                            source_hex=obj.body(idx).hex(), relocations=sites))
    return dict(target_sha256=SHA, flags=flags, probes=results)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as temp:
        data = (json.dumps(compare_probe(Path(temp)), indent=2)+"\n").encode()
    path = HERE/"unequal.json"
    if sys.argv[1:] == ["--write"]:
        path.write_bytes(data)
    check(data == path.read_bytes(), path.name)
    print("Unequal sort 373/374 and tree 390/391, dedup raw match", sha(data))

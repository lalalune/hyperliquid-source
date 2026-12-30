"""Rebuild both diagnostics without running a compiled listener."""
from collections import Counter
from pathlib import Path
import json
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib

import build

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc

P = Path("research/work-items/RE-012-node115-listen-bind")


def rebuild(dst):
    # Copy the source tree; only the temporary source contains diagnostic changes.
    shutil.copytree(ROOT / "src", dst / "src")
    shutil.copytree(ROOT / P, dst / P)
    probe = dst / P
    lock = probe / "Cargo.lock"
    original = tomllib.loads(lock.read_text(encoding="utf-8"))["package"]
    vendors = {"anyhow": "node115-base", "parking_lot": "net-utils",
               "tikv-jemalloc-sys": "node115-risk-spot-keyed-refresh",
               "tikv-jemallocator": "node115-risk-spot-keyed-refresh"}
    with (probe / "Cargo.toml").open("a") as out:
        out.write("\n[patch.crates-io]\n")
        for pkg in original:
            n = pkg["name"]
            if n in vendors and "source" in pkg:
                out.write(f'{n} = {{path="../../../src/{vendors[n]}/vendor/{n}-{pkg["version"]}"}}\n')
    target = dst / "out"
    env = dict(os.environ, CARGO_TARGET_DIR=str(target), CARGO_NET_OFFLINE="true", CARGO_BUILD_JOBS="1")
    for key in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "JEMALLOC_OVERRIDE"):
        env.pop(key, None)
    # Preserve the existing versions while substituting matching source packages.
    for name in ("baseline", "linuxwild", "linuxpair"):
        if name == "linuxwild":
            build.specialize(dst)
        if name == "linuxpair":
            build.use_consumers(dst, HERE)
        subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--bin", "listen-bind",
                        "--", "-Csave-temps", "-Ccodegen-units=8", "-Clinker=true"], cwd=probe, env=env, check=True)
        packages = tomllib.loads(lock.read_text(encoding="utf-8"))["package"]
        # The pinned lock contains two identical anyhow versions from
        # different sources. Patching crates.io merges exactly this pair.
        expected = Counter((p["name"], p["version"]) for p in original)
        key = ("anyhow", "1.0.86")
        origins = [p.get("source") for p in original if (p["name"], p["version"]) == key]
        if expected[key] != 2 or origins.count(None) != 1:
            raise ValueError("original anyhow sources")
        expected[key] -= 1
        if (Counter((p["name"], p["version"]) for p in packages) != expected or
                any("source" in p for p in packages if p["name"] in vendors)):
            raise ValueError("package version or vendor drift")
        if name == "baseline":
            continue
        body, refs, sites = build.extract(target, uc)
        if (HERE / (name + ".bin")).read_bytes() != body:
            raise ValueError("compiler object " + name)
        if json.loads((HERE / (name + ".json")).read_bytes()) != json.loads(json.dumps(dict(refs=refs, sites=sites))):
            raise ValueError("compiler fields " + name)
        print(name, len(body), len(refs), len(sites))


if __name__ == "__main__":
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as directory:
        rebuild(Path(directory))

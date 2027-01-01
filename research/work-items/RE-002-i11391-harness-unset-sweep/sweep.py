#!/usr/bin/env python3
"""Build committed harnesses with three ways to set codegen-units, and look up every function of
the result in node #115.

    python3 sweep.py WORK SOURCES NAME ...     # NAME: key of harnesses.json, or "all"

WORK gets three copies of the committed tree, one cargo target directory for each, and
out/<name>.json:
  as_is   the committed files
  unset   every codegen-units line deleted, global and per package
  own     no codegen-units for dependencies; the harness's own packages keep the number that the
          committed file gives them (their own override, or the global one)
 SOURCES is a cargo directory source made by sources.py of
RE-002-i11391-dependency-unit-order for every lock file. The repository's harnesses are not edited.
Only the profile tables of the copied Cargo.toml differ."""
import json
import os
import re
import subprocess
import sys
import time
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / "RE-002-i11391-dependency-unit-order"))
import order as R  # noqa: E402

# Files outside their own directory that two of the harnesses include.
ALSO = ["research/work-items/RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs",
        "research/work-items/RE-005-node115-rlp-flag-pair/predictions.tsv"]
VARIANTS = ("as_is", "unset", "own")
LINE = re.compile(r"^\s*codegen-units\s*=.*\n", re.M)


def own_packages(d):
    return sorted({tomllib.loads(f.read_text())["package"]["name"] for f in d.rglob("Cargo.toml")
                   if "package" in tomllib.loads(f.read_text())})


def rewrite(d, v):
    f = d / "Cargo.toml"
    old = f.read_text()
    release = tomllib.loads(old)["profile"]["release"]
    each, everywhere = release.get("package", {}), release.get("codegen-units")
    new = LINE.sub("", old)
    if v == "own":
        for name in own_packages(d):
            units = each.get(name, {}).get("codegen-units", everywhere)
            if units is None:
                continue
            head = re.compile(r'^\[profile\.release\.package\."?%s"?\]\n' % re.escape(name), re.M)
            row = f"[profile.release.package.{name}]\ncodegen-units = {units}\n"
            new = head.sub(lambda m: row, new, count=1) if head.search(new) else new.rstrip("\n") + "\n\n" + row
    tomllib.loads(new)
    f.write_text(new)


def trees(work):
    for v in VARIANTS:
        t = work / v
        if not t.exists():
            t.mkdir(parents=True)
            dirs = sorted({h["dir"] for h in HARNESSES.values()})
            a = subprocess.Popen(["git", "archive", "HEAD", "src", *dirs, *ALSO], cwd=ROOT, stdout=subprocess.PIPE)
            subprocess.run(["tar", "-x", "-C", str(t)], stdin=a.stdout, check=True)
            if a.wait():
                sys.exit("git archive failed")
            if v != "as_is":
                for d in dirs:
                    rewrite(t / d, v)


def build(work, sources, v, h):
    env = {**os.environ, "CARGO_INCREMENTAL": "0", "CARGO_TARGET_DIR": str(work / f"target-{v}"), "RUSTFLAGS": h["rustflags"]}
    env.pop("CARGO_PROFILE_RELEASE_CODEGEN_UNITS", None)
    r = subprocess.run(["cargo", "+1.95.0", "build", "-j", os.environ.get("JOBS", "4"), "--release", "--offline", "--locked",
                        "--message-format=json", "--manifest-path", str(work / v / h["dir"] / "Cargo.toml"),
                        "--config", 'source.crates-io.replace-with="local"', "--config", f'source.local.directory="{sources}"',
                        *h.get("args", [])], env=env, capture_output=True, text=True)
    if r.returncode:
        msgs = [json.loads(x) for x in r.stdout.splitlines() if '"level":"error"' in x]
        raise RuntimeError(" ".join(m["message"]["rendered"][:400] for m in msgs[:3]) or r.stderr[-1500:])
    out = set()
    for line in r.stdout.splitlines():
        m = json.loads(line) if line.startswith("{") else {}
        if m.get("reason") == "compiler-artifact" and str(work / v) in m["manifest_path"]:
            out |= {f for f in m["filenames"] if m["target"]["kind"][0] in ("bin", "cdylib") and not f.endswith((".rlib", ".rmeta", ".d"))}
    if not out:
        raise RuntimeError("no linked image")
    return sorted(out)


def bodies(image):
    b, names = Path(image).read_bytes(), dict(R.nm(image))
    return {h: names[a] for a, h in R.digests(b, [(a, z) for a, z in R.O.functions(b) if a in names and z >= R.MIN_BYTES]).items()}


def main(argv):
    work, sources = Path(argv[0]).resolve(), Path(argv[1]).resolve()
    names = list(HARNESSES) if argv[2:] == ["all"] else argv[2:]
    trees(work)
    (work / "out").mkdir(exist_ok=True)
    b = R.O.C.load()
    node = R.digests(b, [(a, z) for a, z in R.O.functions(b) if z >= R.MIN_BYTES])
    for n in names:
        f = work / "out" / f"{n}.json"
        if f.exists():
            continue
        doc, t = {}, time.time()
        for v in VARIANTS:
            try:
                got = {}
                for image in build(work, sources, v, HARNESSES[n]):
                    got.update(bodies(image))
                doc[v] = {hex(a): got[h] for a, h in node.items() if h in got}
            except Exception as e:  # recorded, not hidden
                doc[v] = None
                doc["error_" + v] = str(e)[-1500:]
        f.write_text(json.dumps(doc, indent=0, sort_keys=True) + "\n")
        x, sets = set(doc["as_is"] or ()), {v: set(doc[v] or ()) for v in VARIANTS[1:]}
        print(f"{n}: {len(x)} as it is;", "; ".join(f"{v} {len(y)}: {len(x - y)} lost, {len(y - x)} new" for v, y in sets.items()),
              f"{time.time() - t:.0f} s", *(k for k in doc if k.startswith("error")), flush=True)


HARNESSES = json.loads((HERE / "harnesses.json").read_text())
if __name__ == "__main__":
    main(sys.argv[1:])

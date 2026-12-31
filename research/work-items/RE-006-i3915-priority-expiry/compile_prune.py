# SPDX-License-Identifier: MIT
"""Build the orderbook calling convention using the earlier expiry model."""
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SIBLING = HERE.parent / "RE-001-i3906-foundation-dec24-wave29"
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as u

ROLES = {
    "remove": "6l1_map18L1Map$LT$K$C$V$GT$6remove17h",
    "collect": "spec_from_iter..SpecFromIter$LT$T$C$I$GT$$GT$9from_iter17h",
    "occupied": "OccupiedEntry$LT$K$C$V$GT$12remove_entry17h",
    "advance": "IntoIter$LT$K$C$V$C$A$GT$10dying_next17h",
}


def need(ok, what):
    if not ok:
        raise ValueError(what)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def substitute(path, old, new):
    text = path.read_text()
    need(text.count(old) == 1, f"expected one {old!r} in {path.name}")
    path.write_text(text.replace(old, new))


def compile_objects(slab=True, outline=True):
    (ROOT / "work").mkdir(exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="prune-", dir=ROOT / "work"))
    harness = work / "harness"
    for f in (SIBLING / "harness").rglob("*"):
        rel = f.relative_to(SIBLING / "harness")
        if f.is_file() and "target" not in rel.parts and (f.suffix == ".rs" or f.name in ("Cargo.toml", "Cargo.lock")):
            (harness / rel.parent).mkdir(parents=True, exist_ok=True)
            shutil.copyfile(f, harness / rel)
    # Stage the same path dependencies inside the workspace for stable
    # compiler symbol hashes across different absolute checkout paths.
    manifest = harness / "Cargo.toml"
    exclude = []
    for path in ["node-runtime/vendor/autocfg-1.5.1", "node-runtime/vendor/num-traits-0.2.19",
                 "node115-base/vendor/chrono-0.4.38"]:
        dest = "vendor/" + Path(path).name
        exclude.append('"' + dest + '"')
        shutil.copytree(ROOT / "src" / path, harness / dest)
        if "chrono" in path:
            substitute(harness / "base/Cargo.toml", "../../../../../src/" + path, "../" + dest)
        else:
            substitute(manifest, "../../../../src/" + path, dest)
    substitute(manifest, "[workspace]", "[workspace]\nexclude = [" + ", ".join(exclude) + "]")
    src = harness / "base/src"
    if slab:
        for name in ("recent.rs", "other.rs"):
            substitute(src / name, "&[Option<Node>]", "&Slab")
        substitute(src / "recent.rs", "rows.get(i)", "rows.0.get(i)")
        with (src / "recent.rs").open("a") as f:
            f.write("\n" + (HERE / "slab.rs").read_text())
    if outline:
        # Leave the choice to the optimizer, preserving the following lines.
        substitute(src / "l1_map/entry.rs", "#[inline(always)]\n    pub fn remove_entry",
                   "\n    pub fn remove_entry")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("CARGO", "RUSTFLAGS"))}
    env.update(CARGO_NET_OFFLINE="true", CARGO_HOME=str(work / "empty-home"), CARGO_INCREMENTAL="0")
    subprocess.run([
        "cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release", "--message-format", "short",
        "--target=x86_64-unknown-linux-gnu", "--manifest-path", str(manifest), "--target-dir", str(work / "build"),
        "-j3", "--", "-Csave-temps", "-Clinker=true",
    ], cwd=harness, env=env, check=True)
    folder = work / "build/x86_64-unknown-linux-gnu/release/deps"
    return [u.Object(f.read_bytes()) for f in sorted(folder.glob("probe*.up-*.rcgu.o")) if ".no-opt." not in f.name]


def function(objects, match):
    hit, = [(o, name, sh, p, n) for o in objects for names, sh, p, n in o.functions()
            for name in names if match(name)]
    return hit


def observer(objects):
    return function(objects, lambda s: re.fullmatch(r"_ZN2up6recent6Recent5prune17h[0-9a-f]{16}E", s))


def extract(hit, root=False):
    obj, symbol, sh, start, size = hit
    body, spans = obj.body(sh, start, size)
    rows = []
    for pos, (kind, index, add) in sorted(obj.relocations(sh).items()):
        if not start <= pos < start + size:
            continue
        name = obj.symbol(index)
        field = dict(offset=pos-start, width=4, symbol=name, kind=kind, addend=add)
        if root and kind == 2:
            _, _, section, at, _ = obj.syms[index]
            raw = obj.section(section)[at:at+8]
            need(len(raw) == 8 and name.startswith(".LCPI"), "floating constant")
            field["content"] = raw.hex()
        rows.append(field)
    need(tuple((r["offset"], 4) for r in rows) == spans, "object spans")
    frame = obj.frame(sh, start)
    need(frame["range"] == size, "compiler FDE")
    unwind = {k: frame[k].hex() if isinstance(frame[k], bytes) else frame[k] for k in u.FIELDS}
    return body, dict(symbol=symbol, length=size, fields=rows, unwind=unwind, sha256=sha(body))


def build():
    objects = compile_objects()
    data, root = extract(observer(objects), True)
    records = {"prune": dict(root, offset=0)}
    for label, fragment in ROLES.items():
        name, = [r["symbol"] for r in root["fields"] if fragment in r["symbol"]]
        piece, row = extract(function(objects, lambda s: s == name))
        records[label] = dict(row, offset=len(data))
        data += piece
    return data, records

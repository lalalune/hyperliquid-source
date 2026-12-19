#!/usr/bin/env python3
"""Relink the saved thin-LTO objects of the requests probe in controlled input orders.

    order_relink.py [BUILD_ROOT] [--write]

BUILD_ROOT (default work/i11391-order) is produced by order_build.sh. The linker command
printed by rustc is re-run with the same arguments; only the order of the Rust objects and
the output path change. For every Rust object, a link with that object moved to the front
is made, and the order of the two output sections .gcc_except_table and .rodata is read.
The prediction is: the first Rust object (in link order) that has a .rodata* or
.gcc_except_table* section decides; whichever of the two comes first in its section header
table names the first output section. Writes or checks input-order.json. Static: no linked
program is run.
"""
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OUT = HERE / "input-order.json"
sys.path.insert(0, str(ROOT / "research/work-items/RE-002-i11391-link-layout"))
from link_compare import layout, diff, NODE, FIELDS  # noqa: E402
from hashlib import sha256  # noqa: E402
import struct  # noqa: E402

PAIR = (".gcc_except_table", ".rodata")


def require(ok, msg):
    if not ok:
        raise SystemExit("FAILED: " + msg)


def secnames(data):
    shoff, = struct.unpack_from("<Q", data, 0x28)
    shnum, shstrndx = struct.unpack_from("<HH", data, 0x3C)
    hs = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + k * 64) for k in range(shnum)]
    so = hs[shstrndx][4]
    return [data[so + h[0]:data.index(b"\0", so + h[0])].decode() for h in hs]


def first_relevant(path):
    for n in secnames(Path(path).read_bytes()):
        if n.startswith(".rodata") or n.startswith(".gcc_except_table"):
            return ".gcc_except_table" if n.startswith(".gcc") else ".rodata"
    return None


def label(path):
    """Object file name without the build hashes: '<crate> cgu.N'."""
    name = Path(path).name
    m = re.match(r"requests-[0-9a-f]{16}\.(.+?)-[0-9a-f]{16}\.\S+?\.[0-9a-f]{16}-(cgu\.\d+)\.rcgu\.o\.rcgu\.o$", name)
    return f"{m.group(1)} {m.group(2)}" if m else re.sub(r"requests-[0-9a-f]{16}\.", "", name)


def pair_order(path):
    return [n for n in secnames(Path(path).read_bytes()) if n in PAIR]


def main(argv):
    root = Path(next((a for a in argv if not a.startswith("--")), ROOT / "work/i11391-order"))
    lines = [l for l in (root / "build.log").read_text().splitlines()
             if '"cc"' in l and "--gc-sections" in l and "/release/deps/requests-" in l]
    require(len(lines) == 1, "one final link command in build.log")
    argv0 = shlex.split(lines[0])
    i = argv0.index("cc")
    env = dict(os.environ)
    for kv in argv0[:i]:
        k, v = kv.split("=", 1)
        env[k] = v
    args = argv0[i:]
    pos = [k for k, x in enumerate(args) if x.endswith(".rcgu.o")]
    objs = [args[k] for k in pos]
    require(pos == list(range(pos[0], pos[0] + len(pos))), "Rust objects are contiguous in the command")
    require([Path(o).name for o in objs] == sorted(Path(o).name for o in objs), "rustc passes Rust objects sorted by name")
    exp = root / "exp"
    exp.mkdir(exist_ok=True)

    def link(name, order):
        a = list(args)
        a[a.index("-o") + 1] = str(exp / name)
        for k, x in zip(pos, order):
            a[k] = x
        subprocess.run(a, env=env, check=True)
        return exp / name

    node_bytes = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha256(node_bytes).hexdigest() == NODE, "target digest")
    node = layout(node_bytes)
    cargo_out = root / "t/release/requests"
    e0 = link("original", objs)
    e0b = link("original-again", objs)
    require(e0.read_bytes() == cargo_out.read_bytes(), "relink with the original order equals Cargo's output")
    require(e0.read_bytes() == e0b.read_bytes(), "relink is deterministic")
    firsts = [first_relevant(o) for o in objs]
    rows = []
    for k, o in enumerate(objs):
        order = [o] + objs[:k] + objs[k + 1:]
        decider = next(x for x in order if first_relevant(x))
        want = list(PAIR) if first_relevant(decider) == ".gcc_except_table" else list(reversed(PAIR))
        got = pair_order(link("moved", order))
        rows.append({"moved_first": label(o), "object_first_section": firsts[k], "decider": label(decider),
                     "predicted": want, "observed": got, "agree": got == want})
    flipped = next(k for k, f in enumerate(firsts) if f == ".gcc_except_table")
    e1 = link("gcc-first", [objs[flipped]] + objs[:flipped] + objs[flipped + 1:])

    def summary(path):
        d = diff(node, layout(path.read_bytes()))
        return {"equal_fields": [f for f in FIELDS if d[f] == "equal"],
                "differs_from_node": {f: v for f, v in d.items() if v != "equal"}}
    result = {
        "target_sha256": NODE,
        "node_pair_order": [n for n in node["alloc_section_order"] if n in PAIR],
        "rust_objects": len(objs),
        "rust_objects_sorted_by_name": True,
        "objects_with_relevant_section": sum(1 for f in firsts if f),
        "object_first_section_counts": {s: firsts.count(s) for s in PAIR},
        "original_first_objects": [[label(o), f] for o, f in zip(objs[:4], firsts[:4])],
        "original_pair_order": pair_order(e0),
        "sweep_agree": sum(r["agree"] for r in rows),
        "sweep_links": len(rows),
        "sweep": rows,
        "layout_original": summary(e0),
        "layout_gcc_first": dict(moved_first=label(objs[flipped]), **summary(e1)),
    }
    require(result["sweep_agree"] == len(rows), "every relink follows the prediction")
    text = json.dumps(result, indent=1) + "\n"
    if "--write" in argv:
        OUT.write_text(text)
    else:
        require(OUT.read_text() == text, "input-order.json differs from the re-derived relinks")
    print("objects", len(objs), "sweep agree", result["sweep_agree"], "of", len(rows))
    for key in ("layout_original", "layout_gcc_first"):
        print(key, "equal:", len(result[key]["equal_fields"]), "differs:", sorted(result[key]["differs_from_node"]))
    print("order_relink OK")


if __name__ == "__main__":
    main(sys.argv[1:])

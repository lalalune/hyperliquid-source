"""Replay the deposit caller, map constructor, collector and tree step together."""
from pathlib import Path
import json
import runpy
import shutil
import subprocess
import sys

from joined import CTOR, ROOT, STEP, VEC, Image, decode, digest, replace, require, size, v

HERE = Path(__file__).resolve().parent
AMOUNT = HERE.with_name("RE-010-i3925-vaults-deposit-amount")


def build(out):
    src = out/"with-tree"
    shutil.copytree(out/"with-collector", src)
    vault = src/"bin/src/vault.rs"
    replace(vault, "Time([u32; 3]);", "Time(std::num::NonZeroU32, [u32; 2]);")
    replace(vault, "pub fn anchor() {", """
#[inline(never)]
fn advance_child<'a>(iter: &mut std::collections::btree_set::Iter<'a, User>) -> Option<&'a User> {
    iter.next()
}

pub fn anchor() {
    black_box(advance_child as *const ());""")
    replace(vault, "use l1_map::Iter;", """use snapshot::{Scaled, gather};
mod snapshot {
    use super::*;
    use l1_map::Iter;""")
    replace(vault, "struct Scaled<'a>(Iter<'a, User, FollowerState>, &'a f64);",
            "pub(super) struct Scaled<'a>(pub(super) Iter<'a, User, FollowerState>, pub(super) &'a f64);")
    replace(vault, "fn gather(", "pub(super) fn gather(")
    with vault.open("a") as f:
        f.write("\n}\n")

    args = ["--release", "--locked", "--offline", "-j4", "--manifest-path", src/"bin/Cargo.toml",
            "--target-dir", out, "--config", "profile.release.package.hl_i3925_dep_base.codegen-units=6"]
    for name in ("unanchored", "map_only", "fused"):
        if name == "map_only":
            replace(vault, "pub fn anchor() {", """pub fn anchor() {
    black_box(L1Map::<User, f64>::from_follower::<Scaled<'_>> as *const ());""")
        if name == "fused":
            replace(vault, "pub fn anchor() {", """pub fn anchor() {
    black_box(std::collections::BTreeMap::<User, f64>::from_iter::<std::vec::IntoIter<(User, f64)>> as *const ());""")
        subprocess.run(["cargo", "+1.95.0", "rustc", *args, "--", "-Clink-arg=-Wl,--emit-relocs",
                        "-Ccodegen-units=7"], check=True)
        shutil.copyfile(out/"release/hl_i3925_dep_bin", out/name)
    with vault.open("a") as f:
        f.write("\n" + (AMOUNT/"niche.rs").read_text())
        f.write("\n" + (HERE/"scaled.rs").read_text())
    subprocess.run(["cargo", "+1.95.0", "test", *args], check=True)


def replay(first, second):
    binary = Path("artifacts/node/115/hl-node").read_bytes()
    require(digest(binary) == v.SHA and first.resolve() != second.resolve(), "inputs")
    node = Image(binary, True)
    api = runpy.run_path(str(AMOUNT/"check.py"))
    data = (first/"fused").read_bytes()
    require(data == (second/"fused").read_bytes(), "linked build")
    result = api["compare"](node, data, niche="child", fused=True)
    rows = result["helpers"]
    by_target = {h["node"]["start"]: h for h in rows}
    require(len(rows) == len(by_target) == 34, "unique helpers")
    for side in ("node", "probe"):
        spans = sorted((h[side]["start"], h[side]["end"]) for h in rows)
        require(all(a[1] <= b[0] for a, b in zip(spans, spans[1:])), "overlap")
    # Retain a single binding for all incoming edges to each matched helper.
    sources = {t: h["probe"]["start"] for t, h in by_target.items()}
    caller = result["caller"]
    edges = []
    for parent, fields in [(ROOT, caller["calls"])] + [(t, h["fields"]) for t, h in by_target.items()]:
        for field in fields:
            dst = field["target_va"]
            if dst in sources:
                require(field["probe_va"] == sources[dst], "redirected helper")
                edges.append([parent, field["node_offset"], dst])
    require([o for t, o, dst in edges if dst == STEP and t == VEC] == [126, 612]
            and [o for t, o, dst in edges if dst == STEP and t == ROOT] == [0x44ae244-ROOT]
            and [VEC, 766, 0x43bd910] in edges and [CTOR, 65, VEC] in edges
            and [ROOT, 0x44ade1f-ROOT, CTOR] in edges, "snapshot links")
    # Re-run dedicated allocation and product checks on this precise image.
    from measure import measure
    collector = measure(node, data, False, padding=0)
    require(collector["probe"]["start"] == sources[VEC] and
            collector["metrics"] == by_target[VEC]["metrics"], "collector identity")
    control = (first/"unanchored").read_bytes()
    require(control == (second/"unanchored").read_bytes() and control != data, "control build")
    probe = Image(control, False)
    root, = [p for p, (n, _) in probe.symbols.items() if n.endswith("11add_deposit")]
    ctor = decode(probe, root)[1][3][1]
    require(probe.symbols[ctor][0].endswith("13from_follower") and
            size(probe, ctor) == probe.symbols[ctor][1] == 357, "control extent")
    offsets = [o for o, _ in decode(probe, ctor)[1]]
    require(offsets == [65, 105, 167, 224, 273, 292, 345, 353], "control calls")

    def reject_extent(candidate, expected):
        try:
            api["compare"](node, candidate, niche="child", fused=True)
        except ValueError as e:
            require(str(e) == "helper role and extent " + expected, "wrong rejection")
        else:
            raise ValueError("accepted extent mismatch")

    reject_extent(control, "3bcc440 354 357")
    negative = dict(sha256=digest(control), start=ctor, calls=offsets, body=probe.read(ctor, 357).hex())
    middle = (first/"map_only").read_bytes()
    require(middle == (second/"map_only").read_bytes(), "second control build")
    probe = Image(middle, False)
    root, = [p for p, (n, _) in probe.symbols.items() if n.endswith("11add_deposit")]
    ctor = decode(probe, root)[1][3][1]
    tree = decode(probe, ctor)[1][2][1]
    require(size(probe, ctor) == 354 and "BTreeMap" in probe.symbols[tree][0] and
            size(probe, tree) == probe.symbols[tree][1] == 394, "map only")
    calls = [o for o, _ in decode(probe, tree)[1]]
    require(calls == [23, 78, 185, 301, 322, 341, 382, 390], "tree control calls")
    reject_extent(middle, "3883480 384 394")
    tree_negative = dict(sha256=digest(middle), start=tree, calls=calls, body=probe.read(tree, 394).hex())
    keys = ("bytes", "raw_equal_bytes", "non_relocation_bytes", "relocation_bytes", "raw_equal")
    totals = {key: sum(h["metrics"][key] for h in rows) for key in keys}
    return dict(target_sha256=v.SHA, totals=totals, incoming=edges, control=negative,
                map_only=tree_negative, **result)


if __name__ == "__main__":
    if sys.argv[1] == "--build":
        for path in sys.argv[2:]:
            build(Path(path))
    else:
        print(json.dumps(replay(*map(Path, sys.argv[1:])), indent=2))

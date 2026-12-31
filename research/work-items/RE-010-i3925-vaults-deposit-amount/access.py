"""RE-010 #3925. Retain the two vacancy consumers independently."""
from pathlib import Path
import json
import runpy
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
api = runpy.run_path(str(HERE/"check.py"))
Image, require, digest = (api[k] for k in ("Image", "require", "digest"))
ROOT, ACCESS = api["ROOT"], api["ACCESS"]


def build(out):
    src = out/"with-access"
    shutil.copytree(out/"with-tree", src)
    vault = src/"bin/src/vault.rs"
    initial = vault.read_text()
    marker = "pub fn anchor() {"
    require(initial.count(marker) == 1, "anchor")
    args = ["--release", "--locked", "--offline", "-j4", "--manifest-path", src/"bin/Cargo.toml",
            "--target-dir", out, "--config", "profile.release.package.hl_i3925_dep_base.codegen-units=6"]
    for name, types in [("scalar", ["f64"]), ("state", ["FollowerState"]),
                        ("both", ["f64", "FollowerState"])]:
        extra = "".join(f"    black_box(l1_map::VacantEntry::<User,{ty}>::insert as *const ());\n"
                        for ty in types)
        vault.write_text(initial.replace(marker, marker+"\n"+extra))
        subprocess.run(["cargo", "+1.95.0", "rustc", *args, "--", "-Clink-arg=-Wl,--emit-relocs",
                        "-Ccodegen-units=2"], check=True)
        shutil.copyfile(out/"release/hl_i3925_dep_bin", out/name)
    with vault.open("a") as f:
        f.write("\n" + (HERE/"access.rs").read_text())
    subprocess.run(["cargo", "+1.95.0", "test", *args], check=True)


if __name__ == "__main__" and sys.argv[1] == "--build":
    for p in sys.argv[2:]:
        build(Path(p))


def replay(first, second):
    binary = Path("artifacts/node/115/hl-node").read_bytes()
    require(digest(binary) == api["v"].SHA and first.resolve() != second.resolve(), "inputs")
    node = Image(binary, True)

    def pair(name):
        data = (first/name).read_bytes()
        require(data == (second/name).read_bytes(), "linked drift")
        return data

    data = pair("both")
    result = api["compare"](node, data, access=True)
    calls = result["caller"]["calls"]
    keys = list(ACCESS)
    require([(ROOT+f["node_offset"]-1, f["target_va"]) for f in calls if f["target_va"] in ACCESS]
            == [(0x44ade3a, keys[0]), (0x44ae097, keys[1])], "access edges")
    require(len({f["probe_va"] for h in result["helpers"] for f in h["fields"][:2]}) == 4,
            "collapsed callees")
    old = json.loads((HERE/"records.json").read_text())
    require(old["sha256"] == digest(binary), "old target")
    previous = {h["node"]["start"]: (build, h) for build in (old, old["aligned"])
                for h in build["helpers"]}
    links = []
    for h, lengths in zip(result["helpers"], [(3174, 279), (3838, 314)], strict=True):
        for f, n in zip(h["fields"][:2], lengths, strict=True):
            t = f["target_va"]
            build, row = previous[t]
            raw = api["body"](node, t)
            require(f["linked_size"] == n != f["target_size"] == len(raw)
                    and raw.hex() == row["node_body"] and row["metrics"]["relocation_qualified"],
                    "separate insertion match")
            links.append(dict(target=t, sha256=digest(raw), other_build=build["linked"],
                              other_start=row["probe"]["start"]))
    controls = {}
    for name, keep, miss, length in [("scalar", keys[0], keys[1], 3992),
                                     ("state", keys[1], keys[0], 3336)]:
        other = pair(name)
        partial = api["compare"](node, other, access=keep)
        require(len(partial["helpers"]) == 1 and partial["helpers"][0]["node"]["start"] == keep,
                "retained specialization")
        edge, = [f for f in partial["caller"]["calls"] if f["target_va"] == miss]
        address = edge["probe_va"]
        require(edge["linked_size"] == length, "unretained specialization")
        try:
            api["compare"](node, other, access=True)
        except ValueError as e:
            require(str(e) == f"helper role and extent {miss:x} {edge['target_size']} {length}",
                    "unexpected rejection")
        else:
            raise ValueError("accepted unequal extent")
        controls[name] = dict(linked=digest(other), kept=partial["helpers"][0], edge=edge,
                              mismatch=api["body"](api["Image"](other, False), address).hex())
    # Count each complete target range once, even when several builds reach it.
    collector = HERE.with_name("RE-010-i3925-vaults-snapshot-collector")
    fused = json.loads((collector/"fused.json").read_text())
    snap = json.loads((collector/"records.json").read_text())
    niches = json.loads((HERE/"niche.json").read_text())
    require(niches["sha256"] == fused["target_sha256"] == snap["target_sha256"] ==
            digest(binary), "union target")
    spans = {}

    def include(frame, raw):
        start, end = frame["start"], frame["end"]
        require(bytes.fromhex(raw) == api["body"](node, start) and end-start == len(raw)//2,
                "target interval")
        require(spans.setdefault(start, end) == end, "inconsistent end")

    include(snap["snapshot"]["node"], snap["snapshot"]["node_bytes"])
    for build in (result, old, old["aligned"], old["drivers2"], fused,
                  niches["child"], niches["niche7"], niches["niche11"]):
        for h in build["helpers"]:
            m = h["metrics"]
            require(m["raw_equal"] or m["relocation_qualified"], "unmatched interval")
            include(h["node"], h["node_body"])
    ordered = sorted(spans.items())
    require(all(a[1] <= b[0] for a, b in zip(ordered, ordered[1:])), "partial overlap")
    require(len(spans) == 59 and sum(b-a for a, b in ordered) == 36097, "union extent")
    return dict(target_sha256=digest(binary), **result, separate_matches=links, controls=controls,
                union=ordered)


if __name__ == "__main__" and sys.argv[1] != "--build":
    print(json.dumps(replay(*map(Path, sys.argv[1:])), indent=1, sort_keys=True))

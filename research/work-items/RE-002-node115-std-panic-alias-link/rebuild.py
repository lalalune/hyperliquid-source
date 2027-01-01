"""Resolve identical unlinked sysroot panic templates by compiler payloads and locations."""
import argparse
import json
import mmap
from pathlib import Path
import runpy
import subprocess

HERE = Path(__file__).resolve().parent
T = runpy.run_path(str(HERE.parent / "RE-002-node115-sysroot-thin-link/rebuild.py"))
U, S, C, require, digest = [T[k] for k in ("U", "S", "C", "require", "digest")]
MEASURE = {0x1681de0, 0x1681e80, 0x5c9d1a0}


def generate(node, libdir):
    require(digest(node) == S["TARGET"], "node #115")
    std_data = (U["STD"] / "census.json").read_bytes()
    std = json.loads(std_data)
    sections = {s["name"]: s for s in C["sections"](node)}
    shift = sections[".text"]["offset"] - sections[".text"]["address"]
    frames = {f["start"]: f["end"] for f in C["fde_extents"](node)[1] if f["section"] == ".text"}

    def read(r):
        return node[r["start"]+shift:r["end"]+shift]

    members = U["objects"](libdir, std)
    anchors = U["anchor_table"](std, {"records": []})
    anchors = {k: t for k, t in anchors.items() if t[1]["start"] not in MEASURE}
    resolver = U["Resolver"](node, anchors, read, None)
    prepared = {}
    for r in std["records"]:
        v = r["start"]
        if v not in MEASURE:
            continue
        require(frames[v] == r["end"], "FDE boundary")
        geometry = [(f["offset"], f["kind"], f["addend"]) for f in r["relocations"]]
        fields = [(*f, i) for i, f in enumerate(geometry)]
        options, builds = [], {}
        for item in [r, *r["identical_sources"]]:
            o = members[item["member"]]
            i = o.functions[item["symbol"]]
            source = o.section(i)
            refs = sorted(o.fields[i])
            require(digest(source) == r["source_body_sha256"] and [f[:3] for f in refs] == geometry,
                    "identical body and geometry")
            parts = []
            for p, k, a, ref in refs:
                require(k in (2, 9) and source[p:p+4] == bytes(4), "source field")
                choices = T["options"](resolver, o, k, ref)
                label = ref[0] or o.sections[ref[1]]
                part = dict(symbol=label, candidates=choices)
                if k == 2 and o.sections[ref[1]].startswith(".rodata."):
                    part["message"] = o.section(ref[1]).decode()
                    require(len(choices) == resolver.ro.count(o.section(ref[1])), "literal census")
                parts.append(part)
            name, rlib = item["symbol"], item["rlib"]
            method = "rust-core" if rlib.startswith("libcore-") else "rust-std"
            require(rlib.startswith(("libcore-", "libstd-")), "sysroot member")
            alt = dict(symbol=name, member=item["member"], rlib=rlib, dependency=method, references=parts)
            options.append(alt)
            if all(len(part["candidates"]) == 1 for part in parts):
                bindings = [part["candidates"][0] for part in parts]
                code = U["place"](source, fields, v, bindings)
                builds.setdefault(code, []).append((alt, bindings))
        require(len(builds) == 1 and not options[0]["references"][0]["candidates"], "no independent correction")
        (linked, aliases), = builds.items()
        prepared[v] = r, source, fields, options, aliases, linked

    require(prepared.keys() == MEASURE, "source exclusions")
    code, records = bytearray(), []
    for v, (r, source, fields, options, aliases, linked) in sorted(prepared.items()):
        target = read(r)
        require(digest(target) == r["target_body_sha256"] and target == linked, "unmasked comparison")
        selected, bindings = aliases[0]
        wrong = []
        for i in range(len(bindings)):
            other = list(bindings)
            other[i] += 8
            bad = U["place"](source, fields, v, other)
            wrong.append(sum(x != y for x, y in zip(bad, target)))
        require(all(wrong), "control")
        records.append(dict(id=f"node115-std-{v:x}", offset=len(code), length=len(linked), sha256=digest(linked),
                            source_sha256=digest(source), fields=fields, source_symbol=selected["symbol"],
                            dependency=selected["dependency"], census_dependency=r["dependency"],
                            census_symbol=r["symbol"], alternatives=options, aliases=[a["symbol"] for a, _ in aliases],
                            references=selected["references"], bindings=bindings, candidate_count=1,
                            before_raw_equal_bytes=sum(x == y for x, y in zip(source, target)),
                            wrong_binding_mismatches=wrong[0], wrong_per_reference=wrong))
        code.extend(linked)
    report = dict(mode="linked", target_sha256=S["TARGET"], linked_sha256=digest(code),
                  bytes=len(code), raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records),
                  records=records, census_sha256=digest(std_data), external_anchors=resolver.used)
    return {"linked-code.bin": bytes(code), "linked-comparison.json": (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    libdir = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "target-libdir",
                                           "--target", "x86_64-unknown-linux-gnu"], text=True).strip())
    with S["NODE"].open("rb") as fh, mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as node:
        for name, data in generate(node, libdir).items():
            if args.output_dir:
                (args.output_dir / name).write_bytes(data)
            else:
                require((HERE / name).read_bytes() == data, name + " differs")
            print(digest(data), name)


if __name__ == "__main__":
    main()

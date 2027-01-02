#!/usr/bin/env python3
"""Compare thin-LTO builds of the deps-wave-requests probe at several codegen-units values with #115.

    cgu_compare.py BUILD_ROOT [BUILD_ROOT2] [--write]

BUILD_ROOT holds one Cargo target dir per codegen-units value (cgu_build.sh): only
CARGO_PROFILE_RELEASE_CODEGEN_UNITS changes, LTO is thin. Only the post-ThinLTO objects
`requests-*.<crate>-*.<crate>.*-cgu.N.rcgu.o.rcgu.o` that the final link consumes are read,
and of those only functions whose symbol is defined in the linked `requests` executable.
The object name gives the crate whose module emitted the function.

A #115 FDE is matched by a build when some such function of the same length is
relocation-qualified equal (tools/byte_progress.compare) to the FDE bytes, masking that
function's own relocation fields. Nothing is executed.
"""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, require  # noqa: E402

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKET = ROOT / "research/work-items/RE-002-node115-deps-wave-requests"
helper = runpy.run_path(str(ROOT / "research/work-items/RE-002-i3929-serde-content-visitor-census/census.py"))
UNITS = ("1", "2", "4", "8", "16", "32", "64", "256")
MIN_UNMASKED = 36  # as in RE-002-i11391-lto-mode-pair
OUT = HERE / "cgu-sweep.json"
OBJ = re.compile(r"^requests-[0-9a-f]+\.(([A-Za-z0-9_]+)-[0-9a-f]+)\.\2\.[0-9a-z]+-cgu\.(\d+)\.rcgu\.o\.rcgu\.o$")
SYSROOT_TAG = " (sysroot)"


def sysroot_crates():
    """name-hash stems of the rustc 1.95.0 sysroot rlibs. Their bitcode is precompiled, so their
    partitioning does not follow the profile's codegen-units; they are labelled '<name> (sysroot)'."""
    sysroot = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"]).decode().strip()
    lib = Path(sysroot) / "lib/rustlib/x86_64-unknown-linux-gnu/lib"
    return {p.name[3:-5] for p in sorted(lib.glob("lib*.rlib"))}


SYSROOT = sysroot_crates()


def linked_names(build):
    exe = Path(build) / "release/requests"
    out = subprocess.check_output(["nm", "--defined-only", str(exe)]).decode().splitlines()
    names = {line.split()[2] for line in out if len(line.split()) == 3 and line.split()[1] in "tTwW"}
    require(names, "executable has no function symbols")
    return names


def linked_functions(build):
    """(crate, cgu, names, body, rels) for every linked function of the post-LTO objects."""
    keep = linked_names(build)
    deps = Path(build) / "release/deps"
    objs = sorted(p for p in sorted(deps.iterdir()) if p.name.endswith(".rcgu.o.rcgu.o"))
    require(objs and all(OBJ.match(p.name) for p in objs), f"unparsed or missing post-LTO objects in {deps}")
    out = []
    for p in objs:
        stem, crate, cgu = OBJ.match(p.name).groups()
        if stem in SYSROOT:
            crate += SYSROOT_TAG
        for names, body, rels in helper["object_functions_xindex"](p.read_bytes()):
            if set(names) & keep:
                out.append((crate, int(cgu), sorted(names), bytes(body), tuple(rels)))
    return out, len(objs)


def sweep(build_root, data, shift, frames, records):
    by_frame_len = {}
    for a, b in frames.items():
        by_frame_len.setdefault(b - a, []).append(a)
    lengths = {r["end"] - r["start"] for r in records}
    hits = {}          # fde -> {unit: sorted origin crates}
    names = {}         # fde -> one linked symbol name (first seen, sorted order)
    rec = {r["id"]: [] for r in records}
    per_unit = {}
    for unit in UNITS:
        funcs, nobj = linked_functions(build_root / unit)
        crates = Counter(c for c, *_ in funcs)
        cgus = {}
        for c, g, *_ in funcs:
            cgus.setdefault(c, set()).add(g)
        by_len, fde_hit = {}, {}
        for crate, _, nm, body, rels in funcs:
            if len(body) in lengths:
                by_len.setdefault(len(body), set()).add((body, rels))
            if len(body) - 4 * len(rels) < MIN_UNMASKED or any(k not in (2, 4, 9, 41, 42) for _, k, _ in rels):
                continue
            first = min((o for o, _, _ in rels), default=len(body))
            fields = None
            for a in by_frame_len.get(len(body), ()):
                target = data[a + shift:a + shift + len(body)]
                if body[:first] != target[:first]:
                    continue
                if fields is None:
                    fields = [dict(offset=o, width=4, kind=k, addend=ad) for o, k, ad in rels]
                if compare(body, target, fields)["relocation_qualified"]:
                    fde_hit.setdefault(a, set()).add(crate)
                    names.setdefault(a, nm[0])
        for a, cs in fde_hit.items():
            hits.setdefault(a, {})[unit] = sorted(cs)
        # registered records of the harness packet (complete FDEs), and the corrupted-first-byte control
        reproduced, control = 0, 0
        for r in records:
            a, b = r["start"], r["end"]
            target = data[a + shift:b + shift]
            bad = bytes([target[0] ^ 1]) + target[1:]
            ok = bad_ok = False
            for body, rels in by_len.get(b - a, ()):
                fields = [dict(offset=o, width=4, kind=k, addend=ad) for o, k, ad in rels]
                ok = ok or compare(body, target, fields)["relocation_qualified"]
                bad_ok = bad_ok or compare(body, bad, fields)["relocation_qualified"]
            if ok:
                reproduced += 1
                rec[r["id"]].append(unit)
            control += bad_ok
        require(control == 0, f"corrupted record targets reproduced at {unit} units")
        per_unit[unit] = {
            "post_lto_objects": nobj,
            "linked_functions": len(funcs),
            "cgus_per_crate": {c: len(v) for c, v in sorted(cgus.items())},
            "records_reproduced": reproduced,
            "records_reproduced_bytes": sum(r["end"] - r["start"] for r in records if unit in rec[r["id"]]),
            "corrupted_first_byte_reproduced": control,
            "fdes_matched": len(fde_hit),
            "fde_bytes_matched": sum(frames[a] - a for a in fde_hit),
        }
    return hits, names, rec, per_unit


def main_result(build_root):
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha256(data).hexdigest() == NODE, "target digest")
    text, _, _, frames = helper["load_node115_elf"](data)
    shift = text["offset"] - text["address"]
    census = (PACKET / "census.json").read_bytes()
    records = json.loads(census)["records"]
    for r in records:
        require(frames.get(r["start"]) == r["end"], "complete FDE")
    hits, names, rec, per_unit = sweep(build_root, data, shift, frames, records)

    def pattern(units):
        return "".join("1" if u in units else "0" for u in UNITS)

    dependent = []
    for a in sorted(hits):
        units = [u for u in UNITS if u in hits[a]]
        if len(units) == len(UNITS):
            continue
        crates = sorted(set().union(*(hits[a][u] for u in units)))
        row = {"fde": hex(a), "size": frames[a] - a, "units": units, "crates": crates}
        if crates != ["deps_requests"]:
            row["symbol"] = names[a]  # harness-crate rows omit the symbol to keep the record small
        dependent.append(row)
    origin = Counter()
    for a, by in hits.items():
        crates = set().union(*by.values())
        kind = ("sysroot" if all(c.endswith(SYSROOT_TAG) for c in crates) else "harness" if crates == {"deps_requests"}
                else "dependency" if not any(c.endswith(SYSROOT_TAG) or c == "deps_requests" for c in crates)
                else "mixed")
        origin[(kind, "all" if len(by) == len(UNITS) else "dependent")] += 1
    dep_only = [d for d in dependent
                if not any(c.endswith(SYSROOT_TAG) or c == "deps_requests" for c in d["crates"])]
    admits = {u: sum(u in d["units"] for d in dependent) for u in UNITS}
    admits_dep = {u: sum(u in d["units"] for d in dep_only) for u in UNITS}
    result = {
        "target_sha256": NODE,
        "packet": PACKET.relative_to(ROOT).as_posix(),
        "packet_census_sha256": sha256(census).hexdigest(),
        "units": list(UNITS),
        "lto": "thin",
        "min_unmasked_bytes": MIN_UNMASKED,
        "per_unit": per_unit,
        "record_patterns": dict(sorted(Counter(pattern(v) for v in rec.values()).items())),
        "fdes_matched_any": len(hits),
        "fdes_matched_every_unit": sum(len(v) == len(UNITS) for v in hits.values()),
        "whole_image_patterns": dict(sorted(Counter(pattern(v) for v in hits.values()).items())),
        "origin_counts": {f"{k}/{d}": n for (k, d), n in sorted(origin.items())},
        "dependent_fdes_admitted_by_unit": admits,
        "dependency_origin_dependent_fdes": len(dep_only),
        "dependency_origin_admitted_by_unit": admits_dep,
        "dependent_columns": ["fde", "size", "pattern over units", "origin crates", "symbol (non-harness only)"],
        "dependent": [" ".join([d["fde"], str(d["size"]), pattern(d["units"]), ",".join(d["crates"]).replace(" ", "")]
                               + ([d["symbol"]] if "symbol" in d else [])) for d in dependent],
    }
    return result


def main(argv):
    roots = [Path(a) for a in argv if not a.startswith("--")]
    result = main_result(roots[0])
    text_out = json.dumps(result, indent=1) + "\n"
    if len(roots) > 1:
        require(main_result(roots[1]) == result, "second build root differs")
        print("second build root gives the identical comparison")
    if "--write" in argv:
        OUT.write_text(text_out)
    else:
        require(OUT.read_text() == text_out, "cgu-sweep.json differs from re-derived comparison")
    for u in UNITS:
        p = dict(result["per_unit"][u])
        p.pop("cgus_per_crate")
        print(u, json.dumps(p))
    for k in ("record_patterns", "fdes_matched_any", "fdes_matched_every_unit", "whole_image_patterns",
              "origin_counts", "dependent_fdes_admitted_by_unit", "dependency_origin_dependent_fdes",
              "dependency_origin_admitted_by_unit"):
        print(k, json.dumps(result[k]))


if __name__ == "__main__":
    main(sys.argv[1:])

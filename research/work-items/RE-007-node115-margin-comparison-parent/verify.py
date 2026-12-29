"""Static RE-007 comparison of the #115 leverage-limit comparison 0x38b5600."""
import argparse
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
from elf_index import sections
from fde_extents import eh_frame_records

NODE = "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SRC = "src/clearinghouse/src"
MODULES = ["margin_tiers", "margin_resolver", "margin_user_state", "position_summary"]
INPUTS = [f"{SRC}/{m}.rs" for m in MODULES + ["margin_owned", "margin_comparison"]]
RUSTC = ["rustc", "+1.95.0", "--crate-type=lib", "--edition=2021", "-C", "opt-level=3",
         "-C", "overflow-checks=on", "--emit=obj"]
UNITS = 9
PARENT = (0x38b5600, 0x38b5969)
CALLERS = [0x3f17e53, 0x4477dae]
# Call instruction, fold extent and role, in the parent's call order.
FOLDS = [
    (0x38b5831, 0x37c1b60, 0x37c1d41, "left rows, any higher"),
    (0x38b58fe, 0x37c0890, 0x37c0a71, "left rows, any lower"),
    (0x38b5920, 0x37c0bf0, 0x37c0dd1, "right rows, any higher"),
    (0x38b594a, 0x37c0de0, 0x37c0fc1, "right rows, any lower"),
]
CALLS = [call + 1 - PARENT[0] for call, *_ in FOLDS]
# setne, conditional length load, then the copy into the kept register.
FLAGS = {0x38b563b: "0f95c2 7404 4c8b4118 4188d4", 0x38b575e: "0f95c0 7404 488b5118 88c3"}
# The fold comparison of RE-007-node115-margin-comparison, applied to this build.
TREE_NEXT, RANGE, PANIC, UNWRAP = 0x37c9030, 0x3cd80d0, 0x64df830, 0x1680c10
DESTS = [TREE_NEXT, RANGE, 0x646ec08, PANIC, 0x646ec20, PANIC, 0x646e368, PANIC]
HELPERS = {TREE_NEXT: "collections..btree..map..Iter$LT$K$C$V$GT$",
           RANGE: "16position_summary10tier_range17h", PANIC: "4core6option13unwrap_failed"}
KINDS = {TREE_NEXT: 4, RANGE: 4, PANIC: 9}
ALLOC_LINES = {0x646ec08: (94, 52), 0x646ec20: (95, 51)}


def imports(line):
    """Names a one-line `use crate::module::{..}` or `use crate::module::name` brings in."""
    m = re.fullmatch(r"use crate::(\w+)::(?:\{([\w, ]+)\}|(\w+));", line.strip())
    require(m is not None, f"unsupported import {line!r}")
    return m.group(1), [n.strip() for n in (m.group(2) or m.group(3)).split(",")]


def tree(directory, colocate=True, wrapper=True):
    """Write the probe crate. Colocated, the comparison's items join margin_resolver."""
    src, out = ROOT / SRC, Path(directory)
    comparison = (src / "margin_comparison.rs").read_text(encoding="utf-8")
    body = comparison.split("#[cfg(test)]", 1)[0]
    if not wrapper:
        old = "fn rows(tiers: &TierStorage) -> Rows<'_> {\n    Rows(match tiers {"
        require(body.count(old) == 1, "wrapper control")
        body = body.replace(old, "fn rows(tiers: &TierStorage) -> Entries<'_> {\n    (match tiers {")
    mods = list(MODULES)
    for name in MODULES:
        text = (src / f"{name}.rs").read_text(encoding="utf-8")
        if colocate and name == "margin_resolver":
            head, tests = text.split("#[cfg(test)]", 1)
            have = {(m, n) for line in head.splitlines() if line.startswith("use crate::")
                    for m, names in [imports(line)] for n in names}
            lines = [line for line in body.splitlines() if not line.startswith(("//!", "use "))]
            for line in body.splitlines():
                if line.startswith("use "):
                    module, names = imports(line)
                    lines[:0] = [f"use crate::{module}::{n};" for n in names
                                 if module != name and (module, n) not in have]
            text = head + "\n".join(lines) + "\n#[cfg(test)]" + tests
        (out / f"{name}.rs").write_text(text, encoding="utf-8")
    if not colocate:
        (out / "margin_comparison.rs").write_text(comparison.replace(
            comparison.split("#[cfg(test)]", 1)[0], body, 1), encoding="utf-8")
        mods.append("margin_comparison")
    shutil.copy(src / "margin_owned.rs", out / "margin_owned.rs")
    (out / "probe.rs").write_text("#![forbid(unsafe_code)]\n"
                                  + "".join(f"pub mod {m};\n" for m in mods), encoding="utf-8")


def section(data, s):
    return data[s["offset"]:s["offset"] + s["size"]]


def relocations(data):
    return struct.iter_unpack("<QQq", data)


def objects(units, **layout):
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        tree(tmp, **layout)
        run = subprocess.run([*RUSTC, "-C", f"codegen-units={units}", "--out-dir", tmp,
                              str(Path(tmp) / "probe.rs")], cwd=ROOT, capture_output=True,
                             text=True)
        require(run.returncode == 0, "probe build failed:\n" + run.stderr)
        result = []
        for path in sorted(Path(tmp).glob("*.o")):
            data = path.read_bytes()
            rows = sections(data)
            secs = {s["name"]: section(data, s) for s in rows}
            symbols = subprocess.check_output(["readelf", "-Ws", path], text=True)
            names = {int(line.split()[0][:-1]): line.split() for line in symbols.splitlines()
                     if line.lstrip()[:1].isdigit()}
            result.append((rows, secs, names))
        return result


def function(units, symbol):
    (secs, names), = [(s, n) for _, s, n in units if ".text." + symbol in s]
    code = secs[".text." + symbol]
    sym, = [v for v in names.values() if v[-1] == symbol]
    require(sym[3] == "FUNC" and int(sym[1], 16) == 0 and int(sym[2]) == len(code),
            "source symbol extent")
    pc, = [off for off, info, a in relocations(secs[".rela.eh_frame"])
           if names[info >> 32][-1] == ".text." + symbol and a == 0
           and info & 0xffffffff == 2]
    require(struct.unpack_from("<I", secs[".eh_frame"], pc + 4)[0] == len(code),
            "source FDE extent")
    fields = [(off, info & 0xffffffff, names[info >> 32][-1], addend)
              for off, info, addend in relocations(secs[".rela.text." + symbol])]
    return code, fields, secs, sym


def parent_of(units, module):
    marker = f"{len(module)}{module}16compare_leverage17h"
    symbol, = [n[6:] for _, secs, _ in units for n in secs
               if n.startswith(".text.") and marker in n]
    return function(units, symbol)


def build(units=UNITS, **layout):
    objs = objects(units, **layout)
    module = "margin_resolver" if layout.get("colocate", True) else "margin_comparison"
    code, raw, _, sym = parent_of(objs, module)
    fields = [dict(offset=o, kind=k, width=4, addend=a) for o, k, _, a in raw]
    return objs, code, raw, fields, sym


def folds(objs, raw):
    """Fold bodies named by the parent's call relocations, in call order."""
    locations = {}
    for rows, secs, names in objs:
        for sym in names.values():
            if sym[3] == "OBJECT" and sym[2] == "24" and sym[6].isdigit():
                locations[sym[-1]] = secs[rows[int(sym[6])]["name"]]
    require(len({r[2] for r in raw}) == 4 and all(
        r[1] == 4 and "adapters..map..Map" in r[2] and "8try_fold17h" in r[2] for r in raw),
        "source parent calls")
    result, bindings = [], []
    for _, _, symbol, _ in raw:
        code, rel, secs, sym = function(objs, symbol)
        bindings.append(sym[4])
        fields = []
        for (off, kind, name, addend), dest in zip(rel, DESTS, strict=True):
            if dest in HELPERS:
                require(HELPERS[dest] in name, "source helper")
            else:
                loc = secs.get(name, locations.get(name, b""))
                require(len(loc) == 24, "source Location")
                if dest in ALLOC_LINES:
                    require(struct.unpack_from("<II", loc, 16) == ALLOC_LINES[dest],
                            "alloc call site")
            fields.append(dict(offset=off, kind=kind, width=4, addend=addend))
        result.append((code, fields))
    return result, bindings


def check_fold(code, target, fields, start, call):
    offsets = [148, call, 441, 447, 454, 460, 469, 475]
    require(fields == [dict(offset=o, kind=KINDS.get(d, 2), width=4, addend=-4)
                       for o, d in zip(offsets, DESTS)], "fold relocation inventory")
    result = compare(code, target, fields)
    require(result["relocation_qualified"], "fold instruction mismatch")
    for off, dest in zip(offsets, DESTS):
        require(start + off + 4 + struct.unpack_from("<i", target, off)[0] == dest,
                "fold linked destination")
    return result


def check_parent(code, target, fields):
    require(fields == [dict(offset=o, kind=4, width=4, addend=-4) for o in CALLS],
            "parent relocation inventory")
    result = compare(code, target, fields)
    require(result["relocation_qualified"], "parent instruction mismatch")
    for off, (call, start, _, _) in zip(CALLS, FOLDS):
        require(target[off - 1] == 0xe8 and PARENT[0] + off + 4
                + struct.unpack_from("<i", target, off)[0] == start, "parent linked call")
    return result


def flip(data, i):
    return data[:i] + bytes([data[i] ^ 1]) + data[i+1:]


def measure():
    image = (ROOT / NODE).read_bytes()
    require(digest(image) == SHA, "wrong target")
    secs = {s["name"]: s for s in sections(image)}
    fdes = {r["start"]: r for r in eh_frame_records(image)[1]}
    dyn = {addr: value for addr, kind, value in relocations(section(image, secs[".rela.dyn"]))
           if kind == 8}
    require({TREE_NEXT, RANGE, UNWRAP} <= fdes.keys() and dyn[PANIC] == UNWRAP, "helpers")
    require(fdes[PARENT[0]]["end"] == PARENT[1], "parent FDE")
    delta = secs[".text"]["offset"] - secs[".text"]["address"]
    for caller in CALLERS:
        require(image[caller+delta] == 0xe8 and caller + 5
                + struct.unpack_from("<i", image, caller+delta+1)[0] == PARENT[0], "caller")
    for va, text in FLAGS.items():
        want = bytes.fromhex(text.replace(" ", ""))
        require(image[va+delta:va+delta+len(want)] == want, "flag sequence")
    for _, start, end, _ in FOLDS:
        require(fdes[start]["end"] == end, "fold FDE")
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    require(version.startswith("rustc 1.95.0 ") and "LLVM version: 22.1.2" in version
            and "host: x86_64-unknown-linux-gnu" in version, "toolchain")
    target = image[PARENT[0]+delta:PARENT[1]+delta]

    objs, code, raw, fields, sym = build()
    again = build()
    built, bindings = folds(objs, raw)
    require((code, fields) == again[1:4:2] and built == folds(again[0], again[2])[0],
            "rebuild drift")
    result = check_parent(code, target, fields)
    fold_rows = []
    for (call, start, end, role), (fcode, ffields), off in zip(FOLDS, built, CALLS):
        ftarget = image[start+delta:end+delta]
        fres = check_fold(fcode, ftarget, ffields, start, 210 if "left" in role else 206)
        fold_rows.append(dict(function=role, start=start, end=end, call=call,
                              parent_relocation_offset=off, source_body_sha256=digest(fcode),
                              target_body_sha256=digest(ftarget), **fres))
    for i, (fcode, ffields) in enumerate(built):
        for j, (_, start, end, role) in enumerate(FOLDS):
            if i != j:
                try:
                    check_fold(fcode, image[start+delta:end+delta], ffields, start,
                               210 if "left" in role else 206)
                except ValueError:
                    continue
                raise ValueError(f"fold {i} accepted as {role}")

    rejected = []
    shifted = image[PARENT[0]+delta+1:PARENT[1]+delta+1]
    swapped = [dict(f) for f in fields]
    swapped[0]["offset"], swapped[1]["offset"] = swapped[1]["offset"], swapped[0]["offset"]
    controls = [
        ("short source", code[:-1], target, fields),
        ("instruction", flip(code, 0), target, fields),
        ("flag copy", flip(code, 0x44), target, fields),
        ("shifted target", code, shifted, fields),
        ("call destination", code, flip(target, CALLS[2]), fields),
        ("missing relocation", code, target, fields[1:]),
        ("swapped call fields", code, target, swapped),
    ]
    for label, src, dst, rel in controls:
        try:
            check_parent(src, dst, rel)
        except ValueError:
            rejected.append(label)
        else:
            raise ValueError(f"accepted {label}")
    builds = []
    for label, units, layout in [
            ("returning Entries directly", UNITS, dict(wrapper=False)),
            ("own module, 9 codegen units", UNITS, dict(colocate=False)),
            ("own module, 16 codegen units", 16, dict(colocate=False)),
            ("colocated, 16 codegen units", 16, {})]:
        _, other, _, ofields, _ = build(units, **layout)
        require(other != code, f"{label} reproduces the parent")
        try:
            check_parent(other, target, ofields)
        except ValueError:
            rejected.append(label)
        else:
            raise ValueError(f"accepted {label}")
        builds.append(dict(build=label, source_bytes=len(other),
                           closure_address_argument=b"\x48\x8d\x74\x24\x07" in other,
                           source_body_sha256=digest(other)))
    record = dict(function="compare_leverage", start=PARENT[0], end=PARENT[1],
                  fde=fdes[PARENT[0]], file_offset=PARENT[0]+delta, callers=CALLERS,
                  source_offset=0, source_body_sha256=digest(code),
                  target_body_sha256=digest(target), relocations=fields,
                  linked_operands=[hex(start) for _, start, _, _ in FOLDS],
                  flag_sequences={hex(k): v for k, v in FLAGS.items()},
                  rejected=rejected, **result)
    return code, dict(work_item=HERE.name, target=NODE, target_sha256=SHA,
                      compiler=version, build=[*RUSTC, "-C", f"codegen-units={UNITS}", "probe.rs"],
                      symbol_bindings=dict(parent=sym[4], folds=bindings),
                      layout="generated probe crate; margin_comparison.rs items appended "
                             "to margin_resolver.rs, imports merged, tests excluded",
                      sources={p: digest((ROOT / p).read_bytes()) for p in INPUTS},
                      records=[record], folds_in_same_build=fold_rows,
                      other_builds=builds)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    code, doc = measure()
    for name, content in [("source.hex", code.hex() + "\n"),
                          ("records.json", json.dumps(doc, indent=2) + "\n")]:
        if args.write:
            (HERE / name).write_text(content, encoding="utf-8")
        require((HERE / name).read_text(encoding="utf-8") == content, f"{name} drift")
    r, = doc["records"]
    print(HERE.name, SHA, "two identical builds,", UNITS, "codegen units")
    print(hex(r["start"]), r["bytes"], "bytes,", r["raw_equal_bytes"], "raw equal,",
          r["equal_non_relocation_bytes"], "equal outside relocations, rejected", r["rejected"])
    for f in doc["folds_in_same_build"]:
        print(" fold", hex(f["start"]), f["function"], f["bytes"], "bytes,",
              f["equal_non_relocation_bytes"], "equal outside relocations")
    for b in doc["other_builds"]:
        print(" control", b["build"] + ":", b["source_bytes"], "bytes, closure address",
              b["closure_address_argument"])

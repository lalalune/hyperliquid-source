"""Reconstruct RawVec growth across the original #115 sysroot and crate censuses."""
import argparse
from collections import defaultdict
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
R = runpy.run_path(str(HERE.parent / "RE-002-node115-sort-reverse-link" / "rebuild.py"))
V, A, C = R["V"], R["A"], R["C"]
require, digest = A["require"], A["digest"]
PACKETS = {
    "collections-monomorph-census": "coll-w12",
    "thinlto-wave2-census": "w2-thinlto",
    "thinlto-wave3-census": "w3-thinlto-rust-alloc",
    "thinlto-wave4-census": "w4-thinlto-rust-alloc",
    "thinlto-wave5-census": "w5-thinlto-rust-alloc",
    "wave13-monomorph-census": "w13-mono",
    "rust-vendor-wave5-census": "rust-vendor-w5-rust-alloc",
    "rust-vendor-wave8-census": "rust-vendor-w8-rust-alloc",
    "revm-alloy-wave18-census": "revm-w18",
    "zforks-wave2-byte-matches": "zforks-w2-rust-alloc",
    "thinlto-std-vendor-census": "thinlto",
    "std-census": "std",
}


def build(root, variant):
    harness = root / "harness"
    shutil.copytree(A["COLL"] / "harness", harness)
    shutil.copyfile(HERE / (variant + ".rs"), harness / "lib_coll/src/lib.rs")
    env = dict(os.environ, RUSTFLAGS="-C save-temps", CARGO_TARGET_DIR=str(root / "build"))
    env.setdefault("CARGO_BUILD_JOBS", "4")
    subprocess.run(["cargo", "+1.95.0", "build", "--manifest-path", harness / "Cargo.toml",
                    "--release", "--target", "x86_64-unknown-linux-gnu", "--offline", "--locked"],
                   env=env, check=True)
    return root / "build/x86_64-unknown-linux-gnu/release/deps"


def templates(deps):
    result = {}
    for path in sorted(deps.glob("*hl_w12_coll*.rcgu.o.rcgu.o")):
        obj = path.read_bytes()
        if not obj.startswith(b"\x7fELF") or b"raw_vec" not in obj:
            continue
        selected = {}
        for names, raw, fields in C["object_functions_xindex"](obj):
            for name in names:
                if "raw_vec" in name and any(fn in name for fn in ("8grow_one", "11finish_grow", "14grow_amortized")):
                    selected[re.sub(r"\.llvm\.\d+$", "", name)] = raw, fields
        if not selected:
            continue
        named = A["names_by_function"](obj, selected)
        missing = {n for n, fields in named.items() if any(not f[3] for f in fields)}
        local = R["local_sections"](obj, missing | {"unlikely." + n for n in missing}) if missing else {}
        local = {(n.removeprefix("unlikely."), p): s.removeprefix("unlikely.") for (n, p), s in local.items()}
        for name, refs in named.items():
            raw, fields = selected[name]
            require([f[:3] for f in refs] == sorted(fields), "compiler relocation shape")
            named_fields = [(p, k, a, s or local[name, p]) for p, k, a, s in refs]
            key = digest(raw)
            require(key not in result, "duplicate RawVec template")
            result[key] = (name, raw, named_fields)
    return result


def cohort(objects):
    hashes, rows = {}, {}
    previous = json.loads((V["HERE"] / "linked-comparison.json").read_bytes())
    deferred = {r["id"] for r in previous["deferred"]}
    require(len(deferred) == 7, "previous growth negatives")
    for packet, prefix in PACKETS.items():
        directory = HERE.parent / ("RE-002-node115-" + packet)
        evidence = (directory / ("records.json" if packet.startswith("zforks") else "census.json")).read_bytes()
        hashes[packet] = digest(evidence)
        doc = json.loads(evidence)
        source_archive = (directory / "bodies.bin").read_bytes()
        for row in doc.get("records", doc.get("windows")):
            va = row["start"]
            key = f"node115-{prefix}-{va:x}"
            name = row.get("source_symbol", row.get("symbol"))
            length = row["end"] - va
            if prefix == "coll-w12":
                use = key in deferred
            elif prefix in ("std", "thinlto"):
                use = "raw_vec" in name and any(k in name for k in ("8grow_one", "11finish_grow", "14grow_amortized"))
            elif prefix == "w4-thinlto-rust-alloc":
                use = name.startswith(V["FINISH"]) and length == 206
            else:
                use = name.startswith(V["RAW"]) and length == 100
            if not use:
                continue
            require(row.get("id", key) == key and va not in rows, "original window identity")
            offset = row.get("source_body_offset", row.get("source_offset"))
            source = source_archive[offset:offset + length]
            sym, raw, fields = objects[row["source_body_sha256"]]
            require(source == raw and digest(raw) == row["source_body_sha256"], "unlinked source mismatch")
            require([f[:3] for f in fields] == [(f["offset"], f.get("type", f.get("kind")), f["addend"])
                                                for f in row["relocations"]], "different compiler fields")
            rows[va] = (key, row, sym, raw, fields)
    require(len(rows) == 75 and deferred <= {r[0] for r in rows.values()}, "selected cohort changed")
    return hashes, rows


def place(tpl, va, bindings):
    name, raw, fields = tpl
    code = bytearray(raw)
    for pos, kind, addend, ref in fields:
        require(kind in (4, 9) and addend == -4 and raw[pos:pos + 4] == bytes(4),
                f"unsupported compiler relocation for {name}")
        struct.pack_into("<i", code, pos, bindings[ref] + addend - va - pos)
    return bytes(code)


def generate(reserve, push, cc):
    node = R["S"]["NODE"].read_bytes()
    require(digest(node) == A["TARGET"], "target SHA-256")
    common = templates(reserve)
    alternate, = [tpl for tpl in templates(push).values() if tpl[0].startswith(V["FINISH"])]
    base, = [tpl for tpl in common.values() if tpl[0] == alternate[0]]
    require(len(base[1]) == 233 and len(alternate[1]) == 206 and
            [f[3] for f in base[2]] == [f[3] for f in alternate[2]], "finish_grow variants")
    objects = {**common, digest(alternate[1]): alternate}
    hashes, rows = cohort(objects)
    wrapper = A["rallocx_wrapper"](reserve, cc)
    fixed, allocators, slots, frames, body, read = V["target"](node, wrapper)
    _, unique_slot, _ = R["S"]["index_node"](node)
    fixed.update({s: unique_slot(s) for s in ("malloc", "realloc")})
    eligible = defaultdict(list)
    anchors = {}
    for h, tpl in objects.items():
        name, raw, fields = tpl
        if "11finish_grow" not in name or any(f[3] not in fixed for f in fields):
            continue
        require(all(f[1] == 9 for f in fields), "allocator calls must use GOT slots")
        for va, end in frames.items():
            if end - va == len(raw) and place(tpl, va, fixed) == body(va):
                eligible[name].append(va)
                anchors[va] = h
    require(len(eligible[base[0]]) == 41 and len(anchors) == 44, "complete helper count")

    # The system allocator's intermediate call is fully resolvable. The gimli helper
    # is usable only as an independent source attribution for two outer callers.
    deferred, qualified = [], {}
    for va, (key, row, name, raw, fields) in rows.items():
        if "14grow_amortized" not in name:
            continue
        (_, kind, _, dest), = fields
        if kind == 4:
            target, = eligible[dest]
            require(place((name, raw, fields), va, {dest: target}) == read(row), "system allocator")
        else:
            require(kind == 9 and name.endswith("_5gimli") and not eligible[dest], "unexpected unresolved helper")
            candidates = [v for v, end in frames.items() if end - v == len(raw)
                          and C["compare"](raw, body(v), row["relocations"])["relocation_qualified"]]
            require(candidates == [va], "ambiguous gimli grow_amortized")
            qualified[name] = dict(va=va, id=key, source_sha256=digest(raw), target_sha256=digest(read(row)))
            deferred.append(key)
        eligible[name].append(va)

    archive, records, selected = bytearray(), [], {}
    for va, (key, row, name, raw, fields) in sorted(rows.items()):
        if key in deferred:
            continue
        tpl = name, raw, fields
        bindings = fixed.copy()
        variable = {s for _, _, _, s in fields if s not in fixed}
        if variable:
            callee, = variable
            (_, kind, _, _), = [f for f in fields if f[3] == callee]
            order = sorted((abs(q - va), q) for q in eligible[callee])
            require(order and (len(order) == 1 or order[0][0] < order[1][0]), "ambiguous nearest copy")
            address = order[0][1]
            if kind == 9:
                address, = slots[address]
            method = "nearest complete finish_grow" if len(order) > 1 else "unique callee"
            wrong = order[1][1] if len(order) > 1 else fixed["memcmp"] if kind == 9 else next(iter(anchors))
            if wrong == address:
                wrong = next(a for a in anchors if a != address)
        else:
            require(va in anchors, "unconfirmed allocator helper")
            callee = fields[0][3]
            address, wrong = fixed[callee], fixed["memcmp"]
            method = "allocator slots"
        bindings[callee] = address
        code = place(tpl, va, bindings)
        control = place(tpl, va, {**bindings, callee: wrong})
        if "target_body_sha256" in row:
            native = read(row)
        else:
            require(key.startswith("node115-revm-w18-") and frames[va] == row["end"], "target FDE extent")
            native = body(va)
            require(C["compare"](raw, native, row["relocations"])["relocation_qualified"],
                    "Wave 18 original comparison changed")
        require(code == native and control != native, f"raw comparison or control failure at {va:#x}")
        records.append(dict(id=key, offset=len(archive), length=len(code), sha256=digest(code),
                            dependency=row["dependency"], source_symbol=name, source_body_sha256=digest(raw),
                            before_raw_equal_bytes=sum(a == b for a, b in zip(raw, native)), method=method,
                            binding=address, wrong_binding=wrong,
                            wrong_binding_mismatches=sum(a != b for a, b in zip(control, native))))
        archive.extend(code)
        selected[digest(raw)] = dict(symbol=name, fields=fields)
    require(len(records) == 74 and deferred == ["node115-thinlto-177256f"], "comparison counts")
    selected[digest(base[1])] = dict(symbol=base[0], fields=base[2])
    report = dict(target_sha256=A["TARGET"], census_hashes=hashes, bytes=len(archive),
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records),
                  linked_sha256=digest(archive), source_templates=selected, fixed_bindings=fixed,
                  allocator_helpers=allocators, rallocx_object_sha256=digest(wrapper), finish_grow=anchors,
                  qualified_only=qualified, deferred=deferred, records=records)
    return {"linked-code.bin": bytes(archive),
            "linked-comparison.json": (json.dumps(report, indent=2) + "\n").encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reserve-deps", type=Path)
    parser.add_argument("--push-deps", type=Path)
    parser.add_argument("--cc", default="gcc")
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        reserve = args.reserve_deps or build(Path(tmp) / "reserve", "reserve")
        push = args.push_deps or build(Path(tmp) / "push", "push")
        result = generate(reserve.resolve(), push.resolve(), args.cc)
    for name, data in result.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, f"{name} differs")
        print(digest(data), name)


if __name__ == "__main__":
    main()

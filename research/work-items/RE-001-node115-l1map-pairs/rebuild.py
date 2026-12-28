"""Build the two branches of #115 L1Map entry dispatch with the same Rust type definitions."""
import argparse
from collections import defaultdict
from itertools import product
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ENTRIES = runpy.run_path(str(HERE.parent / "RE-001-node115-l1map-entries/rebuild.py"))
NAME, PREV, LIFE, MD, only, sha, require, read_va, name, relocate = (
    ENTRIES[k] for k in ("NAME", "PREV", "LIFE", "MD", "only", "sha", "require", "read_va",
                         "name", "relocate"))
W5 = HERE.parent / "RE-001-node115-foundation-l1-map-byte-matches/lib.rs"
W20 = HERE.parent / "RE-012-node115-wave20-fp-base-node-forks-census/harness/src/lib.rs"
L1 = ROOT / "src/node115-base/src/l1_map.rs"
HEADER = """#![allow(dead_code, non_snake_case, non_camel_case_types, unused_imports)]
#![forbid(unsafe_code)]
use std::{hint::black_box, collections::{BTreeMap, VecDeque}};
"""


def build(out):
    # Use the two historical sets of layout carriers verbatim. Force queue
    # growth in the shared crate before instantiating the entry methods.
    a, b = W5.read_text(encoding="utf-8"), W20.read_text(encoding="utf-8")
    keys = re.findall(r"^inst!\(\w+, (.+)\);", a, re.M) + re.findall(r"^// \((.+)\)", b, re.M)
    require(len(keys) == 59, "carrier list")
    owner = HEADER + f'#[path="{L1}"] pub mod l1;\npub use l1::L1Map;\n'
    owner += a[a.index("// Minimal layout"):a.index("macro_rules!")]
    owner += b[b.index("use std::cell::Cell;"):b.index("// ([")]
    owner += "\npub fn retain() {\n"
    probe = HEADER + """#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use owner::*;
""" + f'#[cfg(dispatch)] #[path="{W5}"] mod l1;\n'
    probe += "fn main() {\n    black_box(owner::retain as *const ());\n"
    for kv in keys:
        owner += f"    black_box(VecDeque::<({kv})>::push_back as *const ());\n"
        probe += f"    black_box(l1::Entry::<{kv}>::or_insert as *const ());\n"
        if "NonZeroU64" not in kv:
            probe += f"    black_box(l1::Entry::<{kv}>::or_default as *const ());\n"
    out.mkdir(exist_ok=True, parents=True)
    (out / "owner.rs").write_text(owner + "}\n", encoding="utf-8")
    (out / "probe.rs").write_text(probe + "}\n", encoding="utf-8")
    subprocess.run(["cargo", "+1.95.0", "build", "--manifest-path", NAME["HERE"] / "Cargo.toml",
                    "--locked", "--offline", "--release", "--target-dir", out, "-p", "tikv-jemallocator"],
                   cwd=ROOT, check=True)
    deps = out / "release/deps"
    jem = only(deps.glob("libtikv_jemallocator-*.rlib"))
    rust = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Crelocation-model=pic",
            "-Coverflow-checks=off"]
    subprocess.run([*rust, "-Ccodegen-units=16", "--out-dir", out, "--crate-type=rlib",
                    "-Cembed-bitcode=yes", out / "owner.rs"], cwd=ROOT, check=True)
    shared = [*rust, "-L", f"dependency={deps}", "--extern", f"tikv_jemallocator={jem}",
              "--extern", f"owner={out}/libowner.rlib", out / "probe.rs"]
    subprocess.run([*shared, "-Ccodegen-units=1", "--cfg=dispatch", "-Clto=off", "--emit=obj",
                    "-o", out / "dispatch.o"], cwd=ROOT, check=True)
    subprocess.run([*shared, "-Ccodegen-units=16", "-Clto=thin", "-Csave-temps", "--out-dir", out],
                   cwd=ROOT, check=True)


# Each reference is a separate entry path with the same two collection calls
# and source location. The helper search radius is fixed before matching.
WITNESSES = [(0x2424a20, 0x2424aee, 0x2424b99, 0x2424be2),
             (0x3f14dc0, 0x3f14e52, 0x3f14ec2, 0x3f14f01),
             (0x4da3d30, 0x4da3e37, 0x4da3e60, 0x4da3eaa)]
TREE = "12insert_entry"
RING = "10insert_mut"
RADIUS = 65536


def witnesses(image, frames, links):
    groups = []
    for va, tree, ring, panic in WITNESSES:
        raw = read_va(image, va, frames[va]["end"]-va)
        ins = {i.address: i for i in MD.disasm(raw, va)}
        group = dict(start=va, sha256=sha(raw))
        for label, pc in [(TREE, tree), (RING, ring)]:
            i = ins[pc]
            require(i.mnemonic == "call" and i.bytes[0] == 0xe8 and i.operands[0].imm in frames,
                    "witness direct call")
            group[label] = i.operands[0].imm
        for pc, reg, label in [(panic, "rdi", "message"), (panic+7, "rdx", "Location")]:
            i = ins[pc]
            require(i.mnemonic == "lea" and i.op_str.startswith(reg + ", [rip"), "witness data")
            group[label] = pc + i.size + i.disp
        i = ins[panic+19]
        group["expect"] = i.address + i.size + i.disp
        loc = group["Location"]
        require(read_va(image, group["message"], len(ENTRIES["TEXT"])) == ENTRIES["TEXT"]
                and read_va(image, links[loc], 24) == ENTRIES["PATH"]
                and read_va(image, loc+8, 16) == struct.pack("<QII", 24, 64, 17)
                and i.bytes[:2] == b"\xff\x15" and links[group["expect"]] == 0x1680bd0,
                "entry bounds check")
        groups.append(group)
    return groups


def source_index(out):
    dispatch = NAME["Object"]((out / "dispatch.o").read_bytes())
    roots, bodies = defaultdict(list), defaultdict(list)
    for sym in dispatch.syms:
        if sym[1] == 2 and sym[2] and sym[4] and "18Entry$LT$" in sym[0] and (
                "10or_default17h" in sym[0] or "9or_insert17h" in sym[0]):
            raw = dispatch.symbol_bytes(sym)
            require(sym[3] == 0 and raw == dispatch.section(sym[2]), "whole dispatch section")
            roots[sha(raw)].append(sym)
    for path in sorted(out.glob("probe.probe.*.rcgu.o")):
        obj = NAME["Object"](path.read_bytes())
        for s in obj.syms:
            if s[1] == 2 and s[2] and s[4] and (("5btree" in s[0] and TREE in s[0]) or RING in s[0]):
                require(not s[3] and s[4] == len(obj.section(s[2])), "whole helper")
                bodies[s[0].split(".llvm.")[0]].append((obj, s))
    return dispatch, roots, bodies


def profile(image, frame, obj, sym, links):
    rec = LIFE["program_frames"](image, frame, obj, sym)
    src, dst = (bytes.fromhex(rec[k]) for k in ("source_cie", "target_cie"))
    if not frame["lsda"]:
        require(src == dst, "simple CIE")
        return rec
    eh = obj.by_name[".eh_frame"]
    rels = {off: (kind, add, ref) for off, kind, add, ref in obj.rels(eh)}
    field = only(p for p, (k, ad, ref) in rels.items() if (k, ad, ref[2]) == (2, 0, sym[2]))
    cie = field - 4 - struct.unpack_from("<I", obj.section(eh), field-4)[0]
    k, ad, ref = rels[cie+19]
    require((k, ad, name(obj, ref)) == (2, 0, "DW.ref.rust_eh_personality"), "personality encoding")
    slot = frame["cie"] + 19 + struct.unpack_from("<i", dst, 19)[0]
    off, op, shift, func = only(obj.rels(ref[2]))
    require((off, op, shift, name(obj, func)) == (0, 1, 0, "rust_eh_personality")
            and src == dst[:19]+bytes(4)+dst[23:] and links[slot] == 0x5cad7b0, "personality")
    k, ad, ref = rels[field+9]
    table = obj.section(ref[2])
    require((k, ad, ref[3]) == (2, 0, 0) and not obj.rels(ref[2]) and len(table) > 0
            and read_va(image, frame["lsda"], len(table)) == table, "LSDA bytes")
    rec.update(lsda_bytes=table.hex(), personality_slot=slot)
    return rec


def helper_fields(obj, sym):
    result = []
    for p, kind, add, ref in obj.rels(sym[2]):
        require(kind in (2, 4, 9) and add == -4, "helper rel32")
        label = name(obj, ref).split(".llvm.")[0]
        label = re.sub(r"(anon\.)[0-9a-f]{32}", "anon.unit", label)
        result.append(dict(offset=p, width=4, kind=kind, addend=add, symbol=label))
    return result


def plans(obj, sym, group):
    specs = []
    for p, kind, add, ref in obj.rels(sym[2]):
        label = name(obj, ref)
        f = dict(offset=p, kind=kind, addend=add, width=4)
        if kind == 4:
            role = only(x for x in (TREE, RING) if x in label)
            f.update(symbol=label)
        elif kind == 2:
            value = obj.section(ref[2])
            if value == ENTRIES["TEXT"]:
                role = "message"
            else:
                require(len(value) == 24 and label.startswith(".data.rel.ro"), "source location")
                n, line, col = struct.unpack_from("<QII", value, 8)
                off, op, shift, path = only(obj.rels(ref[2]))
                start = path[3]+shift
                require((off, op) == (0, 1) and obj.section(path[2])[start:start+n].decode() == str(W5),
                        "source file")
                role = "Location"
                f.update(line=line, column=col)
        else:
            require(kind == 9 and label.endswith("13expect_failed"), "expect symbol")
            role = "expect"
        f.update(role=role)
        if kind != 4:
            f.update(destination=group[role])
        specs.append(f)
    require(sorted(f["role"] for f in specs) == sorted([TREE, RING, "message", "Location", "expect"]),
            "entry operand set")
    return specs


def census():
    rows = []
    for path in ENTRIES["CENSUSES"]:
        doc = json.loads((HERE.parent / path).read_bytes())
        require(doc["target"]["sha256"] == PREV["DIGEST"], "old digest")
        paired = {w["start"]: w for w in doc.get("windows", [])}
        for q in doc["records"]:
            if q.get("component", "foundation") != "foundation":
                continue
            role = q.get("role", q.get("label"))
            if "or_insert" not in role and "or_default" not in role:
                continue
            a = q["start"]
            w = paired.get(a, q)
            rows.append(dict(id=w.get("id", f"node115-fp-w5-foundation-{a:x}"),
                             start=a, end=q["end"], target=w["target_body_sha256"],
                             source=q["source_body_sha256"], role="or_insert" if "or_insert" in role else "or_default"))
    return sorted(rows, key=lambda x: x["start"])


def run(out):
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha(image) == PREV["DIGEST"], "node #115 digest")
    links = PREV["relative_relocations"](image)
    frames = {f["start"]: f for f in PREV["fde_extents"](image)[1] if f["section"] == ".text"}
    by_size = defaultdict(list)
    for a, f in frames.items():
        by_size[f["end"]-a].append(a)
    groups = witnesses(image, frames, links)
    obj, roots, helpers = source_index(out)
    dispatch = census()
    print(f"{len(dispatch)} input FDEs, {len(roots)} distinct source shapes, {len(helpers)} helper symbols",
          flush=True)
    require(len(dispatch) == 107 and len(helpers) == 118, "cohort")
    excluded = {r["start"] for r in dispatch}
    require(not excluded.intersection(g["start"] for g in groups), "disjoint witnesses")
    cache, methods, callees, rejected = {}, [], {}, []
    independent, searched, sources, code = bytearray(), bytearray(), bytearray(), bytearray()

    def possible(label, near):
        if (label, near) in cache:
            return cache[label, near]
        owner, sym = only(helpers[label])
        raw = owner.symbol_bytes(sym)
        fields = helper_fields(owner, sym)
        options = []
        for a in by_size[len(raw)]:
            if a in excluded or abs(a-near) > RADIUS:
                continue
            actual = read_va(image, a, len(raw))
            if PREV["compare"](raw, actual, fields)["relocation_qualified"]:
                options.append(a)
        cache[label, near] = sorted(options)
        return sorted(options)

    def save_helper(label, va):
        owner, sym = only(helpers[label])
        raw = owner.symbol_bytes(sym)
        fields = helper_fields(owner, sym)
        native = read_va(image, va, len(raw))
        result = PREV["compare"](raw, native, fields)
        require(result["relocation_qualified"] and frames[va]["end"] == va+len(raw), "paired helper")
        if va in callees:
            require(callees[va]["source_body_sha256"] == sha(raw), "shared callee")
            return
        require(not PREV["compare"](bytes([raw[0]^1])+raw[1:], native, fields)["relocation_qualified"],
                "helper opcode")
        require(not PREV["compare"](raw, read_va(image, va+1, len(raw)), fields)["relocation_qualified"],
                "shifted helper")
        callees[va] = dict(start=va, end=va+len(raw), symbol=label, source_offset=len(code),
                           source_body_sha256=sha(raw), target_sha256=sha(native), relocations=fields,
                           comparison=result, unwind=profile(image, frames[va], owner, sym, links))
        code.extend(raw)

    for q in dispatch:
        a = q["start"]
        require(frames[a]["end"] == q["end"], "root extent")
        group = min(groups, key=lambda g: abs(a-g["start"]))
        require(abs(a-group["start"]) < RADIUS, "witness range")
        # Preserve all aliases. Two layouts can give identical dispatch bytes
        # and different helper definitions, including different drop paths.
        options, attempts = {}, []
        for sym in sorted(roots[q["source"]]):
            if q["role"]+"17h" not in sym[0]:
                continue
            specs = plans(obj, sym, group)
            branches = [f for f in specs if f["kind"] == 4]
            pairs = [possible(f["symbol"], group[f["role"]]) for f in branches]
            attempts.append(dict(symbol=sym[0], choices=pairs))
            for targets in product(*pairs):
                options.setdefault(targets, (sym, specs))
        require(attempts, f"missing Rust root {a:#x}")
        # All possible bindings are fixed before reading the root.
        native = read_va(image, a, q["end"]-a)
        require(sha(native) == q["target"], "root digest")
        winners = []
        for targets, (sym, specs) in sorted(options.items()):
            it = iter(targets)
            fields = [dict(f, destination=next(it)) if f["kind"] == 4 else f for f in specs]
            raw = obj.symbol_bytes(sym)
            linked = relocate(raw, a, fields)
            if linked == native:
                winners.append((sym, fields, linked))
        if not winners:
            rejected.append(dict(id=q["id"], trials=len(options), attempts=attempts))
            continue
        sym, fields, linked = only(winners)
        raw = obj.symbol_bytes(sym)
        for f in fields:
            if f["kind"] == 4:
                save_helper(f["symbol"], f["destination"])
        negative = []
        for j, f in enumerate(fields):
            bad = list(fields)
            bad[j] = dict(f, destination=f["destination"]+8)
            result = PREV["compare"](relocate(raw, a, bad), native, fields)
            require(result["relocation_qualified"] and not result["raw_equal"], "operand control")
            negative.append(result["raw_difference_offsets"])
        target = independent if len(options) == 1 else searched
        rec = dict(id=q["id"], start=a, symbol=sym[0], length=len(raw), witness=group["start"],
                   trials=len(options), attempts=attempts, offset=len(target), source_offset=len(sources),
                   fields=fields, source_sha256=sha(raw), sha256=sha(linked),
                   wrong_binding_mismatches=negative, comparison=PREV["compare"](raw, native, fields),
                   unwind=profile(image, frames[a], obj, sym, links))
        methods.append(rec)
        sources.extend(raw)
        target.extend(linked)

    print(f"{len(methods)} exact pairs, {len(rejected)} excluded, {len(callees)} distinct callees")
    print(f"One candidate {sum(q['trials']==1 for q in methods)} roots, {len(independent)} bytes")
    print(f"Multiple candidates {sum(q['trials']>1 for q in methods)} roots, {len(searched)} bytes")
    print(f"Helper bytes {len(code)}, qualified with their own relocation masks")
    require(len(methods) == 68 and len(callees) == 134, "paired dispatch")
    result = dict(target_sha256=sha(image), witnesses=groups, radius=RADIUS,
                  compiler=subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).strip(),
                  inputs={str(f.relative_to(ROOT)): sha(f.read_bytes())
                          for f in (W5, W20, L1, NAME["HERE"] / "Cargo.lock")},
                  linked_sha256=sha(independent), finite_sha256=sha(searched), source_sha256=sha(sources),
                  helpers_sha256=sha(code), entries=methods, records=list(callees.values()), rejected=rejected)
    for path, raw in zip(ARCHIVES, (independent, searched, sources, code), strict=True):
        (out / path).write_bytes(raw)
    (out / "linked-comparison.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return result


ARCHIVES = ("linked-code.bin", "finite-code.bin", "unlinked.bin", "helpers.bin")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build_dir", type=Path)
    dest = parser.parse_args().build_dir.resolve()
    build(dest)
    result = run(dest)
    NAME["verify_replay"](json.loads((HERE / "linked-comparison.json").read_bytes()), result)
    for archive in ARCHIVES:
        require((HERE / archive).read_bytes() == (dest / archive).read_bytes(), archive)
    print("All four compiler archives and the complete comparison reproduced")

#!/usr/bin/env python3
"""RE-010. HIP-3 liquidator transfer at arm 82 of the #115 switches."""
import argparse
import csv
import importlib.util
import json
import os
import struct
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SWITCH = HERE.parent / "RE-010-node115-dispatch-switches"
BASE = HERE.parent / "RE-010-node115-action-dispatch-logic-byte-matches/harness"
SPEC = importlib.util.spec_from_file_location("dispatch_switches_115", SWITCH / "verify.py")
d = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(d)
require = d.require

ARMS = (82,)
CRATES = ("ad_val_ref", "timed_ref")
RESOLVER_ARGS = ["--crate-name", "resolver", "--edition", "2021", "--crate-type", "rlib",
             "-Copt-level=3", "-Coverflow-checks=yes", "resolver.rs", "-o", "libresolver.rlib"]
FLAGS = ["--crate-type", "bin", "--edition", "2021",
         "--emit=obj", "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=16", "-Clto=thin"]
CARGO = ["cargo", "+1.95.0", "build", "--locked", "--release", "--offline", "-p", "ad_val_ref"]
INPUTS = ["Cargo.toml", "Cargo.lock", "ad_val_ref/Cargo.toml", "ad_val_ref/src/main.rs",
          "ad_val_ref/src/other.rs", "eq_lib/Cargo.toml", "eq_lib/src/lib.rs"]


def inputs():
    return {"resolver.rs": (HERE / "resolver.rs").read_bytes(),
            "main.rs": (HERE / "main.rs").read_bytes(),
            "other.rs": (BASE / "ad_val_ref/src/other.rs").read_bytes()}


def roots():
    yield "ad_val_ref", "central", 82, "route_82"
    yield "ad_val_ref", "direct", 82, "inner_82"
    yield "ad_val_ref", "process", 82, "process"
    yield "timed_ref", "timed", 82, "inner_82"
    yield "timed_ref", "timed_process", 82, "process"


def compile_handlers(deps):
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    if deps is None:
        target = work / HERE.name / "target"
        env = dict(os.environ, CARGO_TARGET_DIR=str(target))
        env.setdefault("CARGO_BUILD_JOBS", "2")
        subprocess.run(CARGO, cwd=BASE, env=env, check=True)
        deps = target / "release/deps"
    deps = deps.resolve()
    args = ["rustc", "+1.95.0", *FLAGS, "-L", f"dependency={deps}"]
    for crate in ("eq_lib", "indexmap", "tikv_jemallocator"):
        lib, = deps.glob(f"lib{crate}-*.rlib")
        args.extend(["--extern", f"{crate}={lib}"])

    found = {}
    for crate in CRATES:
        families = [name for c, _, _, name in roots() if c == crate]
        with tempfile.TemporaryDirectory(dir=work) as temp:
            out = Path(temp)
            for name, blob in inputs().items():
                (out / name).write_bytes(blob)
            subprocess.run(["rustc", "+1.95.0", *RESOLVER_ARGS], cwd=out, check=True)
            subprocess.run([*args, "--extern", "resolver=libresolver.rlib", "--crate-name", crate, "main.rs"],
                           cwd=out, check=True)
            for path in sorted(out.glob(f"{crate}.{crate}.*.rcgu.o")):
                obj = d.Object(path.read_bytes())
                for symbol, idx, value, size in obj.functions:
                    for name in families:
                        if not symbol.startswith(f"_ZN{len(crate)}{crate}{len(name)}{name}17h"):
                            continue
                        section = obj.sections[idx]["name"]
                        body = obj.data[section]
                        require(section == ".text." + symbol and value == 0 and size == len(body),
                                "function extent")
                        rel = [dict(offset=off, width=4, kind=kind, addend=addend, symbol=label)
                               for off, kind, label, addend in obj.relocations(section)]
                        require((crate, name) not in found, "duplicate root")
                        found[crate, name] = symbol, body, rel
    require(found.keys() == {(c, n) for c, _, _, n in roots()}, "missing Rust root")
    return found


def operands(code, base):
    fields = {}
    for ins in d.decode(code, base).values():
        if ins.mnemonic == "call" or (ins.mnemonic == "lea" and "rip" in ins.op_str):
            kind = 2 if ins.mnemonic == "lea" else 9 if ins.bytes[:2] == b"\xff\x15" else 4
            fields[ins.address + ins.size - 4 - base] = (kind, d.dest(ins))
    return fields


def check_extent(family, body, target, start):
    linked = list(operands(target, start).values())
    expected = {
        "central": (1542, 1636, [(4, 0x2a8ab70), (4, 0x4717440), (4, 0x3ed25b0),
                                 (9, 0x64dfb50), (9, 0x64dfb50), (9, 0x64e6a68),
                                 (4, 0x243d590), (4, 0x2c202b0), (4, 0x2c206b0), (4, 0x285e370),
                                 (4, 0x2443a40), (2, 0x6493b30), (9, 0x64df620),
                                 (4, 0x2474630), (9, 0x64df4c0), (4, 0x2474630),
                                 (4, 0x63f0a50), (9, 0x64df4c0)]),
        "direct": (282, 267, [(9, 0x64df480), (9, 0x64df508), (4, 0x2c675a0), (9, 0x64df498)]),
        "timed": (282, 267, [(9, 0x64df480), (9, 0x64df508), (4, 0x55e7a80), (9, 0x64df498)]),
    }
    for name, va in (("process", 0x2c3adf0), ("timed_process", 0x558e680)):
        expected[name] = (557, 550, [(9, 0x64df4a0), (9, 0x64df4a0), (9, 0x64e6a68),
                                     (4, va), (9, 0x64df4a0), (4, 0x63f0a50)])
    require((len(body), len(target), linked) == expected[family], "changed extent or operand")
    return dict(relocation_qualified=False, status="extent-mismatch",
                source_bytes=len(body), target_bytes=len(target))


def step_proof(ops):
    # The reversible multiply and rotate map the accepted inputs
    # bijectively to the possible quotients in [0, threshold).
    def constant(at, op, reg):
        ins = ops[at]
        require(ins.mnemonic == op and ins.op_str.startswith(reg + ", "), "constant operand")
        return int(ins.op_str.split(", ")[1], 0)

    for va, instr in [(0x2c6760d, "imul rax, rbp"), (0x2c6761f, "cmp rax, rcx"),
                      (0x2c67622, "jb 0x2c67668"), (0x2c67624, "mov word ptr [rbx], 0x19b")]:
        i = ops[va]
        require(i.mnemonic + " " + i.op_str == instr, "step predicate")
    multiplier = constant(0x2c67603, "movabs", "rax")
    rotate = constant(0x2c67611, "ror", "rax")
    bound = constant(0x2c67615, "movabs", "rcx")
    require(0 < rotate < 64 and multiplier & 1, "not invertible")
    modulus = 1 << 64
    odd = pow(multiplier, -1, modulus)
    step = odd << rotate
    require(step == 1_000_000_000, "step size")
    require((bound - 1) * step < modulus <= bound * step, "quotient range")
    require((bound - 1) << rotate < modulus, "rotation wraps")
    return dict(multiplier=hex(multiplier), inverse=odd, rotate=rotate,
                quotient_limit=bound, step=step)


def error_strings(image):
    arms = HERE.parent / "action-wire-error-display-115/arms.tsv"
    rows = {48: (0x7dbf5e, "Deposit amount cannot be zero."),
            49: (0x7dbf7c, "Withdrawal amount cannot be zero."),
            411: (0x7de542, "Must deposit or withdraw multiple of 1000 quote tokens")}
    found = {}
    with arms.open() as handle:
        for row in csv.DictReader(handle, delimiter="\t"):
            tag = int(row["tag"])
            if tag in rows:
                va, value = rows[tag]
                require(int(row["text_or_template_va"], 0) == va and row["kind"] == "str"
                        and int(row["text_len"]) == len(value), "error table")
                off = image.offset(va)
                require(image.blob[off:off+len(value)] == value.encode(), "error text")
                found[hex(tag)] = dict(address=hex(va), text=value)
    require(len(found) == 3, "error tags")
    return found


def slots(image, relative):
    resolved = {0x64df620: 0x1680cbf, 0x64df4c0: 0x1680cab, 0x64e6a68: 0x446af70,
                0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64df4a0: 0x635de30}
    for slot, target in resolved.items():
        require(relative.get(slot) == target, "wrong relative slot")
    imports = {0x64dfb50: "memcmp", 0x64df508: "memcpy", 0x64df9f8: "bcmp"}
    seen = set()
    for pos, kind, addend, symbol in image.relocations():
        if pos in imports:
            require(kind == 6 and addend == 0, "GLOB_DAT")
            sym = image.named[".dynsym"]["offset"] + symbol*24
            name = image.named[".dynstr"]["offset"] + struct.unpack_from("<I", image.blob, sym)[0]
            require(image.blob[name:name+len(imports[pos])+1] == imports[pos].encode() + bytes(1), "wrong import")
            seen.add(pos)
    require(seen == imports.keys(), "missing import")
    return {hex(k): hex(v) for k, v in resolved.items()} | {hex(k): v for k, v in imports.items()}



def function(image, start):
    _, end = image.exact_fde(start)
    return image.blob[image.offset(start):image.offset(start)+end-start]


def paired(image, start, timed, changes):
    # Compare two native bodies, including unchanged import and data destinations.
    a, b = function(image, start), function(image, timed)
    left, right = operands(a, start), operands(b, timed)
    require(len(a) == len(b) and left.keys() == right.keys(), "paired extents")
    require(set(changes) <= {dst for _, dst in left.values()}, "unused binding")
    mask = set()
    for at, (kind, dst) in left.items():
        require(right[at] == (kind, changes.get(dst, dst)), "timed destination")
        mask.update(range(at, at+4))
    require(all(x == y or i in mask for i, (x, y) in enumerate(zip(a, b, strict=True))),
            "paired instructions")
    return dict(start=start, timed=timed, direct_operands=left, timed_operands=right)


def check_sites(image, entry):
    tables, wanted = {}, {}
    with (HERE / "sites.tsv").open() as handle:
        for row in csv.DictReader(handle, delimiter="\t"):
            start, at = int(row["fde"], 0), int(row["address"], 0)
            sites = wanted.setdefault(start, {})
            require(at not in sites, "duplicate site")
            sites[at] = row["instruction"]
    starts = {va for va, _, _ in entry.values()}
    for start in sorted(starts | wanted.keys()):
        body = function(image, start)
        ops = d.decode(body, start)
        sites = wanted.get(start, {})
        for at, text in sites.items():
            ins = ops[at]
            require(f"{ins.mnemonic} {ins.op_str}".strip() == text, f"site {at:#x}")
        tables[hex(start)] = dict(end=start+len(body), sha256=d.digest(body), site_count=len(sites))
    return tables


def entries(image):
    arms = (SWITCH / "arms.tsv").read_text().splitlines()
    rows = {}
    for row in csv.DictReader(arms, delimiter="\t"):
        kind, index = row["switch"], int(row["index"])
        if index not in ARMS:
            continue
        call, va = int(row["call_va"], 0), int(row["callee_va"], 0)
        off = image.offset(call)
        ins = d.decode(image.blob[off:off+5], call)[call]
        require(ins.mnemonic == "call" and d.dest(ins) == va, "switch handler")
        rows[kind, index] = va, call, row["variant"]
    return rows


def verify(write=False, rebuild=False, deps=None):
    image = d.read_target(d.NODE.read_bytes())
    relative = image.relative()
    dynamic = slots(image, relative)
    entry = entries(image)
    require(set(entry) == {(f, i) for f in ("central", "direct", "timed") for i in ARMS}, "arms")
    sites = check_sites(image, entry)
    pairs = [paired(image, 0x285e370, 0x5349b70, {0x2c675a0: 0x55e7a80}),
             paired(image, 0x2c675a0, 0x55e7a80, {0x2c3adf0: 0x558e680})]
    for name, start, call in (("process", 0x2c675a0, 0x285e3ff),
                              ("timed_process", 0x55e7a80, 0x5349bff)):
        off = image.offset(call)
        ins = d.decode(image.blob[off:off+5], call)[call]
        require(ins.mnemonic == "call" and d.dest(ins) == start, "process link")
        entry[name, 82] = start, call, entry["direct", 82][2]
    proof = step_proof(d.decode(function(image, 0x2c675a0), 0x2c675a0))
    strings = error_strings(image)
    record_path, raw_path = HERE / "records.json", HERE / "rebuilt.hex"
    if write or rebuild or deps:
        objects = compile_handlers(deps)
    else:
        stored = json.loads(record_path.read_text())["records"]
        blob = bytes.fromhex(raw_path.read_text())
        objects = {}
        for r in stored:
            pos = r["source_offset"]
            objects[r["crate"], r["root"]] = (r["source_symbol"],
                                               blob[pos:pos+r["source_bytes"]], r["relocations"])
    raw, records = bytearray(), []
    for crate, family, index, root in roots():
        symbol, body, rel = objects[crate, root]
        va, call, variant = entry[family, index]
        name = family + "_" + variant
        _, end = image.exact_fde(va)
        target = image.blob[image.offset(va):image.offset(va)+end-va]
        metrics = check_extent(family, body, target, va)
        records.append(dict(crate=crate, family=family, index=index, name=name, root=root,
                            call=call, start=va, end=end, file_offset=image.offset(va),
                            target_body_sha256=d.digest(target), source_symbol=symbol,
                            source_body_sha256=d.digest(body), source_offset=len(raw),
                            source_bytes=len(body), relocations=rel,
                            linked_fields=operands(target, va),
                            comparison=metrics))
        print(name, hex(va), len(body), len(target), "extent mismatch, no credit")
        raw.extend(body)
    packet = dict(target_sha256=d.SHA, flags=FLAGS, resolver_args=RESOLVER_ARGS, crate_names=list(CRATES), cargo=CARGO,
                  harness_sha256={p: d.digest((BASE/p).read_bytes()) for p in INPUTS},
                  source_sha256={p: d.digest(b) for p, b in inputs().items()},
                  capstone=d.capstone.__version__, dynamic=dynamic, checked_sites=sites,
                  sites_sha256=d.digest((HERE / "sites.tsv").read_bytes()),
                  paired_bodies=pairs, step_proof=proof, error_strings=strings, records=records)
    for path, text in [(record_path, json.dumps(packet, indent=2) + "\n"),
                       (raw_path, "\n".join(raw[i:i+64].hex() for i in range(0, len(raw), 64)) + "\n")]:
        if write:
            path.write_text(text)
        else:
            require(path.read_text() == text, f"{path.name} differs")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--deps", type=Path, help="reuse a locked release/deps build")
    args = parser.parse_args()
    verify(args.write, args.rebuild, args.deps)

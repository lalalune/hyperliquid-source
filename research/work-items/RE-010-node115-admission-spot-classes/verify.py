#!/usr/bin/env python3
"""RE-010. Admission class sources and the two branches consuming them."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = HERE.parent / "RE-010-node115-action-dispatch-logic-byte-matches/harness"
SWITCH = HERE.parent / "RE-010-node115-dispatch-switches"
SPEC = importlib.util.spec_from_file_location("dispatch_switches_115", SWITCH / "verify.py")
d = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(d)
require = d.require

FLAGS = ["--edition", "2021", "-Copt-level=3", "-Coverflow-checks=yes",
         "--crate-name", "idx", "--crate-type", "bin", "-Ccodegen-units=16",
         "-Clto=thin", "--emit=obj"]
CARGO = ["cargo", "+1.95.0", "build", "--locked", "--release", "--offline", "-p", "ad_val_ref"]
ROOTS = {"class_token": (0x3c07600, 416, 0x2c207ab, 0x64e4ec8),
         "class_pair": (0x3c49e70, 462, 0x2c20816, 0x64e7a08)}
CHECK = 0x2c206b0
TABLE = 0x60a744


def inputs():
    return {"roots.rs": HERE / "roots.rs", "other.rs": HERE / "other.rs",
            "l1/src/spot_meta.rs": HERE / "l1/src/spot_meta.rs",
            "classes.rs": ROOT / "src/action-dispatch/src/spot_classes.rs"}


def compile_roots(deps):
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    if deps is None:
        target = work / HERE.name / "target"
        env = dict(os.environ, CARGO_TARGET_DIR=str(target))
        env.setdefault("CARGO_BUILD_JOBS", "2")
        subprocess.run(CARGO, cwd=BASE, env=env, check=True)
        deps = target / "release/deps"
    deps = deps.resolve()
    lib, = deps.glob("libindexmap-*.rlib")
    with tempfile.TemporaryDirectory(dir=work) as temp:
        out = Path(temp)
        for name, path in inputs().items():
            (out / name).parent.mkdir(parents=True, exist_ok=True)
            (out / name).write_bytes(path.read_bytes())
        subprocess.run(["rustc", "+1.95.0", *FLAGS, "-L", f"dependency={deps}",
                        "--extern", f"indexmap={lib}", "roots.rs"], cwd=out, check=True)
        found = {}
        for path in sorted(out.glob("idx.idx.*.rcgu.o")):
            obj = d.Object(path.read_bytes())
            for symbol, idx, value, size in obj.functions:
                for name in ROOTS:
                    if not symbol.startswith(f"_ZN3idx{len(name)}{name}17h"):
                        continue
                    section = obj.sections[idx]["name"]
                    body = obj.data[section]
                    require(section == ".text." + symbol and value == 0 and size == len(body),
                            "partial function")
                    rel = [dict(offset=off, width=4, kind=kind, addend=addend, symbol=label)
                           for off, kind, label, addend in obj.relocations(section)]
                    require(name not in found, "duplicate root")
                    found[name] = symbol, body, rel
        require(found.keys() == ROOTS.keys(), "missing Rust root")
        return found


def check_consumer(body, table, relative):
    ops = d.decode(body, CHECK)
    arms = [TABLE + x for x in struct.unpack("<5i", table)]
    require(arms == [0x2c2082b, 0x2c20806, 0x2c207a0, 0x2c208b3, 0x2c2081e], "key table")
    require(d.dest(ops[0x2c2077f]) == TABLE, "table base")
    for start, _, site, slot in ROOTS.values():
        require(ops[site].mnemonic == "call" and d.dest(ops[site]) == slot and
                relative.get(slot) == start, "wrong classifier slot")
    checks = {
        0x2c20737: "lea rax, [rsi + 0xd8]", 0x2c20746: "lea rax, [rsi + 0x90]",
        0x2c207a0: "mov rdi, qword ptr [rsp + 0xc0]", 0x2c207b1: "test al, al",
        0x2c207b3: "jne 0x2c208b3", 0x2c207f9: "mov r14b, 1",
        0x2c20806: "test cl, 1", 0x2c20809: "je 0x2c2085b",
        0x2c2080b: "mov rdi, qword ptr [rsp + 0xb8]", 0x2c2081c: "jmp 0x2c207b1",
        0x2c208b3: "cmp r12b, 2", 0x2c208bd: "cmp r12b, r14b",
        0x2c208ca: "mov word ptr [rax], 0x19f",
    }
    for va, want in checks.items():
        require(ops[va].mnemonic + " " + ops[va].op_str == want, "changed admission branch")
    return dict(start=CHECK, body_sha256=d.digest(body), table=TABLE, arms=arms, instructions=checks)


def check_root(name, target, body, fields):
    start, extent, _, _ = ROOTS[name]
    require(len(target) == len(body) == extent, "extent")
    expected = [("4hash17h", 4, 0x47172c0), ("12get_index_of17h", 4, 0x3ed2180),
                ("4hash17h", 4, 0x47172c0), ("12get_index_of17h", 4, 0x3ed2280)]
    for loc in ([0x6476678] if name == "class_pair" else []) + [0x6493b30]*2:
        expected.extend([("anon", 2, loc), ("panic_bounds_check", 9, 0x64df620)])
    linked = {}
    for ins in d.decode(target, start).values():
        if ins.mnemonic == "call" or (ins.mnemonic == "lea" and "rip" in ins.op_str):
            kind = 2 if ins.mnemonic == "lea" else 9 if ins.bytes[:2] == b"\xff\x15" else 4
            linked[ins.address + ins.size - 4 - start] = (kind, d.dest(ins))
    require(len(fields) == len(expected) == len(linked), "operands")
    for r, (marker, kind, dest) in zip(fields, expected, strict=True):
        off = r["offset"]
        require(marker in r["symbol"] and r["width"] == 4 and r["kind"] == kind and
                r["addend"] == -4 and body[off:off+4] == bytes(4), "relocation")
        require(linked.get(off) == (kind, dest), "linked operand")
    result = d.compare(body, target, fields)
    require(result["relocation_qualified"], "non-relocation difference")
    return result, [addr for _, _, addr in expected]


def verify(write=False, rebuild=False, deps=None):
    image = d.read_target(d.NODE.read_bytes())
    relative = image.relative()
    require(relative[0x64df620] == 0x1680cbf, "panic slot")
    locations = {}
    for va, suffix, line, col in [(0x6476678, "l1/src/spot_meta.rs", 590, 25),
                                  (0x6493b30, "indexmap/src/map.rs", 762, 26)]:
        path, at, column = image.location(va, relative)
        require(path.endswith(suffix) and (at, column) == (line, col), "location")
        locations[hex(va)] = [suffix, line, col]
    for va in (0x47172c0, 0x3ed2180, 0x3ed2280):
        image.exact_fde(va)
    _, end = image.exact_fde(CHECK)
    require(end == CHECK + 980, "consumer extent")
    consumer = check_consumer(image.blob[image.offset(CHECK):image.offset(end)],
                              image.blob[image.offset(TABLE):image.offset(TABLE)+20], relative)
    record_path, raw_path = HERE / "records.json", HERE / "rebuilt.hex"
    if write or rebuild or deps:
        objects = compile_roots(deps)
    else:
        stored = json.loads(record_path.read_text())["records"]
        blob = bytes.fromhex(raw_path.read_text())
        objects = {}
        for r in stored:
            pos = r["source_offset"]
            objects[r["name"]] = (r["source_symbol"], blob[pos:pos+r["end"]-r["start"]],
                                  r["relocations"])
    raw, records = bytearray(), []
    for name, (start, size, site, slot) in ROOTS.items():
        symbol, body, fields = objects[name]
        _, end = image.exact_fde(start)
        require(end == start + size, "target extent")
        target = image.blob[image.offset(start):image.offset(end)]
        metrics, linked = check_root(name, target, body, fields)
        records.append(dict(name=name, start=start, end=end, file_offset=image.offset(start),
                            call_site=site, slot=slot, target_body_sha256=d.digest(target),
                            source_offset=len(raw), source_symbol=symbol,
                            source_body_sha256=d.digest(body), relocations=fields,
                            linked_operands=linked, comparison=metrics))
        print(f"{name} {start:#x} from {site:#x} via {slot:#x} raw {metrics['raw_equal_bytes']}/{size},"
              f" non-relocation {metrics['equal_non_relocation_bytes']}/{size-4*len(fields)}")
        raw.extend(body)
    packet = dict(target_sha256=d.SHA, capstone=d.capstone.__version__, flags=FLAGS, cargo=CARGO,
                  harness_sha256={p: d.digest((BASE/p).read_bytes()) for p in
                                  ["Cargo.toml", "Cargo.lock", "ad_val_ref/Cargo.toml"]},
                  source_sha256={n: d.digest(p.read_bytes()) for n, p in inputs().items()},
                  consumer=consumer, locations=locations, records=records)
    for path, text in [(record_path, json.dumps(packet, indent=2, sort_keys=True) + "\n"),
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

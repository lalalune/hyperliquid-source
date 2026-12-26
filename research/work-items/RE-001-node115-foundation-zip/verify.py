"""Static #115 comparison for the equal-length vector joins and both nested cleanup tables."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
wide = runpy.run_path(str(HERE.parent / "RE-001-node115-foundation-map-wide/verify.py"))
cal = runpy.run_path(str(HERE.parent / "RE-001-node115-foundation-calendar-parse/verify.py"))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, require

linked, sha, read = wide["linked"], wide["sha"], cal["read_at"]
# The first two pairs use separate location records for the same assertion.
LOC = {0x26a1e90: 0x6437590, 0x4e44ef0: 0x649dae8}
TABLE = {0x230f410: 0x5ea650, 0x5b232a0: 0x93dc60}
SLOTS = {
    0x64df4a0: ("_rjem_sdallocx", 0x635de30),
    0x64dfa18: ("assert_failedjj", 0x167bbb6),
    0x64df4c0: ("panic_in_cleanup", 0x1680cab),
}
CALLS = {
    0x26a1e90: [0x231b370, 0x26a8ab0, 0x63f0a50],
    0x4e44ef0: [0x5b30c10, 0x4e4df10, 0x63f0a50],
    0x26a8ab0: [0x230f410],
    0x4e4df10: [0x5b4e6c0, 0x63f0a50],
    0x5b4e6c0: [0x5b232a0],
    0x5b1a1c0: [0x5b232a0],
}
# The compiler's zip adapter destructor is reproduced separately (two units).
CASES = {
    0x26a1e90: (1, "zip_equal", None),
    0x4e44ef0: (4, "zip_equal", None),
    0x26a8ab0: (1, "drop_in_place$LT$alloc..vec..Vec$LT$alloc..vec..Vec", "rust-core"),
    0x4e4df10: (4, "drop_in_place$LT$alloc..vec..Vec$LT$alloc..vec..Vec", "rust-core"),
    0x5b4e6c0: (4, "Vec$LT$T$C$A$GT$$u20$as$u20$core..ops..drop", "rust-alloc"),
    0x230f410: (1, "drop_in_place$LT$core..result..Result", "rust-core"),
    0x5b232a0: (4, "drop_in_place$LT$core..result..Result", "rust-core"),
    0x5b1a1c0: (2, "drop_in_place$LT$core..iter..adapters..zip..Zip", "rust-core"),
}
OPEN = {0x231b370, 0x5b30c10}
CONTEXT = [
    (0x2d23610, 0x2d23b6b, 0x26a1e90, 0x2d23b95),
    (0x5a04e40, 0x5a05343, 0x4e44ef0, 0x5a05363),
    (0x5a06600, 0x5a06b7f, 0x4e44ef0, 0x5a06b9f),
    (0x5b30c10, 0x5b30f16, 0x5b1a1c0, None),
    (0x5b30c10, 0x5b30e83, 0x5b232a0, None),
    (0x231b370, 0x231b5b3, 0x230f410, None),
    (0x231b370, 0x231b6b3, 0x230f410, None),
]


def context(image):
    for caller, pc, dest, stride in CONTEXT:
        _, end = image.exact_fde(caller)
        require(caller <= pc and pc + 5 <= end, "caller")
        require(read(image, pc, 5) == b"\xe8" + struct.pack("<i", dest-pc-5), "call")
        if stride is not None:
            shift = {0x2d23b95: "48c1e606", 0x5a05363: "49c1e406", 0x5a06b9f: "48c1e506"}
            require(pc < stride < end-3 and read(image, stride, 4) == bytes.fromhex(shift[stride]),
                    "64-byte output")


def location(image, addr):
    require(image.relative()[addr] == 0x442e9e and read(image, 0x442e9e, 13) == b"base/src/u.rs"
            and struct.unpack("<QII", read(image, addr+8, 16)) == (13, 104, 9), "location")


def inputs(folder):
    objects = {}
    for units in (1, 2, 4):
        for path in sorted((folder / str(units)).glob("join.join.*.rcgu.o")):
            build = wide["bucket"]["Build"](path.read_bytes())
            for name, sec, value in build.symbols:
                if sec and name in build.functions:
                    require(value == 0, "function offset")
                    objects[units, name] = build, sec
    return objects


EXPECTED_LAYOUTS_RS_EXACT = ['//! Structural layouts inferred from #115 length checks and nested cleanup tables.', '#![allow(dead_code)]', 'use std::hint::black_box;', '#[global_allocator]', 'static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;', 'include!("../../../src/node115-base/src/zip_equal.rs");', 'enum Detail {', '    A([u8; 40]),', '    B,', '    C,', '    D,', '    E(String),', '}', 'enum Row {', '    A(Vec<Detail>),', '    B(Vec<Option<String>>),', '    C([u8; 56]),', '    D(Vec<u64>),', '    E(Option<String>),', '    F(Option<String>),', '    G,', '    H,', '    I,', '    J,', '    K,', '    L,', '    M(Vec<String>),', '    N,', '    O,', '}', 'type Outcome = Result<Row, String>;', 'type Left = ([u8; 32], u64);', 'type Right = Vec<Outcome>;', 'const _: () = assert!(size_of::<Detail>() == 48 && size_of::<Outcome>() == 64);', '#[inline(never)]', 'pub fn retain() {', '    black_box(zip_equal::<Left, Right> as fn(_, _) -> _);', '    black_box(', '        Vec::<(Left, Right)>::from_iter::<', '            std::iter::Zip<std::vec::IntoIter<Left>, std::vec::IntoIter<Right>>,', '        > as fn(_) -> _,', '    );', '    black_box(std::mem::drop::<Vec<Right>> as fn(_));', '    black_box(std::mem::drop::<Right> as fn(_));', '    black_box(std::mem::drop::<Outcome> as fn(_));', '}']

def layouts_rs_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_LAYOUTS_RS_EXACT else 'layouts.rs'

EXPECTED_VALIDATION_TXT_EXACT = ['join-c', '0x26a1e90 1 CGU zip_equal 196/218 raw', '0x4e44ef0 4 CGU zip_equal 199/224 raw', '0x26a8ab0 1 CGU drop_in_place 191/203 raw', '0x4e4df10 4 CGU drop_in_place 79/94 raw', '0x5b4e6c0 4 CGU Vec::drop 119/126 raw', '0x230f410 1 CGU drop_in_place 362/381 raw', '0x5b232a0 4 CGU drop_in_place 394/410 raw', '0x5b1a1c0 2 CGU drop_in_place 242/253 raw', 'Checked 38 context mutations, 8 opcodes, 36 operand redirects.', '7 new, 1 rechecked, 1909 bytes total.', 'join-d', '0x26a1e90 1 CGU zip_equal 196/218 raw', '0x4e44ef0 4 CGU zip_equal 199/224 raw', '0x26a8ab0 1 CGU drop_in_place 191/203 raw', '0x4e4df10 4 CGU drop_in_place 79/94 raw', '0x5b4e6c0 4 CGU Vec::drop 119/126 raw', '0x230f410 1 CGU drop_in_place 362/381 raw', '0x5b232a0 4 CGU drop_in_place 394/410 raw', '0x5b1a1c0 2 CGU drop_in_place 242/253 raw', 'Checked 38 context mutations, 8 opcodes, 36 operand redirects.', '7 new, 1 rechecked, 1909 bytes total.', '     Running tests/zip_equal.rs (work/foundation-wave20-integrated/test-liner/debug/deps/zip_equal-d58b4e21dc87ae18)', '', 'running 2 tests', 'test pairs_by_position_preserving_nested_allocations ... ok', 'test unequal_lengths_panic_and_release_right_then_left_in_full ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '']

def validation_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_TXT_EXACT else 'validation.txt'


def verify(image, objects):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if layouts_rs_exact_mismatch(open(_exact_dir / 'layouts.rs').read().splitlines()):
        raise AssertionError('layouts.rs exact mismatch')
    if validation_txt_exact_mismatch(open(_exact_dir / 'validation.txt').read().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
    context(image)
    rows, code, tables = {}, bytearray(), {}
    names = {}
    for a, (units, needle, _) in CASES.items():
        if a == 0x5b4e6c0:
            obj, section = objects[units, names[0x4e4df10]]
            names[a], = [label for _, k, _, (label, _, _) in obj.operands(section)
                         if k == 4 and needle in label]
            continue
        names[a], = [name for n, name in objects if n == units and needle in name]
    for a, (units, _, dep) in CASES.items():
        name = names[a]
        build, sec = objects[units, name]
        body, fields = build.functions[name]
        target = linked(image, a)
        metrics = compare(body, target, fields)
        require(metrics["relocation_qualified"], f"body {a:#x}")
        edges, calls = [], []
        for p, k, add, (label, section, value) in build.operands(sec):
            require(add == -4 and value == 0, "addend")
            dest = a + p + 4 + struct.unpack_from("<i", target, p)[0]
            edge = dict(offset=p, destination=dest, symbol=label)
            if k == 9:
                role, addr = SLOTS[dest]
                require(role in label and image.relative()[dest] == addr, "GOT")
                edge["resolved"] = addr
            elif k == 4:
                calls.append(dest)
                sym = label.removeprefix(".text.")
                if dest == 0x63f0a50:
                    require(sym == "_Unwind_Resume", "unwind")
                elif dest in OPEN:
                    require("SpecFromIter" in sym, "collection")
                    rebuild = objects[units, sym][0].functions[sym][0]
                    original = linked(image, dest)
                    require(len(rebuild) != len(original), "review collection")
                    edge.update(target_size=len(original), source_size=len(rebuild),
                                target_sha256=sha(original), source_sha256=sha(rebuild))
                else:
                    require(sym.split(".llvm.")[0] == names[dest].split(".llvm.")[0], "callee")
                    callee = objects[units, sym][0].functions[sym]
                    require(callee == objects[CASES[dest][0], names[dest]][0].functions[names[dest]],
                            "cross-unit body")
            elif k == 2 and a in LOC:
                require(dest == LOC[a] and section.startswith(".data.rel.ro"), "location operand")
                location(image, dest)
                edge["location"] = ["base/src/u.rs", 104, 9]
            else:
                require(k == 2 and dest == TABLE[a] and section.startswith(".rodata"), "table")
                table = cal["jump_table"](image, dest, build, section, a, name)
                require(len(table["signed_offsets"]) == 13, "tags")
                tables[a] = section
                edge["table"] = table
            edges.append(edge)
        require(calls == CALLS.get(a, []), "direct calls")
        wide["controls"](body, fields, target, a, edges)
        method = "zip_equal" if not dep else ("Vec::drop" if dep == "rust-alloc" else "drop_in_place")
        rows[a] = dict(start=a, end=a+len(body), method=method, symbol=name, dependency=dep,
                       codegen_units=units, source_offset=len(code), source_body_sha256=sha(body),
                       target_body_sha256=sha(target), relocations=fields, comparison=metrics, bindings=edges)
        code.extend(body)
        print(f"{a:#x} {units} CGU {method} {metrics['raw_equal_bytes']}/{len(target)} raw")

    image.blob = bytearray(image.blob)

    def corrupt(addr, check, reason):
        pos = image.offset(addr)
        image.blob[pos] ^= 1
        try:
            check()
        except ValueError as exc:
            require(str(exc) == reason, "unrelated rejection")
        else:
            raise ValueError(f"accepted mutation {addr:#x}")
        finally:
            image.blob[pos] ^= 1

    for _, pc, _, stride in CONTEXT:
        corrupt(pc+1, lambda: context(image), "call")
        if stride:
            corrupt(stride+3, lambda: context(image), "64-byte output")
    for addr in LOC.values():
        corrupt(addr+16, lambda: location(image, addr), "location")
    for a, base in TABLE.items():
        name = names[a]
        obj, _ = objects[CASES[a][0], name]
        for p in range(0, 52, 4):
            corrupt(base+p, lambda: cal["jump_table"](image, base, obj, tables[a], a, name),
                    "jump table offset")
    print(f"Checked 38 context mutations, {len(rows)} opcodes, "
          f"{sum(len(r['bindings']) for r in rows.values())} operand redirects.")
    registry = json.loads((HERE.parents[1] / "byte-windows.json").read_bytes())
    old = {w["start"]: w for w in registry["windows"] if w["target"] == "node115"
           and w["evidence"] != str((HERE / "records.json").relative_to(HERE.parents[2]))}
    records, rechecked = [], []
    for addr, row in sorted(rows.items()):
        if addr in old:
            require(old[addr]["end"] == row["end"] and old[addr]["target_body_sha256"]
                    == row["target_body_sha256"], "existing interval")
            rechecked.append(dict(row, prior_id=old[addr]["id"]))
        else:
            records.append(row)
    print(f"{len(records)} new, {len(rechecked)} rechecked, {len(code)} bytes total.")
    return dict(target_sha256=SHA256, records=records, rechecked=rechecked), code


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    doc, code = verify(load_image(), inputs(args.directory))
    for filename, content in [("records.json", json.dumps(doc, indent=2) + "\n"),
                              ("rebuilt.hex", code.hex() + "\n")]:
        path = HERE / filename
        if args.save:
            path.write_text(content)
        else:
            require(path.read_text() == content, f"changed {filename}")

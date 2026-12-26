"""Replay the argument cell, its two readers and the whitespace helper against #115."""
import argparse
from copy import copy
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
liner = runpy.run_path(str(HERE.parent / "RE-001-node115-foundation-liner/verify.py"))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require

Build = liner["shared"]["common"]["Build"]
read_at = liner["read_at"]
CELL, TABLE, INIT, TRIM = 0x64f01c0, 0x63fe250, 0x1568de0, 0x150caf0
GOT = {0x64dfc30: (0x479266, "white_space14WHITESPACE_MAP"),
       0x64df9f0: (0x5c87d50, "4Once4call"), 0x64df830: (0x1680c10, "13unwrap_failed"),
       0x64dffd0: (0x5c9d1a0, "14panic_poisoned"), 0x64e0930: (0x5c9c810, "2fs8metadata"),
       0x64df4c0: (0x1680cab, "16panic_in_cleanup")}
CALLBACKS = [(24, 0x1568980, "40call_once"), (32, 0x155fd80, "15call_once_force")]


def data_check(image):
    for pc in [0x1568e9c, 0x15695bb]:
        require(read_at(image, pc, 5) == b"\xe8" + struct.pack("<i", TRIM - pc - 5), "trim call")
    table = bytearray(256)
    for index in [*range(11), 0x28, 0x29, 0x2f, 0x5f]:
        table[index] = 2
    table[0x85] = table[0xa0] = 1
    require(read_at(image, 0x479266, 256) == table, "White_Space")
    require(image.relative()[CELL] == INIT and read_at(image, CELL+8, 24) == bytes(16) + struct.pack("<Q", 3),
            "initializer")
    require(read_at(image, TABLE, 24) == struct.pack("<QQQ", 0, 8, 8)
            and TABLE not in image.relative(), "Once layout")
    for offset, code, _ in CALLBACKS:
        require(image.relative()[TABLE+offset] == code, "callback")


def location(image, build, section, dest):
    (offset, kind, add, (_, path, base)), = build.operands(section)
    _, length, line, column = struct.unpack("<QQII", build.data[section])
    raw = build.data[path][base+add:base+add+length]
    require((offset, kind) == (0, 1) and raw == read_at(image, image.relative()[dest], length)
            and image.location(dest, image.relative()) == ("library/std/src/sync/once.rs", line, column),
            "Once location")
    return [raw.decode(), line, column]


EXPECTED_VALIDATION_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'Replay a', 'Accessor and four previously registered callees or readers verified.', 'Initializer (excluded), compiler and target lengths 2448 2364', 'Rejected opcodes, both trim redirects, bitmap, initializer and Once dispatch mutations.', 'Replay b', 'Accessor and four previously registered callees or readers verified.', 'Initializer (excluded), compiler and target lengths 2448 2364', 'Rejected opcodes, both trim redirects, bitmap, initializer and Once dispatch mutations.', '', '----------------------------------------------------------------------', 'Ran 11 tests in 53.103s', '', 'OK', 'running 1 test', 'test owned_db_home::build_mode::tests::build_mode_includes_program_name_and_skips_long_flags ... ok', '', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', 'test includes_program_and_skips_only_long_flags ... ok', 'test cham_directory_has_no_file_component - should panic ... ok', 'test trim_uses_the_target_white_space_set_and_preserves_case ... ok']

def validation_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_EXACT else 'validation.txt'


def verify(image, directory):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if validation_exact_mismatch(open(_exact_dir / 'validation.txt').read().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
    data_check(image)
    functions = {}
    for path in sorted(directory.glob("opener.opener*.rcgu.o")):
        obj = Build(path.read_bytes())
        for name, sec, _ in obj.symbols:
            if name in obj.functions and sec:
                functions[name] = (obj, sec)

    def unique(fragment):
        name, = [n for n in functions if fragment in n]
        return name

    getter = unique("10build_mode16cached_arguments17h")
    obj, sec = functions[getter]
    operands = {p: dest for p, _, _, dest in obj.operands(sec)}
    cell_name, cell, _ = operands[32]
    table_name, vtable, _ = operands[61]
    loc_name = operands[68][0]
    require("ARGUMENTS" in cell_name and obj.data[cell] == bytes(24) + struct.pack("<Q", 3), "source cell")
    (p, k, add, (label, section, v)), = obj.operands(cell)
    require((p, k, add, v) == (0, 1, 0, 0), "source initializer")
    init = liner["bucket"]["code_symbol"](obj, label, section)
    init_obj, init_sec = functions[init]
    trim = unique("12trim_matches17h")
    refs = [p for p, _, _, (l, s, _) in init_obj.operands(init_sec)
            if liner["bucket"]["code_symbol"](init_obj, l, s) == trim]
    require(len(refs) == 2, "source trim calls")
    require(obj.data[vtable] == struct.pack("<QQQQQ", 0, 8, 8, 0, 0), "source vtable")
    roots = [(0x1560a40, getter), (0x1500a60, unique("6is_dir17h")), (TRIM, trim)]
    for (pos, kind, add, (sym, s, val)), (offset, addr, marker) in zip(
            obj.operands(vtable), CALLBACKS, strict=True):
        require((pos, kind, add, val) == (offset, 1, 0, 0) and marker in sym, "source callback")
        roots.append((addr, sym))
    rows, checks, code = [], [], bytearray()
    for start, name in roots:
        build, sec = functions[name]
        source, fields = build.functions[name]
        _, end = image.exact_fde(start)
        target = read_at(image, start, end-start)
        result = compare(source, target, fields)
        require(result["relocation_qualified"], f"body {start:#x}")
        require(not compare(source, bytes([target[0]^1]) + target[1:], fields)["relocation_qualified"],
                "opcode mutation")
        edges = []
        for pos, kind, add, (label, section, value) in build.operands(sec):
            dest = liner["destination"](target, start, pos)
            symbol = liner["bucket"]["code_symbol"](build, label, section)
            edge = dict(offset=pos, kind=kind, addend=add, destination=dest)
            if kind == 2 and label == cell_name:
                require(dest == CELL + 4 + add and value == 0 and add in (-4, 4, 12, 20), "cell offset")
                edge["symbol"] = "ARGUMENTS"
            elif kind == 2 and dest == TABLE:
                require(label == table_name and (add, value) == (-4, 0), "Once vtable")
                edge["symbol"] = "Once vtable"
            elif kind == 2:
                require(add == -4 and value == 0, "Location addend")
                if dest == 0x63fe278:
                    require(label == loc_name, "Once location pointer")
                    edge["location"] = location(image, obj, operands[68][1], dest)
                else:
                    require(dest == 0x63fe330, "unwrap location")
                    edge["location"] = location(image, build, section, dest)
            elif kind == 9 and dest == 0x64df508:
                require(add == -4 and liner["imports"](image)[dest] == symbol == "memcpy", "memcpy")
                edge["symbol"] = symbol
            elif kind == 9:
                addr, marker = GOT[dest]
                require(add == -4 and symbol.endswith(marker) and image.relative()[dest] == addr, "GOT")
                edge.update(symbol=symbol, resolved=addr)
            else:
                require(kind == 4 and add == -4, "direct call")
                if dest == 0x150c590:
                    require("drop_in_place$LT$std..io..error..Error" in symbol, "error cleanup")
                else:
                    require(dest == 0x63f0a50 and liner["bucket"]["plt_import"](image, dest)
                            == symbol == "_Unwind_Resume", "unwind")
                edge["symbol"] = symbol.split(".llvm.")[0]
            edges.append(edge)
        require(len(fields) == len(edges), "unbound operand")
        row = dict(start=start, end=end, symbol=name.split(".llvm.")[0], source_offset=len(code),
                   source_body_sha256=digest(source), target_body_sha256=digest(target),
                   comparison=result, relocations=fields, bindings=edges)
        (rows if start == 0x1560a40 else checks).append(row)
        code.extend(source)
    source_size = len(init_obj.functions[init][0])
    target_size = image.exact_fde(INIT)[1] - INIT
    print("Accessor and four previously registered callees or readers verified.")
    print("Initializer (excluded), compiler and target lengths", source_size, target_size)
    return dict(target_sha256=SHA256, records=rows, rechecked=checks,
                initializer=dict(address=INIT, source_size=source_size, target_size=target_size,
                                 source_trim_offsets=refs, target_trim_calls=[0x1568e9c, 0x15695bb])), code


def controls(image):
    for address, failure in [(0x1568e9d, "trim call"), (0x15695bc, "trim call"),
                             (0x47930a, "White_Space"), (CELL, "initializer"), (TABLE+24, "callback")]:
        changed = copy(image)
        if address in image.relative():
            changed.relative_map = image.relative().copy()
            changed.relative_map[address] = 0
        else:
            changed.blob = bytearray(image.blob)
            changed.blob[image.offset(address)] ^= 1
        try:
            data_check(changed)
        except ValueError as error:
            require(str(error) == failure, "wrong rejection")
        else:
            raise ValueError("accepted mutation")
    print("Rejected opcodes, both trim redirects, bitmap, initializer and Once dispatch mutations.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("deps", type=Path)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = load_image()
    doc, code = verify(image, args.deps)
    controls(image)
    for filename, content in [("records.json", json.dumps(doc, indent=2) + "\n"),
                              ("rebuilt.hex", code.hex() + "\n")]:
        path = HERE / filename
        if args.save:
            path.write_text(content)
        else:
            require(path.read_text() == content, f"changed {filename}")

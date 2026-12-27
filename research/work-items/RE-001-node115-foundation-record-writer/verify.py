"""Check the #115 record writer call sites, directory diagnostic and both anyhow dispatch paths."""
import argparse
from copy import copy
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
errors = runpy.run_path(str(HERE.parent / "RE-001-node115-foundation-time-errors/verify.py"))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require

Build, read_at, code_symbol = (errors[key] for key in ("Build", "read_at", "code_symbol"))
GOT = {**errors["GOT"], 0x64df720: (0x167fa70, "9Formatter3pad"),
       0x64df4b0: (0x5ca84b0, "7Display3fmt"), 0x64df6b8: (0x1680e80, "9panic_fmt")}
TABLES = {0x63fa198: [a for a, _ in errors["VTABLE"]],
          0x63fa1c8: [0x14cb660, 0x14cb600, 0x14cb910, 0x14cbc60, 0x14cbc90, 0x14cb8c0]}
LITERALS = {0x431532: b"\x0censure_dirs \xc0\x02: \xc0\0",
            0x467148: b"internal error: entered unreachable code: invalid Once state"}
RECHECK = {0x15ebba0, 0x1538cb0, 0x14cbdd0, 0x14cc590, *TABLES[0x63fa198]}
DIRECT = {0x15ebba0: "Display$GT$3fmt", 0x150d950: "10format_err", 0x14cbdd0: "3msg17h",
          0x14cbe40: "3msg17h", 0x14cc590: "9construct17h", 0x14cbfc0: "9construct17h",
          0x14c4960: "MessageError", 0x1553950: "LazyLock", 0x1538cb0: "BacktraceFrame",
          0x150c590: "drop_in_place$LT$std..io..error..Error"}


def calls(image):
    result = []
    for pc, slot, dest in [(0x14c3b51, 0x64e0028, 0x15020f0), (0x15021b5, None, 0x1500b90),
                           (0x14c3807, None, 0x14c3950), (0x14c383f, 0x64e0008, 0x154ce40),
                           (0x14c384c, None, 0x14c3950), (0x14c3854, None, 0x1533e80),
                           (0x14c3865, None, 0x14c4d00), (0x14c3882, 0x64e0010, 0x1533d60),
                           (0x14c3894, None, 0x14c4d00)]:
        opcode = b"\xff\x15" if slot else b"\xe8"
        address = pc + len(opcode)
        disp, = struct.unpack("<i", read_at(image, address, 4))
        require(read_at(image, pc, len(opcode)) == opcode and address + 4 + disp == (slot or dest)
                and (not slot or image.relative()[slot] == dest), "caller edge")
        image.exact_fde(dest)
        result.append(dict(pc=pc, slot=slot, callee=dest))
    return result


def borrowed_table(image, build, section, dest):
    if dest in errors["TABLES"]:
        return errors["trait_table"](image, build, section, dest)
    boxed = dest == 0x63f9c90
    size = 72 if boxed else 16
    targets = ([0x14c5590, 0x14cd240, 0x14cd390, 0x63f9c70, 0x14cd380, 0x14c59a0,
                0x14c5760, 0x14c5780, 0x14c58d0] if boxed else
               [0x15e7ae0, 0x15e7b20, 0x63f9838, 0x14c5840, 0x14c5910, 0x14c5750, 0x15e0df0, 0x14c58a0])
    first = [0] if boxed else []
    entries = errors["slots"](image, build, section, dest, first + list(range(24, 88, 8)), targets)
    display, _, child = entries[40]
    sub = errors["slots"](image, build, child, display, first + [24],
                          [entries[k][0] for k in first + [32]])
    require(sub.get(0) == entries.get(0) and sub[24] == entries[32], "Display dispatch")
    for addr, sec, length in [(dest, section, 88), (display, child, 32)]:
        header = struct.pack("<QQ", size, 8)
        require(len(build.data[sec]) == length and build.data[sec][8:24] == header ==
                read_at(image, addr+8, 16), "trait header")
        if not boxed:
            require(build.data[sec][:8] == bytes(8) == read_at(image, addr, 8)
                    and addr not in image.relative(), "null drop")
    return dict(size=size, alignment=8, slots=[dict(offset=k, destination=v[0],
                symbol=errors["parent"]["symbol_label"](v[1]) if k != 40 else "Display vtable")
                for k, v in entries.items()])


EXPECTED_VALIDATION_TXT_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'Replay a', '11 bodies, 1001 bytes, 831 raw equal', '10 bodies, 727 bytes, 627 raw equal', 'Rejected opcode, caller, literal, TypeId, dispatch, formatter GOT and layout mutations.', 'Replay b', '11 bodies, 1001 bytes, 831 raw equal', '10 bodies, 727 bytes, 627 raw equal', 'Rejected opcode, caller, literal, TypeId, dispatch, formatter GOT and layout mutations.', 'test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.33s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test prepare_append_and_strict_flush ... ok', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

def validation_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_TXT_EXACT else 'validation.txt'


def verify(image, deps):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if validation_txt_exact_mismatch(open(_exact_dir / 'validation.txt').read().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
    sites = calls(image)
    defs = {}
    for f in sorted(deps.glob("opener.*.rcgu.o")):
        if not f.name.startswith(("opener.opener.", "opener.anyhow-")):
            continue
        obj = Build(f.read_bytes())
        for name, sec, _ in obj.symbols:
            if sec and name in obj.functions:
                defs.setdefault(name, []).append((obj, sec))
    root, = [name for name in defs if "11ensure_dirs28_" in name]
    queue = {0x1500b90: root}
    seen, records, checks, code = {}, [], [], bytearray()

    def follow(dest, symbol):
        require(seen.get(dest, queue.get(dest, symbol)) == symbol, "conflicting callee")
        if dest not in seen:
            queue[dest] = symbol

    while queue:
        start, name = queue.popitem()
        seen[start] = name
        (build, section), = defs[name]
        source, masks = build.functions[name]
        _, end = image.exact_fde(start)
        target = read_at(image, start, end-start)
        result = compare(source, target, masks)
        require(result["relocation_qualified"], f"body mismatch at {start:#x}")
        changed = bytearray(target)
        changed[0] ^= 1
        require(not compare(source, changed, masks)["relocation_qualified"], "opcode control")
        bindings = []
        for pos, kind, addend, (label, sec, value) in build.operands(section):
            require(kind in (2, 4, 9) and addend == -4, "relative operand")
            dest = start + pos + 4 + struct.unpack_from("<i", target, pos)[0]
            symbol = code_symbol(build, label, sec)
            edge = dict(offset=pos, kind=kind, destination=dest)
            if kind == 9:
                callee, token = GOT[dest]
                require(image.relative()[dest] == callee and token in symbol, "GOT destination")
                edge.update(symbol=symbol, resolved=callee)
            elif dest in DIRECT:
                require(kind == (2 if dest == 0x15ebba0 else 4) and DIRECT[dest] in symbol, "direct edge")
                edge["symbol"] = symbol.split(".llvm.")[0]
                if dest != 0x150c590:
                    follow(dest, symbol)
            elif kind == 4:
                require(dest == 0x63f0a50 and errors["parent"]["plt_import"](image, dest)
                        == symbol == "_Unwind_Resume", "PLT")
                edge["symbol"] = symbol
            elif dest in LITERALS:
                lit = LITERALS[dest]
                require(build.data[sec][value:value+len(lit)] == lit == read_at(image, dest, len(lit)), "literal")
                edge["bytes"] = lit.hex()
            elif dest == 0x63fe038:
                path, line, col = image.location(dest, image.relative())
                _, size, row, column = struct.unpack("<QQII", build.data[sec])
                (p, k, add, (_, data, off)), = build.operands(sec)
                require((p, k, add) == (0, 1, 0) and build.data[data][off:off+size].decode().endswith(path)
                        and (path, row, column) == ("library/std/src/sys/sync/once/futex.rs", line, col)
                        == (path, 91, 18), "Once location")
                edge["location"] = [path, line, col]
            elif dest in TABLES:
                require(value == 0 and len(build.data[sec]) == 48, "table length")
                methods = errors["slots"](image, build, sec, dest, range(0, 48, 8), TABLES[dest])
                for (addr, method, _), (_, token) in zip(methods.values(), errors["VTABLE"], strict=True):
                    require(token in method, "method")
                    follow(addr, method)
                edge["methods"] = TABLES[dest]
            elif dest in (*errors["TABLES"], 0x63f9858, 0x63f9c90):
                require(value == 0, "trait offset")
                edge["table"] = borrowed_table(image, build, sec, dest)
            else:
                require((start, dest) in [(0x14cbc60, 0x4503e0), (0x14cba20, 0x454c30)], "TypeId address")
                ty = build.data[sec][value:value+16]
                require(len(ty) == 16 and ty == read_at(image, dest, 16), "TypeId")
                edge["type_id"] = ty.hex()
            bindings.append(edge)
        require(len(bindings) == len(masks), "missing relocation")
        dep = {0x1500b90: None, 0x1553950: "rust-std", 0x14c4960: "rust-core",
               0x1538cb0: "rust-core", 0x15ebba0: "rust-core"}.get(start, "vendored-crates")
        row = dict(start=start, end=end, symbol=name.split(".llvm.")[0], dependency=dep,
                   source_offset=len(code), source_body_sha256=digest(source), target_body_sha256=digest(target),
                   comparison=result, relocations=masks, bindings=bindings)
        (checks if start in RECHECK else records).append(row)
        code.extend(source)
    require(set(seen) == ({0x1500b90, *DIRECT, *TABLES[0x63fa198], *TABLES[0x63fa1c8]} - {0x150c590}),
            "incomplete traversal")
    for group in (records, checks):
        print(len(group), "bodies,", sum(r["end"]-r["start"] for r in group), "bytes,",
              sum(r["comparison"]["raw_equal_bytes"] for r in group), "raw equal")
    return dict(target_sha256=SHA256, calls=sites, records=records, rechecked=checks), code


def controls(image, deps):
    for location, failure in [(0x15021b6, "caller edge"), (0x431532, "literal"), (0x4503e0, "TypeId"),
                              (0x63fa1e0, "wrong dispatch slot"), (0x64df6e8, "GOT destination"),
                              (0x63f9860, "trait header")]:
        changed = copy(image)
        if location in image.relative():
            changed.relative_map = image.relative().copy()
            changed.relative_map[location] = 0
        else:
            changed.blob = bytearray(image.blob)
            changed.blob[image.offset(location)] ^= 1
        try:
            verify(changed, deps)
        except ValueError as exc:
            require(str(exc) == failure, "unexpected control failure: " + str(exc))
        else:
            raise ValueError("accepted changed " + failure)
    print("Rejected opcode, caller, literal, TypeId, dispatch, formatter GOT and layout mutations.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("deps", type=Path)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = load_image()
    doc, code = verify(image, args.deps)
    controls(image, args.deps)
    for filename, content in [("records.json", json.dumps(doc, indent=2) + "\n"),
                              ("rebuilt.hex", code.hex() + "\n")]:
        path = HERE / filename
        if args.save:
            path.write_text(content)
        else:
            require(path.read_text() == content, f"changed {filename}")

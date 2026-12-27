"""Trace the #115 directory listing predicate, process diagnostics and UTF-8 failure."""
import argparse
from copy import copy
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
mode = runpy.run_path(str(HERE.parent / "RE-001-node115-foundation-build-mode/verify.py"))
errors = runpy.run_path(str(HERE.parent / "RE-001-node115-foundation-time-errors/verify.py"))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require

Build, read_at, symbol = (errors[k] for k in ("Build", "read_at", "code_symbol"))
REGULAR, IO, DISPLAY, DEBUG, FORMAT = 0x150bd10, 0x1536a10, 0x1531e10, 0x1560030, 0x153dd10
UTF, CONSTRUCT, BULK = 0x14cc950, 0x14cc1b0, 0x1539de0
TABLE = [0x14cb660, 0x14cb5e0, 0x14cb950, 0x14cba50, 0x14cbc90, 0x14cb8c0]
RECHECKED = {TABLE[0], TABLE[4], TABLE[5]}
GOT = {**errors["GOT"], **mode["GOT"], 0x64df720: (0x167fa70, "9Formatter3pad"),
       0x64e11b8: (0x5cac8c0, "6Output"), 0x64df4b0: (0x5ca84b0, "7Display3fmt")}
DIRECT = {0x150c590: "drop_in_place$LT$std..io..error..Error", 0x1538380: "drop_in_place$LT$std..io..error..Error",
          0x1553950: "LazyLock", FORMAT: "10format_err", DISPLAY: "7Display3fmt",
          0x14cbdd0: "3msg17h", 0x14cbe40: "3msg17h", CONSTRUCT: "9construct17h",
          0x149bab0: "9bulk_push", 0x153e3f0: "IntoIter"}
ERR = b'\routput error \xc0\x02: \xc0\0'
FAIL = b'\x1eShell::output() failed. cmd: "\xc0\x0c". output: "\xc0\x01"\0'


def context(image):
    mode["data_check"](image)
    require(image.exact_fde(0x1536720)[1] == 0x1536a01 and image.relative()[0x64e0960] == 0x1536720,
            "process result FDE")
    for pc, opcode, dest in [
            (0x1502084, "e8", 0x15b57a0), (0x15b57e2, "e8", 0x153fe90),
            (0x153fee6, "e8", REGULAR), (0x15b5825, "e8", BULK),
            (0x15367cd, "e8", IO), (0x153683f, "488d05", DISPLAY),
            (0x1536856, "488d05", DEBUG), (0x1536865, "488d35", 0x442e16),
            (0x15368ef, "e8", UTF), (0x153694f, "e8", 0x150caf0)]:
        op = bytes.fromhex(opcode)
        require(read_at(image, pc, len(op)+4) == op + struct.pack("<i", dest-pc-len(op)-4), "caller reference")
    require(read_at(image, 0x442e16, len(FAIL)) == FAIL, "failure template")
    require(read_at(image, 0x150bd63, 5) == bytes.fromhex("3d00800000"), "regular mode")


def units(directory):
    defs = {}
    for path in sorted(directory.glob("faprobe.*.rcgu.o")):
        if not path.name.startswith(("faprobe.faprobe.", "faprobe.anyhow-")):
            continue
        obj = Build(path.read_bytes())
        for n, sec, _ in obj.symbols:
            if sec and n in obj.functions:
                defs[n] = obj, sec
    return defs


def resolve(defs, name, pos):
    obj, section = defs[name]
    label, sec, _ = next(ref for off, _, _, ref in obj.operands(section) if off == pos)
    return symbol(obj, label, sec)


def trait(image, obj, sec, addr):
    # Utf8Error has no drop slot. The boxed ErrorImpl does.
    if addr == 0x63f9e70:
        errors["TABLES"][addr] = (72, [0x14c5590, 0x14cd240, 0x14cd390, 0x63f9e50,
                                           0x14cd380, 0x14c58e0, 0x14c5760, 0x14c5780, 0x14c58d0])
        return errors["trait_table"](image, obj, sec, addr)
    require(addr == 0x63f9768, "borrowed table")
    methods = errors["slots"](image, obj, sec, addr, range(24, 88, 8),
                              [0x14bba70, 0x1689220, 0x63f9748, 0x14c5840,
                               0x14c59c0, 0x14c5750, 0x1539cd0, 0x14c58a0])
    display, _, child = methods[40]
    sub = errors["slots"](image, obj, child, display, [24], [0x1689220])
    require(sub[24] == methods[32] and "Utf8Error" in sub[24][1], "Utf8Error display")
    for va, part, size in [(addr, sec, 88), (display, child, 32)]:
        require(len(obj.data[part]) == size and va not in image.relative()
                and obj.data[part][:24] == struct.pack("<QQQ", 0, 16, 8)
                == read_at(image, va, 24), "Utf8Error layout")
    return dict(size=16, alignment=8, targets=[v[0] for v in methods.values()])


EXPECTED_VALIDATION_TXT_EXACT = ['0x150bd10 146 raw of 186 bytes, 11 relocations', '0x1536a10 89 raw of 115 bytes, 8 relocations', '0x1531e10 16 raw of 20 bytes, 1 relocations', '0x1560030 5 raw of 9 bytes, 1 relocations', '0x153dd10 46 raw of 58 bytes, 3 relocations', '0x1539de0 189 raw of 207 bytes, 5 relocations', '0x14cc950 35 raw of 43 bytes, 2 relocations', '0x14cc1b0 146 raw of 169 bytes, 6 relocations', '0x14cb5e0 8 raw of 12 bytes, 1 relocations', '0x14cb950 7 raw of 11 bytes, 1 relocations', '0x14cba50 29 raw of 33 bytes, 1 relocations', '0x14cb660 58 raw of 72 bytes, 4 relocations', '0x14cbc90 57 raw of 72 bytes, 4 relocations', '0x14cb8c0 3 raw of 3 bytes, 0 relocations', 'Rejected opcode, mode, predicate, both templates, output formatter, dispatch and TypeId mutations.', '0x150bd10 146 raw of 186 bytes, 11 relocations', '0x1536a10 89 raw of 115 bytes, 8 relocations', '0x1531e10 16 raw of 20 bytes, 1 relocations', '0x1560030 5 raw of 9 bytes, 1 relocations', '0x153dd10 46 raw of 58 bytes, 3 relocations', '0x1539de0 189 raw of 207 bytes, 5 relocations', '0x14cc950 35 raw of 43 bytes, 2 relocations', '0x14cc1b0 146 raw of 169 bytes, 6 relocations', '0x14cb5e0 8 raw of 12 bytes, 1 relocations', '0x14cb950 7 raw of 11 bytes, 1 relocations', '0x14cba50 29 raw of 33 bytes, 1 relocations', '0x14cb660 58 raw of 72 bytes, 4 relocations', '0x14cbc90 57 raw of 72 bytes, 4 relocations', '0x14cb8c0 3 raw of 3 bytes, 0 relocations', 'Rejected opcode, mode, predicate, both templates, output formatter, dispatch and TypeId mutations.', '     Running tests/listing.rs (work/foundation-wave20-integrated/test-liner/debug/deps/listing-b6463437fa9ac289)', '', 'running 2 tests', 'test output_failure_precedes_utf8_and_trimming ... ok', 'test split_on_lf_and_keep_unique_regular_paths_including_symlinks ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

def validation_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_TXT_EXACT else 'validation.txt'


def verify(image, one, many):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if validation_txt_exact_mismatch(open(_exact_dir / 'validation.txt').read().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
    context(image)
    def find(defs, marker):
        name, = [n for n in defs if marker in n]
        return name

    output = find(one, "11output_text17h")
    from_iter = resolve(many, find(many, "13regular_files17h"), 131)
    require("from_iter" in from_iter, "listing collection")
    roots = {REGULAR: find(one, "7is_file28_"), IO: resolve(one, output, 52),
             DISPLAY: resolve(one, output, 127), DEBUG: resolve(one, output, 149),
             UTF: resolve(many, find(many, "11output_text17h"), 262),
             BULK: resolve(many, from_iter, 134)}
    require("output_text28_" in roots[IO] and "7Display3fmt" in roots[DISPLAY]
            and "Debug" in roots[DEBUG] and "4from17h" in roots[UTF]
            and "bulk_build_from_sorted_iter" in roots[BULK], "source roots")
    rows, checks, code = [], [], bytearray()
    for addr in (REGULAR, IO, DISPLAY, DEBUG, FORMAT, BULK, UTF, CONSTRUCT, *TABLE):
        count = 1 if addr in (REGULAR, IO, DISPLAY, DEBUG, FORMAT) else 16
        name = roots[addr]
        obj, section = (one if count == 1 else many)[name]
        src, fields = obj.functions[name]
        _, end = image.exact_fde(addr)
        target = read_at(image, addr, end-addr)
        metrics = compare(src, target, fields)
        require(metrics["relocation_qualified"], f"body {addr:#x}")
        require(not compare(src, bytes([target[0]^1])+target[1:], fields)["relocation_qualified"], "opcode")
        links = []
        for pos, kind, add, (label, sec, val) in obj.operands(section):
            dest = addr+pos+4+struct.unpack_from("<i", target, pos)[0]
            sym = symbol(obj, label, sec)
            edge = dict(offset=pos, destination=dest, kind=kind, addend=add)
            require(kind in (2, 4, 9) and (add == -4 or (addr == REGULAR and add == 20)), "operand")
            if kind == 9:
                callee, token = GOT[dest]
                require(image.relative()[dest] == callee and token in sym, "GOT")
                edge.update(symbol=sym, resolved=callee)
            elif dest in DIRECT:
                require(kind == (2 if dest == DISPLAY else 4) and DIRECT[dest] in sym, "method")
                if dest in (FORMAT, CONSTRUCT, DISPLAY):
                    require(roots.setdefault(dest, sym) == sym, "callee agreement")
                edge["symbol"] = sym.split(".llvm.")[0]
            elif kind == 4:
                require(dest == 0x63f0a50 and errors["parent"]["plt_import"](image, dest)
                        == sym == "_Unwind_Resume", "unwind")
                edge["symbol"] = sym
            elif addr == REGULAR and dest == mode["CELL"] + add + 4:
                require("ARGUMENTS" in sym and val == 0 and obj.data[sec] == bytes(24) + struct.pack("<Q", 3),
                        "argument cache")
                edge["symbol"] = "ARGUMENTS"
            elif addr == REGULAR and dest == mode["TABLE"]:
                require(obj.data[sec] == struct.pack("<QQQQQ", 0, 8, 8, 0, 0), "Once layout")
                for (p, k, extra, (label, s, _)), (off, _, token) in zip(
                        obj.operands(sec), mode["CALLBACKS"], strict=True):
                    require((p, k, extra) == (off, 1, 0) and token in symbol(obj, label, s), "Once callback")
                edge["symbol"] = "Once vtable"
            elif addr == REGULAR and dest == 0x63fe278:
                edge["location"] = mode["location"](image, obj, sec, dest)
            elif addr == IO and dest == 0x4315af:
                require(obj.data[sec][val:val+len(ERR)] == read_at(image, dest, len(ERR)) == ERR, "I/O template")
                edge["bytes"] = ERR.hex()
            elif addr == CONSTRUCT and dest == 0x63fa3d8:
                require(val == 0 and len(obj.data[sec]) == 48, "error table")
                methods = errors["slots"](image, obj, sec, dest, range(0, 48, 8), TABLE)
                for (code_addr, method, _), (_, token) in zip(methods.values(), errors["VTABLE"], strict=True):
                    require(token in method, "error method")
                    roots[code_addr] = method
                edge["methods"] = TABLE
            elif addr in (0x14cb5e0, 0x14cb950):
                require(val == 0, "trait offset")
                edge["table"] = trait(image, obj, sec, dest)
            else:
                require(addr == 0x14cba50 and dest == 0x4559d0, "unknown data")
                ty = obj.data[sec][val:val+16]
                require(ty == read_at(image, dest, 16), "Utf8Error TypeId")
                edge["type_id"] = ty.hex()
            links.append(edge)
        require(len(links) == len(fields), "missing edge")
        dependency = {REGULAR: None, IO: None, DISPLAY: "rust-alloc", DEBUG: "rust-core",
                      BULK: "rust-alloc"}.get(addr, "vendored-crates")
        row = dict(start=addr, end=end, symbol=name.split(".llvm.")[0], codegen_units=count,
                   dependency=dependency, source_offset=len(code), source_body_sha256=digest(src),
                   target_body_sha256=digest(target), comparison=metrics, bindings=links, relocations=fields)
        (checks if addr in RECHECKED else rows).append(row)
        code.extend(src)
    return dict(target_sha256=SHA256, records=rows, rechecked=checks), code


def controls(image, one, many):
    for addr, reason in [(0x150bd64, "regular mode"), (0x153fee7, "caller reference"),
                         (0x4315af, "I/O template"), (0x442e16, "failure template"),
                         (0x64e11b8, "GOT"), (0x63fa3f0, "wrong dispatch slot"), (0x4559d0, "Utf8Error TypeId")]:
        changed = copy(image)
        if addr in image.relative():
            changed.relative_map = image.relative().copy()
            changed.relative_map[addr] = 0
        else:
            changed.blob = bytearray(image.blob)
            changed.blob[image.offset(addr)] ^= 1
        try:
            verify(changed, one, many)
        except ValueError as error:
            require(str(error) == reason, "unexpected rejection " + str(error))
        else:
            raise ValueError("accepted " + reason)
    print("Rejected opcode, mode, predicate, both templates, output formatter, dispatch and TypeId mutations.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("one", type=Path)
    parser.add_argument("many", type=Path)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = load_image()
    one, many = units(args.one), units(args.many)
    doc, code = verify(image, one, many)
    for row in doc["records"] + doc["rechecked"]:
        print(hex(row["start"]), row["comparison"]["raw_equal_bytes"], "raw of",
              row["end"]-row["start"], "bytes,", len(row["relocations"]), "relocations")
    controls(image, one, many)
    for filename, content in [("records.json", json.dumps(doc, indent=2) + "\n"),
                              ("rebuilt.hex", code.hex() + "\n")]:
        path = HERE / filename
        if args.save:
            path.write_text(content)
        else:
            require(path.read_text() == content, f"changed {filename}")

"""Follow #115 timestamp errors to the actual linked anyhow constructors and vtables."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
parent = runpy.run_path(str(HERE.parent / "RE-001-node115-foundation-bucket-timestamp/verify.py"))
Build, read_at, code_symbol = (parent[key] for key in ("Build", "read_at", "code_symbol"))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require

GOT = dict(parent["GOT"])
GOT.update({0x64e00b8: (0x5c8afb0, "Backtrace7capture"), 0x64df480: (0x6355830, "_rjem_malloc"),
            0x64df490: (0x141e251, "handle_alloc_error"), 0x64df4a0: (0x635de30, "_rjem_sdallocx")})
VTABLE = [(0x14cb790, "object_drop"), (0x14cb650, "object_ref"), (0x14cb9a0, "object_boxed"),
          (0x14cba20, "object_downcast"), (0x14cbd80, "object_drop_front"), (0x14cb8c0, "no_backtrace")]
TABLES = {0x63f9a38: (24, [0x14c5690, 0x15e7b00, 0x15e7b40, 0x63f9a18, 0x14c5840, 0x14c5af0,
                         0x14c5750, 0x15e0dd0, 0x14c58a0]),
          0x63fa0c8: (80, [0x14c4960, 0x14cd240, 0x14cd390, 0x63fa0a8, 0x14cd380, 0x14c5a60,
                          0x14c5760, 0x14c5780, 0x14c58d0])}


def slots(image, build, section, address, offsets, expected):
    edges = {}
    for (pos, kind, addend, (label, sec, _)), offset, target in zip(
            build.operands(section), offsets, expected, strict=True):
        require((pos, kind, addend) == (offset, 1, 0), "absolute vtable relocation")
        require(image.relative()[address + pos] == target, "wrong dispatch slot")
        edges[pos] = (target, code_symbol(build, label, sec), sec)
    return edges


def trait_table(image, build, section, dest):
    size, targets = TABLES[dest]
    header = struct.pack("<QQ", size, 8)
    require(len(build.data[section]) == 88 and build.data[section][8:24] == header
            and read_at(image, dest + 8, 16) == header, "Error layout")
    entries = slots(image, build, section, dest, [0, *range(24, 88, 8)], targets)
    display, _, sec = entries[40]
    require(len(build.data[sec]) == 32 and build.data[sec][8:24] == header
            and read_at(image, display + 8, 16) == header, "Display layout")
    display_entries = slots(image, build, sec, display, [0, 24], [targets[0], targets[2]])
    require(display_entries[0] == entries[0] and display_entries[24] == entries[32], "Display dispatch")
    return dict(size=size, alignment=8, slots=[dict(offset=k, destination=v[0],
                symbol=parent["symbol_label"](v[1]) if k != 40 else "Display vtable") for k, v in entries.items()])


EXPECTED_MAIN_RS_EXACT = ['#[global_allocator]', 'static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;', 'fn main() {', '    foundation_error_replay::time_roots();', '}']

def main_rs_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_MAIN_RS_EXACT else 'main.rs'

EXPECTED_CARGO_TOML_EXACT = ['[workspace]', '', '[package]', 'name = "foundation-error-replay"', 'version = "0.1.0"', 'edition = "2024"', 'publish = false', '', '[lib]', 'path = "roots.rs"', 'crate-type = ["rlib"]', '', '[[bin]]', 'name = "error-probe"', 'path = "main.rs"', '', '[dependencies]', 'tikv-jemallocator = "=0.6.0"', 'anyhow = { path = "../../../src/node115-base/vendor/anyhow-1.0.86" }', 'node115-base = { path = "../../../src/node115-base" }', '', '[patch.crates-io]', 'autocfg = { path = "../../../src/node-runtime/vendor/autocfg-1.5.1" }', 'num-traits = { path = "../../../src/node-runtime/vendor/num-traits-0.2.19" }', '', '[profile.release]', 'lto = "thin"', 'overflow-checks = true']

def cargo_toml_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_CARGO_TOML_EXACT else 'Cargo.toml'


def verify(image, deps):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if main_rs_exact_mismatch(open(_exact_dir / 'main.rs').read().splitlines()):
        raise AssertionError('main.rs exact mismatch')
    if cargo_toml_exact_mismatch(open(_exact_dir / 'Cargo.toml').read().splitlines()):
        raise AssertionError('Cargo.toml exact mismatch')
    candidates = []
    definitions = {}
    for path in sorted(deps.glob("error_probe-*.node115_base-*.rcgu.o")):
        build = Build(path.read_bytes())
        for name in build.functions:
            definitions.setdefault(name, []).append(build)
            if "14invalid_millis17h" in name:
                candidates.append((build, name))
    (build, root), = candidates
    # A ThinLTO call can cross codegen units. Resolve the complete promoted
    # symbol first and retain its actual defining object for subsequent edges.
    def owner(caller, symbol):
        if symbol in caller.functions:
            return caller
        result, = definitions[symbol]
        return result

    queue = {0x1567a50: (build, root)}
    rel = image.relative()
    code = bytearray()
    records, checks = [], []
    for start in [0x1567a50, 0x14cbdd0, 0x14cc590, 0x14c4960, *(t for t, _ in VTABLE)]:
        build, name = queue[start]
        sections = {n: sec for n, sec, _ in build.symbols if sec}
        source, masks = build.functions[name]
        _, end = image.exact_fde(start)
        target = read_at(image, start, end - start)
        metrics = compare(source, target, masks)
        require(metrics["relocation_qualified"], f"body mismatch at {start:#x}")
        changed = bytearray(target)
        changed[0] ^= 1
        require(not compare(source, changed, masks)["relocation_qualified"], "opcode control")
        bindings = []
        for pos, kind, addend, (label, sec, value) in build.operands(sections[name]):
            require(addend == -4, "relative operand")
            dest = start + pos + 4 + struct.unpack_from("<i", target, pos)[0]
            edge = dict(offset=pos, kind=kind, destination=dest)
            symbol = code_symbol(build, label, sec)
            if kind == 9:
                callee, token = GOT[dest]
                require(rel[dest] == callee and token in symbol, "GOT destination")
                edge.update(symbol=symbol, resolved=callee)
            elif kind == 4:
                edge["symbol"] = symbol.split(".llvm.")[0]
                if dest == 0x63f0a50:
                    require(parent["plt_import"](image, dest) == symbol == "_Unwind_Resume", "PLT binding")
                elif dest == 0x1553950:
                    require("LazyLock" in symbol and "drop" in symbol, "backtrace cleanup")
                else:
                    token = {0x14cbdd0: "3msg17h", 0x14cc590: "9construct17h", 0x14c4960: "drop_in_place"}[dest]
                    require(token in symbol, "helper method")
                    queue[dest] = owner(build, symbol), symbol
            elif kind == 2 and dest in parent["LITERALS"]:
                literal = parent["LITERALS"][dest]
                require(build.data[sec][value:value + len(literal)] == literal == read_at(image, dest, len(literal)),
                        "diagnostic literal")
                edge["bytes"] = literal.hex()
            elif kind == 2 and dest == 0x14ce760:
                require("LimitedDisplay" in symbol, "timestamp display")
                edge["symbol"] = symbol.split(".llvm.")[0]
            elif kind == 2 and dest == 0x63fa198:
                require(value == 0 and len(build.data[sec]) == 48, "error vtable size")
                methods = slots(image, build, sec, dest, range(0, 48, 8), [t for t, _ in VTABLE])
                for (addr, method, _), (_, token) in zip(methods.values(), VTABLE, strict=True):
                    require(token in method, "error method")
                    queue[addr] = owner(build, method), method
                edge["methods"] = [addr for addr, _ in VTABLE]
            elif kind == 2 and dest in TABLES:
                require(value == 0, "trait offset")
                edge["table"] = trait_table(image, build, sec, dest)
            else:
                require(kind == 2 and dest == 0x454c30 and start == 0x14cba20, "unexpected data reference")
                ty = build.data[sec][value:value + 16]
                require(len(ty) == 16 and ty == read_at(image, dest, 16), "String TypeId")
                edge["type_id"] = ty.hex()
            bindings.append(edge)
        require(len(bindings) == len(masks), "missing relocation")
        row = dict(start=start, end=end, symbol=name.split(".llvm.")[0], source_offset=len(code), source_body_sha256=digest(source),
                   target_body_sha256=digest(target), comparison=metrics, relocations=masks, bindings=bindings)
        (records if name.startswith("_ZN6anyhow") else checks).append(row)
        code.extend(source)
    print("Verified timestamp caller, message, constructor, cleanup, six dispatch methods and String TypeId")
    print(len(records), "anyhow bodies,", sum(r["end"]-r["start"] for r in records), "bytes,",
          sum(r["comparison"]["raw_equal_bytes"] for r in records), "raw equal")
    return dict(target_sha256=SHA256, records=records, supporting=checks), code


def controls(image, deps):
    from copy import copy

    for location, failure in [(0x63fa1b0, "wrong dispatch slot"), (0x64df480, "GOT destination"),
                              (0x454c30, "String TypeId"), (0x63fa0d0, "Error layout")]:
        changed = copy(image)
        if location in image.relative():
            changed.relative_map = image.relative().copy()
            changed.relative_map[location] = 0x14cb790
        else:
            changed.blob = bytearray(image.blob)
            changed.blob[image.offset(location)] ^= 1
        try:
            verify(changed, deps)
        except ValueError as exc:
            require(str(exc) == failure, "unexpected control failure: " + str(exc))
        else:
            raise ValueError("accepted changed " + failure)
    print("Rejected altered opcodes, dispatch, allocator, String TypeId and boxed layout.")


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

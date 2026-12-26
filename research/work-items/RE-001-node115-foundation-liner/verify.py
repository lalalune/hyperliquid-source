"""Replay lazy writer initialization and I/O diagnostics from post-ThinLTO ET_REL objects."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
shared = runpy.run_path(str(HERE.parent / "RE-001-node115-foundation-map-helpers/verify.py"))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require

read_at = shared["read_at"]
bucket = shared["bucket"]
# Distinct child and path handlers have indistinguishable instructions. Bind the
# source formatter, location, template and parent before assigning them.
BODIES = {
    0x14c3950: (16, "5Liner6writer17h", None),
    0x14c3ac0: (16, "5Liner6writer28_", None),
    0x1565e50: (16, "11child_error17h", None),
    0x1565ec0: (16, "13command_error17h", None),
    0x1500960: (16, "fmt..Display$GT$3fmt", "rust-core"),
    0x156d7e0: (16, "fmt..Debug$GT$3fmt", "rust-core"),
    0x15b6b70: (16, "OpenOptions4open", "rust-std"),
    0x14c48d0: (1, "drop_in_place$LT$core..option..Option", "rust-core"),
    0x1533e80: (1, "9flush_buf17h", "rust-std"),
}
EXISTING = {
    0x15343d0: (16, "fmt..Debug$GT$3fmt", "rust-core"),
    0x14c4d00: (16, "drop_in_place$LT$std..io..error..Error", "rust-core"),
    0x1569f30: (16, "drop_in_place$LT$std..io..error..Error", "rust-core"),
}
LOCATIONS = {
    0x63f8e10: ("base/src/liner.rs", 75, 29),
    0x63fe618: ("base/src/ren.rs", 209, 21),
    0x63fe630: ("base/src/ren.rs", 262, 21),
}
FORMATS = {0x4304a5: b"\xc0\x02: \xc0\0", 0x444a49: b"\xc0\x02, \xc0\x02: \xc0\0"}
GOT = {
    "_rjem_malloc": 0x6355830, "_rjem_sdallocx": 0x635de30,
    "12handle_error": 0x141e264, "7Display3fmt": 0x5ca84b0,
    "9panic_fmt": 0x1680e80, "16panic_in_cleanup": 0x1680cab,
    "9Formatter3pad": 0x167fa70, "5Debug3fmt": 0x5ca73b0,
    "19from_bytes_with_nul": 0x167e030, "9DebugList5entry": 0x167e150,
    "16slice_index_fail": 0x16817e0, "4Drop4drop": 0x5caa040,
}
EXTERNAL = {"memcpy", "close", "memmove", "__errno_location", "write"}


def index(directory):
    funcs = []
    for obj in sorted(directory.glob("diag_probe.diag_probe*.rcgu.o")):
        build = shared["common"]["Build"](obj.read_bytes())
        for name, section, _ in build.symbols:
            if section and name in build.functions:
                funcs.append((name, section, build))
    return funcs


def imports(image):
    slots = {}
    for addr, kind, addend, symbol in image.relocations():
        if kind == 6 and not addend:
            row = image.named[".dynsym"]["address"] + symbol * 24
            idx, = struct.unpack("<I", read_at(image, row, 4))
            start = image.named[".dynstr"]["address"] + idx
            slots[addr] = read_at(image, start, 96).split(b"\0")[0].decode()
    return slots


def source_location(build, section):
    _, length, line, col = struct.unpack("<QQII", build.data[section])
    (pos, kind, addend, (_, name, offset)), = build.operands(section)
    require((pos, kind) == (0, 1), "source Location")
    path = build.data[name][offset+addend:offset+addend+length].decode()
    require(Path(path).read_text().splitlines()[line-1][col-1:].startswith("panic!("), "source panic")
    return [path, line, col]


def destination(target, start, pos):
    return start + pos + 4 + struct.unpack_from("<i", target, pos)[0]


def check_format(image, address, raw):
    require(read_at(image, address, len(raw)) == raw == FORMATS[address], "format")


def bind(image, slots, build, section, start, target):
    links = []
    for pos, kind, addend, (label, sec, value) in build.operands(section):
        require(kind in (2, 4, 9) and addend == -4, "relocation kind")
        dest = destination(target, start, pos)
        symbol = bucket["code_symbol"](build, label, sec)
        link = dict(offset=pos, target=dest, symbol=symbol.split(".llvm.")[0])
        if dest in FORMATS:
            raw = build.data[sec][value:value + len(FORMATS[dest])]
            check_format(image, dest, raw)
            link["format_hex"] = raw.hex()
        elif dest in LOCATIONS:
            location = image.location(dest, image.relative())
            require(location == LOCATIONS[dest], "panic path")
            link.update(source_location=source_location(build, sec), target_location=location)
        elif kind == 9:
            if symbol in EXTERNAL:
                require(slots.get(dest) == symbol, "dynamic import")
            else:
                match, = [expected for suffix, expected in GOT.items() if symbol.endswith(suffix)]
                require(image.relative().get(dest) == match, "GOT callee")
                link["resolved"] = match
        elif symbol == "_Unwind_Resume":
            require(bucket["plt_import"](image, dest) == symbol, "unwind")
        elif dest in BODIES or dest in EXISTING:
            _, marker, _ = (BODIES | EXISTING)[dest]
            require(marker in symbol, "direct callee")
        elif dest == 0x1538380:
            require("drop_in_place$LT$std..io..error..Error" in symbol, "flush cleanup")
        elif dest in (0x64c2fb8, 0x63fd680):
            msg = (b"file name contained an unexpected NUL byte" if dest == 0x64c2fb8
                   else b"failed to write the buffered data")
            require(read_at(image, image.relative()[dest], len(msg)) == msg, "I/O message")
            link["message"] = msg.decode()
        elif dest in (0x64c34d0, 0x64c3960):
            link["target_location"] = image.location(dest, image.relative())
        else:
            require(dest in (0x5c97060, 0x5c810e0, 0x5c78c10, 0x46eadc, 0x46e84e, 0x63fe6d8),
                    "other open or debug operand")
        links.append(link)
    return links


def check(image, row, body):
    start = row["start"]
    target = read_at(image, start, row["end"] - start)
    metrics = compare(body, target, row["relocations"])
    require(metrics["relocation_qualified"], "body")
    for link in row["bindings"]:
        require(destination(target, start, link["offset"]) == link["target"], "redirect")
    return metrics


EXPECTED_MAIN_RS_EXACT = ['#![forbid(unsafe_code)]', '#[global_allocator]', 'static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;', '', 'mod liner {', '    include!("../../../src/node115-base/src/liner.rs");', '    include!("diagnostics.rs");', '}', '', 'fn main() {', '    liner::roots();', '}']

def main_rs_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_MAIN_RS_EXACT else 'main.rs'

EXPECTED_DIAGNOSTICS_RS_EXACT = ['use std::{io, process::Child};', '', 'pub fn child_error(child: &&Child, error: io::Error) -> ! {', '    panic!("{:?}: {error}", *child)', '}', 'pub fn command_error(command: &&String, args: &&Vec<String>, error: io::Error) -> ! {', '    panic!("{}, {:?}: {error}", *command, *args)', '}', '#[inline(never)]', 'pub fn roots() {', '    std::hint::black_box(Liner::new as fn(String) -> Liner);', '    use std::io::Write;', '    std::hint::black_box(BufWriter::<File>::flush as fn(&mut BufWriter<File>) -> io::Result<()>);', '    std::hint::black_box(std::ptr::drop_in_place::<Option<BufWriter<File>>> as *const ());', '    std::hint::black_box(std::ptr::drop_in_place::<io::Error> as *const ());', '    std::hint::black_box((', '        Liner::writer as fn(&mut Liner) -> &mut BufWriter<File>,', '        child_error as fn(&&Child, io::Error) -> !,', '        command_error as fn(&&String, &&Vec<String>, io::Error) -> !,', '    ));', '}']

def diagnostics_rs_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_DIAGNOSTICS_RS_EXACT else 'diagnostics.rs'


def verify(image, many, single):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if main_rs_exact_mismatch(open(_exact_dir / 'main.rs').read().splitlines()):
        raise AssertionError('main.rs exact mismatch')
    if diagnostics_rs_exact_mismatch(open(_exact_dir / 'diagnostics.rs').read().splitlines()):
        raise AssertionError('diagnostics.rs exact mismatch')
    functions = {16: index(many), 1: index(single)}
    slots = imports(image)
    parents = []
    for site, expected in [(0x14c3a57, 0x14c3ac0), (0x1565bbc, 0x1565e50), (0x1565da4, 0x1565ec0)]:
        raw = read_at(image, site, 5)
        require(raw[0] == 0xe8 and destination(raw, site, 1) == expected, "parent")
        parents.append(dict(call=site, target=expected))
    records, rechecked, code = [], [], bytearray()
    for start, (cg, marker, dependency) in (BODIES | EXISTING).items():
        _, end = image.exact_fde(start)
        target = read_at(image, start, end-start)
        name, section, build = next((n, s, b) for n, s, b in functions[cg]
                                    if marker in n and len(b.functions[n][0]) == len(target)
                                    and compare(b.functions[n][0], target, b.functions[n][1])["relocation_qualified"])
        body, fields = build.functions[name]
        links = bind(image, slots, build, section, start, target)
        require(len(links) == len(fields), "missing operand")
        row = dict(start=start, end=end, symbol=name, codegen_units=cg, dependency=dependency,
                   source_offset=len(code), source_body_sha256=digest(body), target_body_sha256=digest(target),
                   relocations=fields, bindings=links)
        row["comparison"] = check(image, row, body)
        (records if start in BODIES else rechecked).append(row)
        code.extend(body)
        print(f"{start:#x} {len(body)} bytes, {row['comparison']['raw_equal_bytes']} raw equal, {len(links)} operands")
    definitions = {r["start"]: r["symbol"] for r in records + rechecked}
    for row in records[:4]:
        for link in row["bindings"]:
            if link["target"] in definitions and link["target"] != 0x14c48d0:
                require(link["symbol"] == definitions[link["target"]], "wrong specialization")
    image.blob = bytearray(image.blob)
    for row in records:
        offset = row["source_offset"]
        source = bytes(code[offset:offset+row["end"]-row["start"]])
        for delta in [0] + [b["offset"] for b in row["bindings"]]:
            pos = image.offset(row["start"] + delta)
            image.blob[pos] ^= 1
            try:
                check(image, row, source)
            except ValueError as exc:
                require(str(exc) == ("body" if delta == 0 else "redirect"), "mutation reason")
            else:
                raise ValueError("accepted changed instruction or operand")
            finally:
                image.blob[pos] ^= 1
    for address, template in FORMATS.items():
        pos = image.offset(address) + 2
        image.blob[pos] ^= 1
        try:
            check_format(image, address, template)
        except ValueError as exc:
            require(str(exc) == "format", "mutation reason")
        else:
            raise ValueError("accepted changed template")
        finally:
            image.blob[pos] ^= 1
    print("Rejected changed entry opcodes, all redirected operands and changed separators.")
    return dict(target_sha256=SHA256, parents=parents, records=records, rechecked=rechecked), code


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("many", type=Path)
    parser.add_argument("single", type=Path)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    doc, code = verify(load_image(), args.many, args.single)
    for filename, content in [("records.json", json.dumps(doc, indent=2) + "\n"),
                              ("rebuilt.hex", code.hex() + "\n")]:
        path = HERE / filename
        if args.save:
            path.write_text(content)
        else:
            require(path.read_text() == content, f"changed {filename}")

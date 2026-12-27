"""Verify the #115 file age routine, error closures, and clock error formatter."""
import argparse
from copy import copy
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
shared = runpy.run_path(str(HERE.parent / "RE-001-node115-foundation-record-writer/verify.py"))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require

Build, read_at, code_symbol = (shared[k] for k in ("Build", "read_at", "code_symbol"))
AGE, MTIME, STAT, CLOCK_ERROR = 0x1505b70, 0x1505ce0, 0x1505d60, 0x5caab50
MESSAGES = {
    STAT: (0x449abb, b"\x11fod_age metadata \xc0\x02: \xc0\0"),
    MTIME: (0x446b26, b"!fod_age could not get file mtime \xc0\x02: \xc0\0"),
    AGE: (0x448ac7, b"7fod_age could not convert file mtime to SystemDuration \xc0\x02: \xc0\0"),
    CLOCK_ERROR: (0x94a328, b"second time provided was later than self"),
}
POOLS = {0x451210: 16, 0x450170: 16, 0x4599a0: 8, 0x459010: 8}
GOT = {**shared["GOT"], 0x64e0930: (0x5c9c810, "2fs8metadata"),
       0x64e01c0: (CLOCK_ERROR, "15SystemTimeError")}
DIRECT = {**shared["DIRECT"], STAT: "7fod_age28_", MTIME: "7fod_age28_",
          0x5c842e0: "8Timespec3now", 0x5c84210: "8Timespec12sub_timespec"}
# These caller instructions distinguish the tag branch, two routes to the
# fallback, entry failures and the comparison of successive successes.
CALLER = {
    0x1567c21: "833e010f8584020000", 0x1567c37: "488d0d826ae904", 0x1567c4b: "ff15778df704",
    0x1567c93: "4c8b2db68df704", 0x1567e68: "41ffd548ffcd", 0x1567e6e: "837c2430010f85af000000",
    0x1567ebc: "ff158e8bf704", 0x1567eda: "ff15708bf704", 0x1568064: "41ffd5837c2430017522",
    0x156809c: "660f2ec10f839afeffff", 0x15680a6: "660f2ec80f8394feffff",
    0x15680fa: "f2410f11442408",
}


def caller(image):
    require(image.exact_fde(0x1567c10)[1] == 0x1568217, "caller FDE")
    for pc, expected in CALLER.items():
        require(read_at(image, pc, len(expected)//2).hex() == expected, f"caller {pc:#x}")
    rel = image.relative()
    require(image.location(0x63fe6c0, rel) == ("base/src/fodname.rs", 29, 35)
            and rel[0x64e09c8] == 0x1501f40 and rel[0x64e0a50] == AGE, "listing/age slot")


def invalid_timestamp(image, std, symbol):
    sec, = [s for name, s, _ in std.symbols if s and name == symbol]
    (p, k, add, (_, msg, off)), = std.operands(sec)
    require((p, k, add) == (0, 1, 0) and len(std.data[sec]) == 24 and
            std.data[sec][8:] == read_at(image, 0x64c3358, 16) == struct.pack("<QQ", 17, 21), "error record")
    text = std.data[msg][off:off+17]
    require(image.relative()[0x64c3350] == 0x9493a7 and
            read_at(image, 0x9493a7, 17) == text == b"invalid timestamp", "invalid timestamp")
    return text.hex()


def check_body(image, obj, name, start):
    source, masks = obj.functions[name]
    _, end = image.exact_fde(start)
    target = read_at(image, start, end-start)
    metrics = compare(source, target, masks)
    require(metrics["relocation_qualified"], f"body {start:#x}")
    require(not compare(source, bytes([target[0]^1])+target[1:], masks)["relocation_qualified"], "opcode")
    return source, target, masks, metrics


EXPECTED_VALIDATION_TXT_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'Replay a', '0x1505b70 313 raw of 360 bytes, 14 relocations', '0x1505d60 90 raw of 115 bytes, 8 relocations', '0x1505ce0 90 raw of 115 bytes, 8 relocations', '0x5caab50 21 raw of 25 bytes, 1 relocations', '0x5c842e0 149 raw of 201 bytes, 16 relocations', '0x5c84210 180 raw of 198 bytes, 5 relocations', 'Rejected opcode, minimum branch, age slot, call, template, divisor, timestamp and GOT changes.', 'Replay b', '0x1505b70 313 raw of 360 bytes, 14 relocations', '0x1505d60 90 raw of 115 bytes, 8 relocations', '0x1505ce0 90 raw of 115 bytes, 8 relocations', '0x5caab50 21 raw of 25 bytes, 1 relocations', '0x5c842e0 149 raw of 201 bytes, 16 relocations', '0x5c84210 180 raw of 198 bytes, 5 relocations', 'Rejected opcode, minimum branch, age slot, call, template, divisor, timestamp and GOT changes.', 'test file_age::tests::fractions_are_truncated_before_adding_seconds ... ok', 'test listing_reduces_successful_ages_and_falls_back_only_if_needed ... ok']

def validation_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_TXT_EXACT else 'validation.txt'


def verify(image, obj, std):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if validation_txt_exact_mismatch(open(_exact_dir / 'validation.txt').read().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
    caller(image)
    name, = [n for n in obj.functions if "7fod_age17h" in n]
    pending = {AGE: (obj, name)}
    rows, supporting, code = [], [], bytearray()
    for start in (AGE, STAT, MTIME, CLOCK_ERROR):
        build, name = pending[start]
        section, = [s for n, s, _ in build.symbols if n == name and s]
        source, target, masks, result = check_body(image, build, name, start)
        dest_msg, message = MESSAGES[start]
        links = []
        for pos, kind, addend, (label, sec, value) in build.operands(section):
            require(kind in (2, 4, 9) and addend == -4, "relative operand")
            dest = start+pos+4+struct.unpack_from("<i", target, pos)[0]
            symbol = code_symbol(build, label, sec)
            edge = dict(offset=pos, kind=kind, destination=dest)
            if kind == 9:
                addr, token = GOT[dest]
                require(token in symbol and image.relative()[dest] == addr, "GOT")
                edge.update(symbol=symbol, resolved=addr)
                if addr == CLOCK_ERROR:
                    pending[addr] = (std, symbol)
            elif dest in DIRECT:
                require(kind == (2 if dest == 0x15ebba0 else 4) and DIRECT[dest] in symbol, "direct")
                edge["symbol"] = symbol.split(".llvm.")[0]
                if dest in (STAT, MTIME):
                    pending[dest] = (obj, symbol)
                elif dest in (0x5c84210, 0x5c842e0):
                    src, captured, fields, comparison = check_body(image, std, symbol, dest)
                    supporting.append(dict(start=dest, end=dest+len(src), source_body_sha256=digest(src),
                                           target_body_sha256=digest(captured), comparison=comparison,
                                           relocations=fields, source_offset=len(code)))
                    code.extend(src)
            elif kind == 4:
                require(dest == 0x63f0a50 and shared["errors"]["parent"]["plt_import"](image, dest)
                        == symbol == "_Unwind_Resume", "unwind")
                edge["symbol"] = symbol
            elif dest in POOLS:
                data = build.data[sec][value:value+POOLS[dest]]
                require(len(data) == POOLS[dest] and read_at(image, dest, len(data)) == data, "constant")
                edge["constant"] = data.hex()
            elif dest == 0x64c3350:
                edge["message"] = invalid_timestamp(image, std, symbol)
            else:
                require(dest == dest_msg and build.data[sec][value:value+len(message)]
                        == read_at(image, dest, len(message)) == message, "message")
                edge["format"] = message.hex()
            links.append(edge)
        require(len(links) == len(masks) and sum("format" in e for e in links) == 1, "operand count")
        rows.append(dict(start=start, end=start+len(source), symbol=name.split(".llvm.")[0],
                         source_offset=len(code), source_body_sha256=digest(source), target_body_sha256=digest(target),
                         comparison=result, relocations=masks, bindings=links,
                         dependency="rust-std" if start == CLOCK_ERROR else None))
        code.extend(source)
    require({r["start"] for r in supporting} == {0x5c84210, 0x5c842e0}, "clock callees")
    return dict(target_sha256=SHA256, records=rows, rechecked=supporting), code


def controls(image, obj, std):
    for address, failure in [(0x15680a0, "caller 0x156809c"), (0x64e0a50, "listing/age slot"),
                             (0x1505b70+261, "direct"), (0x449abb, "message"),
                             (0x4599a0, "constant"), (0x9493a7, "invalid timestamp"), (0x64e01c0, "GOT")]:
        changed = copy(image)
        if address in image.relative():
            changed.relative_map = image.relative().copy()
            changed.relative_map[address] = 0
        else:
            changed.blob = bytearray(image.blob)
            if address == AGE+261:
                struct.pack_into("<i", changed.blob, image.offset(address), 0x5c84210-address-4)
            else:
                changed.blob[image.offset(address)] ^= 1
        try:
            verify(changed, obj, std)
        except ValueError as exc:
            require(str(exc) == failure, "wrong rejection " + str(exc))
        else:
            raise ValueError("accepted mutation")
    print("Rejected opcode, minimum branch, age slot, call, template, divisor, timestamp and GOT changes.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("deps", type=Path)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = load_image()
    probe, = args.deps.glob("faprobe.faprobe*.rcgu.o")
    sysroot, = args.deps.glob("faprobe.std-*.rcgu.o")
    obj, std = Build(probe.read_bytes()), Build(sysroot.read_bytes())
    doc, code = verify(image, obj, std)
    for row in doc["records"] + doc["rechecked"]:
        print(hex(row["start"]), row["comparison"]["raw_equal_bytes"], "raw of",
              row["end"]-row["start"], "bytes,", len(row["relocations"]), "relocations")
    controls(image, obj, std)
    for filename, content in [("records.json", json.dumps(doc, indent=2) + "\n"),
                              ("rebuilt.hex", code.hex() + "\n")]:
        path = HERE / filename
        if args.save:
            path.write_text(content)
        else:
            require(path.read_text() == content, f"changed {filename}")

"""Compare std::io::Write::write_all_vectored for log4rs 1.3.0 append::console::WriterLock with node #115.

0x4746200 is the write_all_vectored slot of the WriterLock vtable at 0x64950b8 (slot 0x64950e0, after flush 0x47475c0
and write_all 0x4747680). Both WriterLock arms call the one StdWriterLock::write 0x474a5f0 through GOT slot 0x64eaf98,
and the error path calls drop_in_place<io::Error> 0x4746700 by reference.

0x474e140 is core drop_in_place<Vec<log4rs::encode::pattern::parser::Piece>> from the same build. Its two direct
callees are <Vec<Vec<Piece>> as Drop>::drop 0x474e6c0 and drop_in_place<Piece> 0x474dde0; the latter is called by
the registered log4rs Parser::next 0x4744b60, which verify() checks.

census.py                          verify stored records against the authenticated capture
census.py --write BUILD [BUILD2]   extract from build.sh output; BUILD2 must reproduce BUILD
"""
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("deps_wave_join", HERE.parent / "RE-002-node115-deps-wave-join/census.py")
join = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(join)
require, digest = join.require, join.digest
REL = HERE.relative_to(join.ROOT).as_posix()
ONE = "cgu16/release/deps/*.o"
PIN = "pinned/release/deps/*.o"
KINDS = dict([(ONE, "rustc 1.95.0 ThinLTO build (16 codegen units) of log4rs 1.3.0 with console, rolling-file, compound-policy, fixed-window, size-trigger and pattern-encoder features"),
              (PIN, "rustc 1.95.0 ThinLTO build (16 codegen units) of log4rs 1.3.0, same features plus file-appender, dependencies pinned to the node's recovered versions")])
ENTRY = "_ZN3std2io5Write18write_all_vectored17h"
LABEL = ("log4rs 1.3.0 append::console::WriterLock: std 1.95.0 io::Write::write_all_vectored default method (vtable slot 0x64950e0); "
         "both writer arms reach StdWriterLock::write 0x474a5f0 through one GOT slot")
DROP_VEC_PIECE = "_ZN4core3ptr82drop_in_place$LT$alloc..vec..Vec$LT$log4rs..encode..pattern..parser..Piece$GT$$GT$17h"
PIECE_LABEL = ("log4rs 1.3.0 encode::pattern::parser: core 1.95.0 drop_in_place<Vec<Piece>> (80-byte Piece: Text, Argument, Error); "
               "calls Vec<Vec<Piece>>::drop 0x474e6c0 and drop_in_place<Piece> 0x474dde0")
DROP_ONE_PIECE = "_ZN4core3ptr59drop_in_place$LT$log4rs..encode..pattern..parser..Piece$GT$17h"
ONE_PIECE_LABEL = ("log4rs 1.3.0 encode::pattern::parser: core 1.95.0 drop_in_place<Piece> (tag niche at +0; Argument tail-jumps to "
                   "drop_in_place<Vec<Vec<Piece>>> 0x474dae0, Error frees its String)")
VEC_DROP = "_ZN70_$LT$alloc..vec..Vec$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h"
ARGS_LABEL = ("log4rs 1.3.0 encode::pattern::parser: alloc 1.95.0 <Vec<Vec<Piece>> as Drop>::drop (Formatter args; recursive, "
              "landing pad calls drop_in_place<Piece> 0x474dde0)")
PARSER_NEXT, DROP_PIECE, DROP_ARGS, DROP_VEC_ARGS = 0x4744B60, 0x474DDE0, 0x474E6C0, 0x474DAE0
CONFIG_ERRORS = "_ZN4core3ptr80drop_in_place$LT$alloc..vec..Vec$LT$log4rs..config..runtime..ConfigError$GT$$GT$17h"
CONFIG_LABEL = ("log4rs 1.3.0 config::runtime: core 1.95.0 drop_in_place<Vec<ConfigError>> (called by ConfigBuilder::build_lossy "
                "0x4748500; variant jump table 0x7df924)")
BUILD_LOSSY, CONFIG_DROP, CONFIG_TABLE = 0x4748500, 0x4748270, 0x7DF924
VTABLE_SLOTS = dict([(0x64950D0, 0x47475C0), (0x64950D8, 0x4747680), (0x64950E0, 0x4746200)])
WRITE_SLOT, WRITE, DROP_ERROR = 0x64EAF98, 0x474A5F0, 0x4746700
TARGETS = dict((row[0], row[1:]) for row in [
    (0x4746200, ONE, ENTRY, LABEL, "vendored-crates", ()),
    (0x474E140, ONE, DROP_VEC_PIECE, PIECE_LABEL, "vendored-crates", ((1, DROP_ARGS), (4, DROP_PIECE))),
    (0x474DDE0, PIN, DROP_ONE_PIECE, ONE_PIECE_LABEL, "vendored-crates", ((0, DROP_VEC_ARGS),)),
    (0x474E6C0, PIN, VEC_DROP, ARGS_LABEL, "vendored-crates", ()),
    (0x4748270, PIN, CONFIG_ERRORS, CONFIG_LABEL, "vendored-crates", ((0, CONFIG_TABLE),)),
])


def got_target(data, slot):
    """Target of the R_X86_64_RELATIVE relocation that fills a GOT slot."""
    offset, = struct.unpack_from("<Q", data, 0x28)
    count, = struct.unpack_from("<H", data, 0x3C)
    for i in range(count):
        _, kind, _, _, start, size, *_ = struct.unpack_from("<IIQQQQIIQQ", data, offset + 64 * i)
        if kind == 4:
            for at, info, addend in struct.iter_unpack("<QQq", data[start:start + size]):
                if at == slot and info == 8:
                    return addend
    return None


def imports(data):
    """Dynamic relocation slots: address -> imported symbol name."""
    offset, = struct.unpack_from("<Q", data, 0x28)
    count, = struct.unpack_from("<H", data, 0x3C)
    heads = [struct.unpack_from("<IIQQQQIIQQ", data, offset + 64 * i) for i in range(count)]
    slots = dict()
    for _, kind, _, _, start, size, link, *_ in heads:
        if kind != 4 or not link:
            continue
        table, strings = heads[link][4], heads[heads[link][6]][4]
        for at, info, _ in struct.iter_unpack("<QQq", data[start:start + size]):
            if info >> 32:
                name = strings + struct.unpack_from("<I", data, table + 24 * (info >> 32))[0]
                slots[at] = data[name:data.index(bytes(1), name)].decode()
    return slots


def loaded(data, va, size):
    """Bytes at a virtual address of a PT_LOAD segment."""
    offset, = struct.unpack_from("<Q", data, 0x20)
    count, = struct.unpack_from("<H", data, 0x38)
    for i in range(count):
        kind, _, start, vaddr, _, filesz, *_ = struct.unpack_from("<IIQQQQQQ", data, offset + 56 * i)
        if kind == 1 and vaddr <= va and va + size <= vaddr + filesz:
            return data[start + va - vaddr:start + va - vaddr + size]
    return None


def reached(data, shift, slots, row, index):
    """Where a relocation field leads: the symbol behind a GOT slot or a PLT stub, or a plain address."""
    def signed(at):
        return int.from_bytes(data[at + shift:at + shift + 4], "little", signed=True)
    f = row["relocations"][index]
    at = row["start"] + f["offset"]
    va = at - f["addend"] + signed(at)
    if va in slots:
        return slots[va]
    skip = 4 if data[va + shift:va + shift + 4] == bytes.fromhex("f30f1efa") else 0
    if data[va + skip + shift:va + skip + shift + 2] == bytes.fromhex("ff25"):
        return slots.get(va + skip + 6 + signed(va + skip + 2), va)
    return va


def extract(build):
    data, _, _, frames, shift = join.image()
    parsed = dict((g, [f for p in sorted(Path(build).glob(g)) if p.read_bytes()[1:4] == b"ELF"
                       for f in join.helper["object_functions_xindex"](p.read_bytes())]) for g in KINDS)
    blob, records = bytearray(), []
    for start, (group, prefix, *_) in sorted(TARGETS.items()):
        end = frames[start]
        target = data[start + shift:end + shift]
        found = []
        for names, body, rels in parsed[group]:
            name = min((n for n in names if n.startswith(prefix)), default=None)
            if name and len(body) == end - start:
                try:
                    res = join.compare(bytes(body), target, join.fields(rels))
                except ValueError:
                    continue
                if res["relocation_qualified"]:
                    found.append((name, bytes(body), tuple(rels), res["raw_equal_bytes"]))
        require(bool(found), "no match for " + hex(start))
        name, body, rels, equal = min(found)
        records.append(dict(
            id=f"node115-log4rs-console-vectored-{start:x}", start=start, end=end, symbol=name, source_offset=len(blob),
            source_body_sha256=digest(body), target_body_sha256=digest(target), raw_equal_bytes=equal,
            relocations=join.fields(rels)))
        blob += body
    return bytes(blob), dict(target_sha256=join.NODE, bodies_sha256=digest(bytes(blob)), totals=totals(records), records=records)


def totals(records):
    return dict(fdes=len(records), bytes=sum(r["end"] - r["start"] for r in records),
                raw_equal_bytes=sum(r["raw_equal_bytes"] for r in records))


def verify(doc, blob):
    data, _, _, frames, shift = join.image()
    slots = imports(data)
    require(doc["target_sha256"] == join.NODE and digest(blob) == doc["bodies_sha256"], "stored digests")
    require([r["start"] for r in doc["records"]] == sorted(TARGETS), "target list")
    for r in doc["records"]:
        a, b = r["start"], r["end"]
        _, prefix, _, _, check = TARGETS[a]
        body, target = blob[r["source_offset"]:r["source_offset"] + b - a], data[a + shift:b + shift]
        require(frames.get(a) == b and r["symbol"].startswith(prefix), "complete FDE and symbol")
        require(digest(body) == r["source_body_sha256"] and digest(target) == r["target_body_sha256"], "body digest")
        require(all(body[f["offset"]:f["offset"] + 4] == bytes(4) for f in r["relocations"]), "relocation fields")
        res = join.compare(body, target, r["relocations"])
        require(res["relocation_qualified"] and res["raw_equal_bytes"] == r["raw_equal_bytes"], "comparison")
        for index, want in check:
            got = reached(data, shift, slots, r, index)
            require(loaded(data, got, len(want)) == want if isinstance(want, bytes) else got == want, "referent")
    for slot, want in VTABLE_SLOTS.items():
        require(got_target(data, slot) == want, "WriterLock vtable slot")
    r = doc["records"][0]
    reach = [reached(data, shift, slots, r, i) for i in range(len(r["relocations"]))]
    require(WRITE_SLOT in reach and DROP_ERROR in reach, "StdWriterLock::write GOT slot and io::Error drop")
    require(got_target(data, WRITE_SLOT) == WRITE, "GOT slot holds StdWriterLock::write")
    require(calls(data, shift, frames, PARSER_NEXT, DROP_PIECE), "Parser::next calls drop_in_place<Piece>")
    require(calls(data, shift, frames, BUILD_LOSSY, CONFIG_DROP), "ConfigBuilder::build_lossy calls drop_in_place<Vec<ConfigError>>")
    table = [CONFIG_TABLE + v for v in struct.unpack("<4i", loaded(data, CONFIG_TABLE, 16))]
    require(all(CONFIG_DROP < t < frames[CONFIG_DROP] for t in table), "ConfigError jump table targets")
    require(doc["totals"] == totals(doc["records"]), "totals")
    return doc["totals"]


def calls(data, shift, frames, caller, callee):
    """True when the complete FDE at caller holds a direct call or jmp rel32 to callee."""
    end = frames[caller]
    code = data[caller + shift:end + shift]
    return any(code[i] in (0xE8, 0xE9) and caller + i + 5 + struct.unpack_from("<i", code, i + 1)[0] == callee
               for i in range(len(code) - 4))


def windows(doc):
    rows = []
    for i, r in enumerate(doc["records"]):
        group, _, label, dependency, _ = TARGETS[r["start"]]
        rows.append(dict(
            id=r["id"], label=label + " " + r["symbol"], component="foundation", **(dict(dependency=dependency) if dependency else dict()),
            target="node115", start=r["start"], end=r["end"], target_body_sha256=r["target_body_sha256"],
            source=dict(path=f"{REL}/bodies.bin", encoding="binary", offset=r["source_offset"], length=r["end"] - r["start"],
                        body_sha256=r["source_body_sha256"]),
            source_kind=KINDS[group], boundary_basis="Complete .eh_frame .text FDE and complete compiler function",
            evidence=f"{REL}/census.json",
            relocations=dict(path=f"{REL}/census.json", pointer=["records", i, "relocations"])))
    return rows


def main(argv):
    if argv[:1] == ["--write"]:
        results = [extract(b) for b in argv[1:]]
        require(all(r == results[0] for r in results), "builds differ")
        (HERE / "bodies.bin").write_bytes(results[0][0])
        (HERE / "census.json").write_text(json.dumps(results[0][1], separators=(",", ":")) + "\n")
        print(len(results), "identical builds")
    doc = json.loads((HERE / "census.json").read_bytes())
    print("verified", json.dumps(verify(doc, (HERE / "bodies.bin").read_bytes())))


if __name__ == "__main__":
    main(sys.argv[1:])

"""Compare alloc btree Root::split_off for BTreeMap<U256, [u64; 4]> (64-byte rows, ruint 1.20 Ord) with the two
node #115 copies 0x1cd0510 and 0x4ca4ed0, each a complete FDE.

TARGETS names each copy and the destinations its relocation fields must reach in #115. The comparison is
tools/byte_progress.compare.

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
GROUP = "release/deps/app-*.app.*.rcgu.o"
KINDS = dict([(GROUP, "rustc 1.95.0 ThinLTO build (16 codegen units) of BTreeMap<U256, [u64; 4]> collect + split_off + append "
                      "(ruint 1.20.0 key, value a layout model), jemalloc")])
PREFIX = "_ZN5alloc11collections5btree5split178_"
LABEL = ("alloc btree::split Root::split_off for BTreeMap<U256, 32-byte value> (ruint Uint<256, 4> key, 1.19/1.20 Ord) "
         "[stand-in value type; callee of L1Map::split_off %s]")
MALLOC_GOT, SDALLOCX_GOT, HANDLE_ALLOC_ERROR_GOT, PANIC_GOT = 0x64DF480, 0x64DF4A0, 0x64DF490, 0x64DF730
RIGHT_EMPTY, LEN_POSITIVE = b"assertion failed: right_node.len() == 0", b"assertion failed: len > 0"


def location(line, column):
    """A core::panic::Location in library/alloc/src/collections/btree/node.rs: line and column after the file str."""
    return (16, struct.pack("<II", line, column))


def checks(do_merge, bulk_steal_left):
    """Expected destination of each of the 28 relocation fields, in field order."""
    return tuple(enumerate((
        MALLOC_GOT, MALLOC_GOT, "memcpy", "memcpy", "memcpy", SDALLOCX_GOT, do_merge, bulk_steal_left, SDALLOCX_GOT,
        do_merge, "memcpy", "memcpy", "memmove", "memmove", "memcpy", "memmove", SDALLOCX_GOT,
        RIGHT_EMPTY, location(1723, 13), PANIC_GOT, HANDLE_ALLOC_ERROR_GOT, LEN_POSITIVE, location(367, 9), PANIC_GOT,
        LEN_POSITIVE, location(360, 9), PANIC_GOT, HANDLE_ALLOC_ERROR_GOT)))


CHECKS = {0x1CD0510: checks(0x1CCFC40, 0x1CBE590), 0x4CA4ED0: checks(0x4CA3500, 0x4C95520)}
COMPONENT = {0x1CD0510: "foundation", 0x4CA4ED0: "foundation"}
TARGETS = {0x1CD0510: (GROUP, PREFIX, LABEL % "0x2dd20c0", "rust-alloc", CHECKS.get(0x1CD0510, ())),
           0x4CA4ED0: (GROUP, PREFIX, LABEL % "0x4de50a0", "rust-alloc", CHECKS.get(0x4CA4ED0, ()))}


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
    skip = 4 if data[va + shift:va + shift + 4] == bytes.fromhex("f30f1efa") else 0  # endbr64
    if data[va + skip + shift:va + skip + shift + 2] == bytes.fromhex("ff25"):  # PLT stub: jmp *slot(%rip)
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
            name = min((n for n in names if n.startswith(prefix) and "9split_off17h" in n), default=None)
            if name and len(body) == end - start:
                try:
                    res = join.compare(bytes(body), target, join.fields(rels))
                except ValueError:
                    continue
                if res["relocation_qualified"]:
                    found.append((name, bytes(body), tuple(rels), res["raw_equal_bytes"]))
        require(bool(found), "no match for " + hex(start))
        require(len(found) == 1, "one compiled instance for " + hex(start))
        name, body, rels, equal = found[0]
        records.append(dict(
            id=f"node115-btree-split-off-u256w-{start:x}", start=start, end=end, symbol=name, source_offset=len(blob),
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
        require(frames.get(a) == b and r["symbol"].startswith(prefix) and "9split_off17h" in r["symbol"], "complete FDE and symbol")
        require(digest(body) == r["source_body_sha256"] and digest(target) == r["target_body_sha256"], "body digest")
        require(all(body[f["offset"]:f["offset"] + 4] == bytes(4) for f in r["relocations"]), "relocation fields")
        res = join.compare(body, target, r["relocations"])
        require(res["relocation_qualified"] and res["raw_equal_bytes"] == r["raw_equal_bytes"], "comparison")
        for index, want in check:
            got = reached(data, shift, slots, r, index)
            if isinstance(want, tuple):
                skip, want = want
                require(isinstance(got, int) and loaded(data, got + skip, len(want)) == want, "referent")
            else:
                require(loaded(data, got, len(want)) == want if isinstance(want, bytes) else got == want, "referent")
    require(doc["totals"] == totals(doc["records"]), "totals")
    return doc["totals"]


def windows(doc):
    rows = []
    for i, r in enumerate(doc["records"]):
        group, _, label, dependency, _ = TARGETS[r["start"]]
        rows.append(dict(
            id=r["id"], label=label + " " + r["symbol"], component=COMPONENT[r["start"]], dependency=dependency,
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
        (HERE / "census.json").write_text(json.dumps(results[0][1], separators=(",", ":"), sort_keys=True) + "\n")
        print(len(results), "identical builds")
    doc = json.loads((HERE / "census.json").read_bytes())
    print("verified", json.dumps(verify(doc, (HERE / "bodies.bin").read_bytes()), sort_keys=True))


if __name__ == "__main__":
    main(sys.argv[1:])

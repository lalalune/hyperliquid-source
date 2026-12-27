"""Export and replay the Linux #115 peer tracker operation from rustc object files."""
import argparse
import importlib.util
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PREVIOUS = HERE.parent / "RE-001-foundation-tracker-bindings"
spec = importlib.util.spec_from_file_location("peer_tracker_capture", PREVIOUS / "capture.py")
compiler = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compiler)
from byte_progress import compare, compare_data, digest, loads_evidence, require
from unwind_compare_115 import Image, SHA256, load_target

START, END = 0x595EC00, 0x595F2D7
CIE, FDE, LSDA = 0x103D604, 0x1390E64, 0x3DAE48
CALLS = ((0x2AF8BE0, 0x2AF8F42), (0x2AF8BE0, 0x2AF8FDA), (0x2AF9C10, 0x2AF9D31))
GOT = {
    0x64E0B18: 0x150B310, 0x64DFFE8: 0x14C2C50, 0x64E01F8: 0x5BB59D0,
    0x64E0F38: 0x5BB5650, 0x64EBA00: 0x4EFBDC0, 0x64DF4C0: 0x1680CAB,
    0x64EFA28: 0x5CAD7B0,
}
# STT_FUNC field, relocation type, compiler symbol fragment, symbol/GOT/PLT VA.
PLAN = (
    (62, 9, "memcmp", 0x64DFB50),
    (474, 2, ".rodata..Lanon", 0x938671),
    (496, 2, ".LCPI_0", 0x453530),
    (520, 4, "reset_counters", 0x5617FC0),
    (595, 4, "BuildHasher8hash_one", 0x4E52940),
    (1056, 2, ".LCPI_1", 0x451210),
    (1064, 2, ".LCPI_2", 0x450170),
    (1140, 4, "6insert", 0x4EF8440),
    (1238, 2, "$RF$T$u20$as$u20$core..fmt..Display", 0x4E395B0),
    (1253, 2, ".Lanon", 0x443C67),
    (1291, 2, "limited_display..LimitedDisplay", 0x582A220),
    (1303, 2, ".Lanon", 0x43B857),
    (1310, 2, "rel.ro..Lanon", 0x64B0C18),
    (1326, 9, "boundary6report", 0x64E0B18),
    (1384, 4, "6insert", 0x4EF8440),
    (1434, 4, "6insert", 0x4EF8A10),
    (1480, 9, "last_bucket_start_time", 0x64DFFE8),
    (1525, 4, "Output5write", 0x4E3E440),
    (1575, 9, "RawMutex9lock_slow", 0x64E01F8),
    (1591, 9, "RawMutex11unlock_slow", 0x64E0F38),
    (1660, 9, "14reserve_rehash", 0x64EBA00),
    (1726, 4, "_Unwind_Resume", 0x63F0A50),
    (1739, 9, "RawMutex11unlock_slow", 0x64E0F38),
    (1747, 9, "panic_in_cleanup", 0x64DF4C0),
)
DATA = {
    474: (".rodata", 14), 496: (".rodata", 16), 1056: (".rodata", 16),
    1064: (".rodata", 16), 1253: (".rodata", 43), 1303: (".rodata", 2),
    1310: (".data.rel.ro", 24),
}


def import_slot(image, mappings, slot, kind, symbol):
    info, addend = mappings[slot]
    names = list(image._symtab(".dynsym", ".dynstr"))
    require((info & 0xffffffff, names[info >> 32][0], addend) == (kind, symbol, 0), "import slot")


def resume(image, entry):
    jump = compiler.read(image, ".plt", entry, 6)
    require(jump[:2] == bytes.fromhex("ff25"), "indirect PLT jump")
    slot = entry + 6 + struct.unpack_from("<i", jump, 2)[0]
    section = image.secs[".rela.plt"]
    raw = compiler.read(image, ".rela.plt", section["address"], section["size"])
    candidates = [(info, addend) for pos, info, addend in struct.iter_unpack("<QQq", raw) if pos == slot]
    require(len(candidates) == 1, "one PLT relocation")
    import_slot(image, {slot: candidates[0]}, slot, 7, "_Unwind_Resume")
    return slot


def extract(directory, mode):
    # This stage uses the compiler's ET_REL and linked Rust probe only.
    out = directory / mode
    obj, name, index, offset, size = compiler.one_symbol(
        out, "peer_counter.peer_counter.*.rcgu.o", "10peer_check17h")
    image = Image((out / "peer_counter").read_bytes())
    slots = compiler.dynamic(image)
    start = image.symbols[name]
    require(image.fdes[start]["end"] == start + size, "linked compiler extent")
    raw, fields = obj.body(index, offset, size)
    linked = bytearray(image.body(start, size))
    references, seen, data = [], {}, {}
    for addr, (kind, j, addend) in sorted(obj.relocations(index).items()):
        if not offset <= addr < offset + size:
            continue
        p = addr - offset
        require(kind in (2, 4, 9) and raw[p:p+4] == bytes(4), "ET_REL field")
        sym = obj.symbol(j)
        dest = compiler.linked_field(image, linked, start, p, addend)
        linked[p:p+4] = bytes(4)
        item = dict(offset=p, kind=kind, addend=addend, symbol=compiler.normalized(sym),
                    id=seen.setdefault(sym, len(seen)))
        if kind == 9:
            if sym == "memcmp":
                import_slot(image, slots, dest, 6, sym)
            else:
                require(slots[dest] == (8, image.symbols[sym]), "probe GOT binding")
        elif sym == "_Unwind_Resume":
            resume(image, dest)
        elif sym in image.symbols:
            require(dest == image.symbols[sym], "probe symbol")
        if kind == 4 and dest in image.fdes:
            item["callee_size"] = image.fdes[dest]["end"] - dest
        references.append(item)
        if mode == "no_minimum" or p not in DATA:
            continue
        section, n = DATA[p]
        datum = compiler.datum(image, slots, section, dest, n)
        _, _, source, origin, symbol_length = obj.syms[j]
        require(source > 0 and symbol_length in (0, n), "data origin")
        require(obj.section(source)[origin:origin+n].hex() == datum["hex"], "compiler datum")
        rels = obj.relocations(source)
        actual = [a - origin for a in rels if origin <= a < origin + n]
        require(actual == ([0] if p == 1310 else []), "ET_REL data pointers")
        if p == 1310:
            t, sym_index, delta = rels[origin]
            _, _, sub, off, _ = obj.syms[sym_index]
            path = obj.section(sub)[off + delta:off + delta + 33]
            require(t == 1 and datum["references"] == [dict(offset=0, kind=8, path=path.decode())],
                    "ET_REL Location path")
        data[str(p)] = datum
    require(raw == linked and fields == tuple((r["offset"], 4) for r in references),
            "compiler link outside relocation fields")
    return dict(symbol=compiler.normalized(name), body=raw.hex(), relocations=references,
                data=data, unwind=compiler.unwind(obj, index, offset, name, image, start))


def capture(directory):
    return {key: extract(directory, key) for key in ("main", "no_minimum", "wrong_threshold")}


def place(probe):
    # Input consists only of the Rust export and the field plan.
    body = bytearray.fromhex(probe["body"])
    require(len(body) == END - START, "STT_FUNC extent")
    rows = probe["relocations"]
    require(len(rows) == len(PLAN), "reference count")
    assigned = {}
    for row, (p, kind, fragment, dest) in zip(rows, PLAN):
        identity = assigned.setdefault(dest, len(assigned))
        require((row["offset"], row["kind"], row["addend"], row["id"]) == (p, kind, -4, identity)
                and row.get("width", 4) == 4 and fragment in row["symbol"], "symbol, kind or addend")
        require(body[p:p+4] == bytes(4), "unlinked placeholder")
        struct.pack_into("<i", body, p, dest + row["addend"] - (START + p))
    return bytes(body)


def check_frame(image, proof):
    require(image.fdes[START] == dict(start=START, end=END, fde=FDE, cie=CIE, lsda=LSDA),
            "target frame extent")
    target = image.frame(START)
    for key in ("range", "cie", "cfa", "lsda", "sites", "types", "personality", "filters"):
        value = target[key]
        if isinstance(value, bytes):
            value = value.hex()
        require(compiler.encoded(proof[key]) == compiler.encoded(value), "unwind " + key)
    require(image.cies[CIE]["personality_slot"] == 0x64EFA28, "personality")
    cie = bytearray.fromhex(proof["cie"])
    struct.pack_into("<i", cie, 19, 0x64EFA28 - CIE - 19)
    cfa = bytes.fromhex(proof["cfa"])
    fde = bytearray(struct.pack("<IIiI", 12 + len(cfa), FDE + 4 - CIE, START - FDE - 8,
                                proof["range"]) + cfa)
    struct.pack_into("<i", fde, 17, LSDA - FDE - 17)
    require(image._record_bytes(CIE) == cie and image._record_bytes(FDE) == fde,
            "placed CIE and FDE")
    table = bytes.fromhex(proof["table"])
    require(len(table) == 48 and compiler.read(image, ".gcc_except_table", LSDA, 48) == table,
            "LSDA including padding")
    return dict(fde=FDE, cie=CIE, lsda=LSDA, cie_size=len(cie), fde_size=len(fde),
                table_size=len(table), sites=len(proof["sites"]))


def check_edges(image, dynamic):
    for owner, site in CALLS:
        require(owner <= site and site + 5 <= image.fdes[owner]["end"], "caller extent")
        call = image.body(site, 5)
        require(call[0] == 0xe8 and site + 5 + struct.unpack_from("<i", call, 1)[0] == START,
                "caller edge")
    for slot, target in GOT.items():
        require(dynamic[slot] == (8, target), f"wrong GOT slot {slot:#x}")
    import_slot(image, dynamic, 0x64DFB50, 6, "memcmp")
    require(resume(image, 0x63F0A50) == 0x64EE178, "resume jump")
    for p, kind, fragment, dest in PLAN:
        if p not in DATA and kind != 9 and fragment != "_Unwind_Resume":
            require(dest in image.fdes, "direct function boundary")


def check_data(image, dynamic, exported):
    require(set(exported) == {str(k) for k in DATA}, "datum set")
    records, blob = [], bytearray()

    def add(address, section, source, rels):
        target = compiler.read(image, section, address, len(source))
        score = compare_data(source, target, rels, dynamic, address)
        require(score["raw_equal"], "data bytes")
        records.append(dict(address=address, section=section, size=len(source), source_offset=len(blob),
                            source_body_sha256=digest(source), target_body_sha256=digest(target),
                            relocations=rels, comparison=score))
        blob.extend(source)

    for pos, _, _, address in PLAN:
        if pos not in DATA:
            continue
        item = exported[str(pos)]
        source = bytes.fromhex(item["hex"])
        require((item["section"], len(source)) == DATA[pos], "data extent")
        rels = []
        if pos == 1310:
            require(len(item["references"]) == 1, "one path")
            ref = item["references"][0]
            require((ref["kind"], ref["offset"]) == (8, 0), "outer path reference")
            path = ref["path"].encode()
            require(len(path) == struct.unpack_from("<Q", source, 8)[0], "path length")
            add(0x4345EB, ".rodata", path, [])
            rels.append(dict(offset=0, kind=8, addend=0x4345EB))
        else:
            require(item["references"] == [], "unexpected pointers")
        add(address, item["section"], source, rels)
    return records, bytes(blob)


def controls(image, exports):
    main = exports["main"]
    small = exports["no_minimum"]
    size = len(bytes.fromhex(small["body"]))
    require(size == 1741 and small["unwind"]["range"] == size
            and len(small["relocations"]) == 24, "minimum control extent")
    bad = exports["wrong_threshold"]
    require({k for k in main if main[k] != bad[k]} == {"data"}, "threshold affects only data")
    require({k for k in main["data"] if main["data"][k] != bad["data"][k]} == {"496"},
            "threshold pair is the only changed datum")
    pair = bytes.fromhex(bad["data"]["496"]["hex"])
    require(pair == struct.pack("<dd", 0.02, 0.05), "wrong threshold probe")
    score = compare_data(pair, compiler.read(image, ".rodata", 0x453530, 16), [], {}, 0x453530)
    require(score["raw_difference_offsets"] == [6], "wrong threshold changed byte")
    return dict(no_minimum=dict(source_bytes=size, target_bytes=END-START,
                                aligned_byte_comparison=None), wrong_threshold=score)


def replay(image, exports):
    probe = exports["main"]
    placed = place(probe)
    obj = bytes.fromhex(probe["body"])
    target = image.body(START, END - START)
    score = compare(obj, target, probe["relocations"])
    require(score["relocation_qualified"] and placed == target, "placed peer operation")
    dynamic = compiler.dynamic(image)
    check_edges(image, dynamic)
    frame = check_frame(image, probe["unwind"])
    data, data_blob = check_data(image, dynamic, probe["data"])
    row = dict(start=START, end=END, callers=CALLS, source_offset=0,
               source_body_sha256=digest(placed), target_body_sha256=digest(target),
               object_sha256=digest(obj), before_placement=score, placed=compare(placed, target, []),
               bindings=[dict(offset=p, symbol_va=dest) for p, _, _, dest in PLAN], unwind=frame)
    results = dict(target_sha256=SHA256, compiler_sha256=digest(compiler.encoded(exports)),
                   records=[row], data=data, controls=controls(image, exports))
    return {"records.json": compiler.encoded(results), "bodies.bin": placed, "data.bin": data_blob}


EXPECTED_README_MD_EXACT = ['# RE-001 #3906 | Peer limiter reading the shared configuration watcher', '', 'Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Reference commit `7f21f18d2f99514a8d8d5c84635931ecb883bada`.', 'Addresses are ELF VAs before load bias. Analysis of the original is static.', 'The only executed programs under comparison are synthetic Rust tests.', '', '## Question and evidence', '', 'Does the same Foundation [file tracker](../RE-001-foundation-tracker-bindings/base/src/file_mod_time_tracker.rs)', 'that explains the IP diagnostic also fit the entire peer charge operation?', '[peer.rs](peer.rs) compiles against that exact module. The 400-instruction', 'operation spans `[0x595ec00,0x595f2d7)` in FDE 0x1390e64. As in the', '[listener counter analysis](../RE-012-peer-limiter-counter-policy-115/),', 'the owner is transport. Credit applies once to that operation.', '', '* Direct calls at 0x2af8f42 and 0x2af8fda in 0x2af8be0 use budgets 10,000', '  and 1,000,000. The [listener packet](../RE-001-node115-consensus-listener-peer-admission/)', '  covers dispatch after the return. Replay also checks the direct call at', '  0x2af9d31 in 0x2af9c10. Its request classification remains open.', '* A 20-byte key in the [ordered tree](../RE-001-consensus-limiter-key-tree-115/)', '  bypasses accounting before the lock. Otherwise a zero amount becomes one.', '  The mutex is at the second argument and the 512-byte owner starts eight', '  bytes later. The caller computes a nonnegative millisecond timestamp,', '  divides by the period at mutex +0x160 and advances +0x168 on a strict', '  increase. The [timed operation](../RE-001-node115-foundation-bucket-run/)', '  at 0x5617fc0 receives the decision at byte 32 of its record.', '* The predicate at mutex +0x170 can bypass the table update after the', '  time decision. The limit is ten times the budget modulo 2^64. The', '  floating comparison converts the limit as signed at 0x595f03b. The', '  final rejection comparison at 0x595f16c is unsigned and strict. Usage', '  and count saturate. The two selects at 0x595f005 and 0x595f009 match', '  the source form used in the [IP counter](../RE-001-foundation-tracker-bindings/).', '* The tracker at mutex +0x30 supplies the factor at +0x48. A retained', '  error at +0x68 triggers a report through GOT slot 0x64e0b18 before', '  the saturating product comparison. The diagnostic at 0x443c67 and', '  Location at 0x64b0c18 resolve to the same message and path as in', '  the IP operation, line 62 column 13. This read preserves the error.', '  First rejection can invoke the [clocked writer](../RE-008-node115-clocked-consensus-records/)', '  at 0x4e3e440. Both the ordinary and unwind exits release the guard.', '', 'The direct calls, FDEs, constants, byte widths and offsets are observations.', 'The source names, grouping and Rust types are inferences. In particular,', '[report.rs](report.rs) models the positive period as a NonZeroU64.', 'Division by zero and malformed container representations are outside the', 'claim. The 20-byte key is an opaque fixed-width value.', '', '## Comparison', '', '| Measurement | Equal bytes |', '|---|---:|', '| Unlinked Rust STT_FUNC | 1665 / 1751 |', '| Outside 24 four-byte ET_REL fields | 1655 / 1655 |', '| Placed Rust body, no mask | 1751 / 1751 |', '| Placed CIE and FDE including padding | 32 / 32 and 84 / 84 |', '| LSDA including three padding bytes | 48 / 48 |', '| Referenced data, including shared records | 164 / 164 |', '', 'Two clean builds gave the same [compiler export](compiler.json). Export', 'reads the relocatable and linked probes without the target. It retains', 'symbol identities by first-use ordinal, stripping variable Rust and LLVM', 'hashes and constant-pool unit/anonymous numbers as in the IP packet.', '[verify.py](verify.py) requires a zero placeholder and a matching kind,', 'addend and role for each PC32, PLT32 and GOTPCREL field. It writes signed', 'little-endian `S + A - P` with addend -4 into the compiler body and compares', 'the result to the authenticated ELF. It also checks the memcmp import,', 'the unwind PLT jump, RELATIVE slots, all three caller edges and the six', 'exception regions at 0x3dae48. The personality pointer in CIE 0x103d604', 'resolves via 0x64efa28. [records.json](records.json) retains raw difference', 'offsets, bindings and metrics. [bodies.bin](bodies.bin) contains the placed', 'function. [data.bin](data.bin) contains the compiler data. The two new', 'data records are the 14-byte label `reset_counters` at 0x938671 and the', '16-byte pair of binary64 values 0.01 and 0.05 at 0x453530.', '', 'A local time calculation initially emitted 1726 bytes. Passing the', 'whole period to the inline advancement method, using the same timestamp', 'expression as node115-base, reproduces the separate address calculation', 'at 0x595ed9a. The caller also needs ordinary inlining of the charge', 'operation, an inline key hash and a shared external reserve specialization.', 'The test harness retains separate map users and the writer return slot.', 'These are compiler witnesses. The private compilation settings remain unknown.', '', 'Two retained counterexamples separate code and data coverage. Removing', 'the minimum charge emits 1741 bytes with 24 references. It receives no', 'aligned score. A threshold of 0.02 instead of 0.01 leaves the full code', 'identical and changes byte six of the pair. Data verification rejects it.', '', '## Reproduce', '', 'From the root use Linux x86-64, Rust 1.95.0 and Python 3.12 with the', '[tracker harness](../RE-001-node115-foundation-tracker-load-or-default/harness/Cargo.lock)', 'dependencies available offline. [build.sh](build.sh) builds the shared', 'watcher in fresh scratch and takes parking_lot from the locked net-utils', 'graph. [compile.sh](compile.sh) applies ThinLTO, overflow checks, three', 'codegen units and the two control configurations. Supply new paths.', '', '```sh', 'p=research/work-items/RE-001-foundation-peer-tracker', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'python3 -B "$p/verify.py"', 'python3 -B tests/test_foundation_peer_tracker_115.py -v', 'bash "$p/build.sh" work/peer-a', 'bash "$p/build.sh" work/peer-b', 'python3 -B "$p/verify.py" --builds work/peer-a work/peer-b', '```', '', '[offline.log](offline.log) records tool versions, lock hashes, build', 'summaries, export hashes and test output. Both builds passed the seven', 'shared Rust tests and six [peer tests](tests.rs). The latter exercise', 'the two exemptions, strict and stale boundaries, zero amounts, wrapping', 'budgets, signed conversion, NaN, saturation, repeated rejection and mutex', 'release after injected callback failures. The seven [Python tests](../../../tests/test_foundation_peer_tracker_115.py)', 'cover complete replay and corruption of references, instructions, extents,', 'dynamic targets, data and unwind records. Warnings originated in the', 'existing tracker harness and dependencies.', '', 'The timed work and writer bodies expose call boundaries only. The', '[hash](../RE-002-node115-hashbrown-rate-hashes-link/) and', '[growth routine](../RE-002-node115-hashbrown-rate-growth-link/) have', "separate witnesses. This probe's hash body has 396 bytes versus 325", 'for 0x4e52940, so its code receives no credit. Other callees, complete', 'ELF linkage and live behavior remain outside the comparison. No', 'component gate change is requested. A next question is which shared', 'hasher build reproduces both the 325-byte specialization and this caller.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch(open(_exact_dir / 'README.md').read().splitlines()):
        raise AssertionError('README.md exact mismatch')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture", type=Path, help="write one compiler export to stdout")
    parser.add_argument("--builds", type=Path, nargs=2, help="check two independent build.sh outputs")
    parser.add_argument("--output", type=Path, help="write replay to a fresh directory")
    args = parser.parse_args()
    if args.capture:
        sys.stdout.buffer.write(compiler.encoded(capture(args.capture)))
        return
    raw = (HERE / "compiler.json").read_bytes()
    if args.builds:
        for build in args.builds:
            require(compiler.encoded(capture(build)) == raw, "fresh peer compiler export")
        print("Two clean Rust builds agree with compiler.json")
    products = replay(load_target(), loads_evidence(raw))
    if args.output:
        args.output.mkdir()
    for name, blob in products.items():
        if args.output:
            (args.output / name).write_bytes(blob)
        else:
            require((HERE / name).read_bytes() == blob, "replay " + name)
        print(digest(blob), name)
    row = loads_evidence(products["records.json"])["records"][0]
    score = row["before_placement"]
    print(f"{START:#x} raw {score['raw_equal_bytes']}/{score['bytes']}, "
          f"fixed {score['equal_non_relocation_bytes']}/{score['non_relocation_bytes']}, "
          f"placed {row['placed']['raw_equal_bytes']}/{score['bytes']}")
    print("Three direct caller edges, 24 references, all unwind bytes, data and both controls passed")


if __name__ == "__main__":
    main()

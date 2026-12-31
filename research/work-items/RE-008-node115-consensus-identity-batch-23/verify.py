"""RE-008 #3926. Rebuild payload hashing, block checks and timeout admission, and compare whole #115 FDEs."""
import importlib.util
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "queries", HERE.parent / "RE-008-node115-consensus-identity-batch-21/verify.py")
prior = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prior)
from verify import Target, SHA, ROOT, compare, check, sha

PC32, PLT32, GOTPCREL = prior.PC32, prior.PLT32, prior.GOTPCREL
VERIFY, RULES, RECOVER, LOG = 0x64e64b8, 0x64e64c0, 0x64e0ad8, 0x64e0b18
UPDATE, FINALIZE, VEC_ERROR, WRITE = 0x64e0148, 0x64e0150, 0x64df498, 0x64df6f0
prior.HERE = HERE
prior.SLOTS = {slot: prior.SLOTS[slot] for slot in (
    prior.MALLOC, prior.SDALLOCX, prior.ALLOC_ERROR, prior.ABORT, prior.PROPOSER, prior.STAKES)}
prior.SLOTS |= {VERIFY: 0x57e8bd0, RULES: 0x59d6b80, RECOVER: 0x1536a90, LOG: 0x150b310, UPDATE: 0x5cda910,
                FINALIZE: 0x5cdad40, VEC_ERROR: 0x141e264, WRITE: 0x1680500}
SIGNED_RS = b"node/src/consensus/signed.rs"
LOG_SITE = 0x64b6f38

FREE, COPY, RESUME, CLEANUP = prior.FREE, prior.COPY, prior.RESUME, prior.CLEANUP
ALLOC = ("_rjem_malloc", GOTPCREL, prior.MALLOC)
STAKES = ("5rules10Validators6stakes", GOTPCREL, prior.STAKES)
DIGEST = ("4node6digest6digest", PLT32, 0x57e8d40)
QC = ("rules..Qc$u20$as$u20$node..signed..Validate$GT$8validate", PLT32, 0x595fd20)
CLOCK = ("Timespec3now", PLT32, 0x5c842e0)
IO_DROP = ("drop_in_place$LT$std..io..error..Error$GT$", PLT32, 0x57e1970)
PARTS_DROP = ("drop_in_place$LT$$u5b$alloc..vec..Vec$LT$u8$GT$$u3b$$u20$2$u5d$$GT$", PLT32, 0x57d8780)
SET_DROP = ("btree..map..BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop", PLT32, 0x5246b60)


def data(want, dest, check_content, addend=-4):
    return want, PC32, dest, addend, check_content


def text(literal):
    """Both operands name these bytes."""
    def same(target, obj, index, at, dest, body):
        check(obj.body(index)[at:at+len(literal)] == literal == target.read(".rodata", dest, len(literal)), literal)
    return same


def template(size):
    """Both format templates are the same bytes."""
    def same(target, obj, index, at, dest, body):
        check(obj.body(index)[at:at+size] == target.read(".rodata", dest, size), "format template")
    return same


def table(start, count):
    """Every entry leads to the same offset in the function."""
    def same(target, obj, index, at, dest, body):
        ours = {off: (typ, add, name, value) for off, typ, add, name, _, value in obj.relocs(index)}
        check(at == 0 and sorted(ours) == [4*i for i in range(count)], "jump table size")
        theirs = struct.unpack(f"<{count}i", target.read(".rodata", dest, 4*count))
        for i, entry in enumerate(theirs):
            typ, add, name, value = ours[4*i]
            check(typ == PC32 and body in name and value+add-4*i == dest+entry-start, ("jump table entry", i))
    return same


def vtable(target, obj, index, at, dest, body):
    """Size 16, align 8, no drop, then the three functions of `fmt::Write`."""
    words = struct.pack("<2Q", 16, 8)
    check(obj.body(index)[at+8:at+24] == words == target.read(".data.rel.ro", dest+8, 16), "writer layout")
    names = {off-at: name for off, _, _, name, *_ in obj.relocs(index) if at <= off < at+48}
    check(sorted(names) == [24, 32, 40] and dest not in target.relative, "writer functions")
    for off, want in ((24, "write_str"), (32, "write_char"), (40, "write_fmt")):
        check(want in names[off], ("writer function", want))
    check([target.relative[dest+off] for off in (24, 32, 40)] == [0x14cd3b0, 0x57d66c0, 0x57d6880], "writer slots")


def site(target, obj, index, at, dest, body):
    """The line of the log call. The model's own path and line differ and are not compared."""
    record = struct.pack("<QQII", 0, len(SIGNED_RS), 194, 13)
    check(dest == LOG_SITE and target.read(".data.rel.ro", dest, 24) == record, "log site")
    check(target.read(".rodata", target.relative[dest], len(SIGNED_RS)) == SIGNED_RS, "log site path")


def limited(kind, dest):
    return f"node..limited..Limited$LT$T$GT$$u20$as$u20$core..fmt..{kind}$GT$3fmt", PC32, dest


def formatter(inner):
    return [("RF$T$u20$as$u20$core..fmt..Debug$GT$3fmt", PC32, inner), data("anon.", 0x64b0ec0, vtable),
            data("anon.", 0x43b857, template(2)), ("core3fmt5write", GOTPCREL, WRITE),
            data("anon.", 0x9365e2, text(b"[...]"))]


DOMAIN = b"Hyperliquid Consensus Payload"
HASH, ROUND, ADDRESS, FLAG = 0x5829fa0, 0x582a120, 0x5829820, 0x5829aa0
BLOCK_RULES = [
    ("5rules10Validators8proposer", GOTPCREL, prior.PROPOSER), DIGEST,
    data("anon.", 0x9385ff, text(b"Unexpected proposer for block")), limited("Display", 0x582a220),
    limited("Debug", HASH), limited("Debug", ROUND), limited("Debug", ADDRESS), limited("Debug", FLAG),
    data("anon.", 0x437f22, template(111)), data("anon.", LOG_SITE, site), ("5rules3log", GOTPCREL, LOG),
    ("4node5block6insert", PLT32, 0x51d28d0), QC,
    ("node..signed..Validate$u20$for$u20$rules..Tc$GT$8validate", PLT32, 0x5960390), QC, SET_DROP, SET_DROP,
    RESUME, CLEANUP]
FORMAT = r"limited\.\.Limited\$LT\$T\$GT\$\$u20\$as\$u20\$core\.\.fmt\.\.Debug"
# (role, symbol pattern, #115 address, size, one edge per relocation in offset order)
FUNCTIONS = [
    ("check the rules of a block", r"4node5block11check_rules17h", 0x59d6b80, 1323, BLOCK_RULES),
    ("check a signed block", r"4node6digest11check_block17h", 0x57e8970, 597, [
        STAKES, ("memcmp", GOTPCREL, prior.MEMCMP), ("VecDeque$LT$T$C$A$GT$16binary_search_by", PLT32, 0x57f54e0),
        DIGEST, ("5rules7recover", GOTPCREL, RECOVER), ("5rules11block_rules", GOTPCREL, RULES)]),
    ("hash a signed payload", r"4node6digest6digest17h", 0x57e8d40, 831, [
        ALLOC, data("anon.", 0x936313, text(DOMAIN), 9), data("anon.", 0x936313, text(DOMAIN)), CLOCK,
        ("4node5codec6encode", PLT32, 0x5823db0), CLOCK, ("Timespec12sub_timespec", PLT32, 0x5c84210),
        data(".rodata._ZN4node6digest6digest", 0x935a70, table(0x57e8d40, 9)), FREE, IO_DROP,
        ("alloc..slice..Concat$LT$T$GT$$GT$6concat", PLT32, 0x5b3df10), ("5rules6Keccak6update", GOTPCREL, UPDATE),
        COPY, ("5rules6Keccak8finalize", GOTPCREL, FINALIZE), FREE, FREE, FREE,
        ("7raw_vec12handle_error", GOTPCREL, VEC_ERROR), PARTS_DROP, RESUME, FREE, PARTS_DROP, RESUME, FREE,
        ("drop_in_place$LT$node..codec..EncodeError$GT$", PLT32, 0x57e1e70), FREE, RESUME, CLEANUP]),
    ("drop an encoding error", r"drop_in_place\$LT\$node\.\.codec\.\.EncodeError\$GT\$17h", 0x57e1e70, 67, [
        data(".rodata._ZN4core3ptr45drop_in_place$LT$node..codec..EncodeError", 0x93578c, table(0x57e1e70, 8)),
        FREE, FREE, IO_DROP]),
    ("admit a signed timeout", r"4node6signed13admit_timeout17h", 0x2786a20, 823, [
        STAKES, ALLOC, ("5rules6verify", GOTPCREL, VERIFY), QC, FREE, COPY, FREE, FREE,
        ("IntoIter$LT$K$C$V$C$A$GT$10dying_next", PLT32, 0x2448aa0),
        ("18handle_alloc_error", GOTPCREL, prior.ALLOC_ERROR), FREE,
        ("drop_in_place$LT$rules..Signed$LT$rules..TimeoutBody$GT$$GT$", PLT32, 0x2778b60), RESUME, CLEANUP]),
    ("format a block hash", FORMAT, HASH, 120, formatter(0x59408a0)),
    ("format a round", FORMAT, ROUND, 120, formatter(0x53d4fc0)),
    ("format an address", FORMAT, ADDRESS, 120, formatter(0x57d15e0)),
    ("format a flag", FORMAT, FLAG, 120, formatter(0x56162e0)),
]


def instances(objects, pattern, size):
    return [(name, obj, index) for obj in objects for name, kind, index, value, n in obj.syms
            if kind == 2 and index and value == 0 and n == size and re.search(pattern, name)]


def pick(objects, pattern, start, size):
    """The one function of this name and size. The block rules say which formatter is which."""
    found = instances(objects, pattern, size)
    if pattern == FORMAT:
        (_, rules, index), = instances(objects, FUNCTIONS[0][1], FUNCTIONS[0][3])
        name, = [row[3] for edge, row in zip(BLOCK_RULES, rules.relocs(index), strict=True) if edge[2] == start]
        found = [f for f in found if f[0] == name]
    check(len(found) == 1, (pattern, size, len(found)))
    return found[0]


def locate(objects, obj, name, index, value):
    """The object, section and offset that define an operand. ThinLTO may define it in another unit."""
    if index:
        return obj, index, value
    place, = [(o, i, v) for o in objects for n, _, i, v, _ in o.syms if i and n == name]
    return place


def analyze(target, objects, role, pattern, start, size, edges):
    actual = target.body(start)
    check(len(actual) == size, "whole FDE")
    symbol, obj, index = pick(objects, pattern, start, size)
    body = obj.body(index)
    linked, fields, sites = bytearray(body), [], []
    for edge, (off, typ, add, sym, at, value) in zip(edges, obj.relocs(index), strict=True):
        want, kind, dest, addend, content = (*edge, -4, None)[:5] if len(edge) == 3 else edge
        check((typ, add) == (kind, addend) and body[off:off+4] == bytes(4) and want in sym,
              ("RELA field", want, sym, add))
        if content:
            content(target, *locate(objects, obj, sym, at, value), dest, symbol)
        struct.pack_into("<i", linked, off, dest+add-start-off)
        fields.append(dict(offset=off, type=typ, addend=add, width=4))
        sites.append(dict(role=want, destination=dest))
    result = compare(body, actual, fields)
    check(result["relocation_qualified"] and linked == actual, (hex(start), "prediction"))
    masked = {i for f in fields for i in range(f["offset"], f["offset"]+4)}
    for pos in range(size):
        changed = bytearray(actual)
        changed[pos] ^= 1
        check(compare(body, changed, fields)["relocation_qualified"] == (pos in masked) and changed != linked,
              "corruption control")
    return dict(start=start, end=start+size, role=role, symbol=re.sub("17h[0-9a-f]{16}E$", "", symbol),
                source_body_sha256=sha(body), target_body_sha256=sha(actual), prediction_sha256=sha(linked),
                comparison=result, relocations=fields, sites=sites), body


def rebuild(target):
    objects = prior.build()
    records, code = [], b""
    for unit in FUNCTIONS:
        record, body = analyze(target, objects, *unit)
        records.append(record | {"source_offset": len(code)})
        code += body
    return records, code


def control(target):
    """With `#[cold]` removed the round is read in the caller's MIR, and the block rules must not reproduce."""
    source = (HERE / "source/node.rs").read_text()
    check(source.count("    #[cold]\n") == 1, "one cold function")
    kept = prior.shutil.copy

    def edited(path, to):
        kept(path, to)
        if path.name == "node.rs":
            (to / path.name).write_text(source.replace("    #[cold]\n", ""))
    prior.shutil.copy = edited
    try:
        objects = prior.build()
    finally:
        prior.shutil.copy = kept
    size, = [n for obj in objects for name, kind, index, value, n in obj.syms
             if kind == 2 and index and value == 0 and re.search(FUNCTIONS[0][1], name)]
    check(size != FUNCTIONS[0][3], "inlined round")
    return dict(edit="remove #[cold]", check_rules=size)


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    target = Target()
    known = prior.facts(target)
    del known["locations"]
    records, code = rebuild(target)
    check((records, code) == rebuild(target), "two fresh builds")
    result = dict(target_sha256=SHA, builds=[prior.UPSTREAM, prior.NODE],
                  source_sha256={p.name: sha(p.read_bytes()) for p in sorted((HERE / "source").iterdir())},
                  **known, control=control(target), records=records)
    for name, content in (("records.json", json.dumps(result, indent=1, sort_keys=True)), ("rebuilt.hex", code.hex())):
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_text(content+"\n")
        check((HERE / name).read_text() == content+"\n", name)
    for r in records:
        c = r["comparison"]
        print(hex(r["start"]), r["role"], c["bytes"], "bytes,", c["raw_equal_bytes"], "raw,",
              len(r["relocations"]), "edges")
    total = sum(r["end"]-r["start"] for r in records)
    print(f"PASS #115 payload hashing, block checks and timeout admission, {len(records)} FDEs, {total} bytes, "
          f"{total} corruption controls, two builds, inlined-round control differs")


if __name__ == "__main__":
    main()

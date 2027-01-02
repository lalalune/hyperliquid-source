"""RE-001 #3929. Adapted from the MIT foundation-out-capture comparison."""
import csv
import json
from pathlib import Path
import sys

ITEMS = Path("research/work-items")
HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, str(ITEMS/"RE-001-node115-foundation-out-capture"))
import check as prior

arc = prior.arc
if not (__debug__ and arc.SHA == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
    raise AssertionError()
CASES = {
    0x2ab60f0: (0x2ab638b, (0x2ac1ea0, 0x2ab6020, 0x2ac1fb0, 0x2ab5540),
                {0x2aa1170: [0x2aa11a7, 0x2aa1445], 0x2af0660: [0x2af3e97]}),
    0x2c9b240: (0x2c9b4db, (0x2ca5710, 0x2c9b0e0, 0x2ca5960, 0x2c9aa20),
                {0x2c8d400: [0x2c8d437, 0x2c8d6d5], 0x2cbbbe0: [0x2cbf443]}),
}


def fields(helpers):
    # The cleanup path shifts by five bytes after the first panic slot.
    local = dict(zip((0x5a56e20, 0x5a4e6a0, 0x5a56f00, 0x5a4dd90), helpers, strict=True))
    local.update({0x51dc470: 0x2447f90, 0x5242510: 0x246e3a0})
    return {off + (5 if off > 457 else 0): (tag, local.get(dest, dest), ref)
            for off, (tag, dest, ref) in prior.FIELDS.items()}


def compare(src, repeat, target, VA, END, FIELDS):
    pc = prior.locate(src)
    a, b = src.body(pc), target.body(VA)
    if not (prior.locate(repeat) == pc and src.functions[pc] == repeat.functions[pc]):
        raise AssertionError()
    if not (len(a) == len(b) == END-VA == src.functions[pc][1] and repeat.body(pc) == a):
        raise AssertionError()
    for img, start in ((src, pc), (repeat, pc), (target, VA)):
        text = arc.ELFFile(arc.BytesIO(img.data)).get_section_by_name(".text")
        if not (text["sh_addr"] <= start < start+len(a) <= text["sh_addr"]+text["sh_size"]):
            raise AssertionError()
    cfi, lsda = arc.unwind(target, VA)
    if not (arc.unwind(src, pc) == arc.unwind(repeat, pc) == (cfi, lsda)):
        raise AssertionError()
    print(hex(VA), hex(END), hex(pc), src.functions[pc][0], arc.digest(a), arc.digest(b))
    print("FDE", hex(target.frames[VA]["fde"]), "CFI", cfi.hex(),
          "LSDA", hex(target.frames[VA]["lsda"]), lsda.hex())
    for img in (src, repeat):
        if not ({k-pc for k in img.fields if pc <= k < pc+len(a)} == set(FIELDS)):
            raise AssertionError()
    mask, rels, bindings, seen = set(), [], [], {}
    for off, (tag, dest, ref) in FIELDS.items():
        kind, name, sym, add = src.fields[pc+off]
        if not (src.fields[pc+off] == repeat.fields[pc+off]):
            raise AssertionError()
        value = arc.destination(a, pc, off)
        if not (arc.destination(b, VA, off) == dest and seen.setdefault(dest, value) == value):
            raise AssertionError()
        left, right = value, dest
        if off in (50, 64):
            if not (kind == 2 and add == (12 if off == 50 else -4) and value == sym+add+4):
                raise AssertionError()
            if not (a[off-3:off] == bytes.fromhex("0f1005")):
                raise AssertionError()
        elif ref is not None:
            if not (kind == 9 and add == -4 and src.slots[value] == repeat.slots[value] == sym):
                raise AssertionError()
            if not (target.slots[dest] == ref):
                raise AssertionError()
            left, right = sym, ref
        elif tag == "_Unwind_Resume":
            if not (kind == 4 and add == -4):
                raise AssertionError()
            for img, addr in ((src, value), (target, dest)):
                j = img.read(addr, 6)
                if not (j[:2] == b"\xff\x25" and img.plt[arc.destination(j, addr, 2)] == tag):
                    raise AssertionError()
        else:
            if not (kind == 4 and a[off-1] == 0xe8 and value == sym+add+4):
                raise AssertionError()
            name = name or src.functions[value][0]
        if not (tag in name):
            raise AssertionError()
        if kind != 2 and tag != "_Unwind_Resume" and dest not in [r["target"] for r in bindings]:
            x, y = src.body(left), target.body(right)
            print("helper", hex(left), hex(right), len(x), len(y))
            if len(x) == len(y):
                skip = {k-left+j for k in src.fields if left <= k < left+len(x) for j in range(4)}
                diff = [i for i, (v, w) in enumerate(zip(x, y)) if i not in skip and v != w]
                print("diagnostic only, differing outside fields", len(diff), "first", diff[:8])
        print("field", off, kind, add, name, hex(value), hex(dest), hex(ref) if ref else "-")
        rels.append(dict(offset=off, width=4, kind=kind, addend=add))
        bindings.append(dict(symbol=name, source=value, target=dest, relative_addend=ref))
        mask.update(range(off, off+4))
    if not (len(set(seen.values())) == len(seen) and len(mask) == 4*len(FIELDS)):
        raise AssertionError()
    base = seen[0x457d20]
    if not (seen[0x457d30] == base+16):
        raise AssertionError()
    data = target.read(0x457d20, 32)
    if not (data == src.read(base, 32) == repeat.read(base, 32) == b"\x01"+bytes(31)):
        raise AssertionError()
    print("constant", hex(base), "0x457d20", data.hex())

    def accepts(body, constant):
        return (len(body) == len(a) and constant == data
                and all(x == a[i] for i, x in enumerate(body) if i not in mask)
                and all(arc.destination(body, VA, off) == item[1] for off, item in FIELDS.items()))

    if not (accepts(b, data) and not accepts(b[1:], data) and not accepts(b+b"\0", data)):
        raise AssertionError()
    sibling, = set(CASES) - {VA}
    if not (not accepts(target.body(sibling), data)):
        raise AssertionError()
    if not (not accepts(b, data[:-1])):
        raise AssertionError()
    if not (not accepts(target.body(0x5a4e800), data)):
        raise AssertionError()
    matches = [addr for addr,f in target.frames.items() if f["end"]-addr == len(a)
               and all(x == a[i] for i,x in enumerate(target.body(addr)) if i not in mask)]
    if not (set(matches) == set(CASES)):
        raise AssertionError()
    print("matching outside fields", *map(hex, sorted(matches)))
    for i in range(len(b)):
        bad = bytearray(b)
        bad[i] ^= 1
        if not (not accepts(bad, data)):
            raise AssertionError()
    for i in range(len(data)):
        bad = bytearray(data)
        bad[i] ^= 1
        if not (not accepts(b, bad)):
            raise AssertionError()
    raw = sum(x == y for x, y in zip(a, b))
    print("raw", raw, "of", len(a), "outside", len(a)-len(mask), "rejected body/data flips", len(a), len(data))
    return a, dict(start=VA, end=END, target_body_sha256=arc.digest(b), source_body_sha256=arc.digest(a),
                   raw_equal_bytes=raw, unmasked_equal_bytes=len(a)-len(mask), relocations=rels,
                   bindings=bindings, target_hex=b.hex(), fde=target.frames[VA], data_sha256=arc.digest(data), cfi=cfi.hex(), lsda=lsda.hex())


def main():
    if not (sys.argv[1:] in ([], ["--write"], ["--register"])):
        raise AssertionError()
    target = arc.Image(arc.prior.target_data())
    if not (arc.digest(target.data) == arc.SHA):
        raise AssertionError()
    print("Linux x86-64 node #115", arc.SHA, "pyelftools", arc.elftools.__version__)
    arc.OUT = Path("work/re001-local-out")
    src, repeat = map(arc.Build, ("first", "repeat"))
    for run in ("first", "repeat"):
        for rs in ("main.rs", "shared.rs"):
            if not ((arc.OUT/run/rs).read_bytes() == (prior.HERE/rs).read_bytes()):
                raise AssertionError()
    md = arc.capstone.Cs(arc.capstone.CS_ARCH_X86, arc.capstone.CS_MODE_64)
    with (ITEMS/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        selected = {r[0]:r for r in csv.reader(f, delimiter="\t") if r[0] in {hex(a) for a in CASES}}
    rows, records = [], []
    binary, ev = HERE/"body.bin", HERE/"windows.json"
    for va, (end, helpers, parents) in CASES.items():
        row = selected[hex(va)]
        if not (row[:4] == [hex(va), hex(end), "667", hex(target.frames[va]["lsda"])] and not row[-1]):
            raise AssertionError()
        for parent, sites in parents.items():
            hits = [ip for ip, n, op, arg in md.disasm_lite(target.body(parent), parent)
                    if op == "call" and arg == hex(va)]
            if not (hits == sites):
                raise AssertionError()
            print(hex(parent), "calls", hex(va), "at", *map(hex, hits))
        code, rec = compare(src, repeat, target, va, end, fields(helpers))
        if not (rec["unmasked_equal_bytes"] == 563):
            raise AssertionError()
        rec["parents"] = parents
        index = len(records)
        records.append(rec)
        rows.append(dict(id=f"node115-out-capture-local-{va:x}",
            label="out_recver ordered capture cleanup with local channel and Arc groups",
            component="foundation", dependency="rust-core", target="node115", start=va, end=end,
            target_body_sha256=rec["target_body_sha256"],
            source=dict(path=str(binary), encoding="binary", offset=0, length=667,
                        body_sha256=rec["source_body_sha256"]),
            source_kind="Rust 1.95.0 ThinLTO capture layout model with Tokio and batch-17 messages",
            boundary_basis="Full FDE and STT_FUNC with three incoming calls, matching CFI and LSDA",
            evidence=str(ev), relocations=dict(path=str(ev), pointer=["windows",index,"relocations"])))
    if not (len({r["source_body_sha256"] for r in records}) == 1):
        raise AssertionError()
    if not (len({r["target_body_sha256"] for r in records}) == 2):
        raise AssertionError()
    if not ([i for i, (a,b) in enumerate(zip(*[r["bindings"] for r in records], strict=True))
            if a != b] == [5,9,11,17,19,20,22]):
        raise AssertionError()
    files = {ev:(json.dumps(dict(target_sha256=arc.SHA,windows=records),indent=2)+"\n").encode(),
             binary:code}
    for path, blob in files.items():
        if "--write" in sys.argv:
            path.write_bytes(blob)
        if not (path.read_bytes() == blob):
            raise AssertionError()
        print(path.name, arc.digest(blob))
    if "--register" in sys.argv:
        if not (HERE.parent == ITEMS):
            raise AssertionError()
        current = arc.load()["windows"]
        for row in rows:
            if not (all(w["id"] == row["id"] for w in current if w["target"] == "node115"
                       and w["start"] < row["end"] and w["end"] > row["start"])):
                raise AssertionError()
        arc.upsert_windows(rows, shard="research/byte-windows/dep-rust-core-02.json",
                           evidence={str(k):arc.digest(v) for k,v in files.items()})


if __name__ == "__main__":
    main()

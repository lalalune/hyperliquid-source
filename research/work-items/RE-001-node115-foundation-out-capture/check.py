"""RE-001 #3906. Full out_recver capture cleanup, including both data operands."""
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, "research/work-items/RE-001-node115-foundation-lock-finalizers")
import compare as arc

VA, END = 0x5a4e800, 0x5a4ea96
TAG = "drop_in_place$LT$main..Capture$GT$"
NAME = ("9drop_slow", 0x64e6f40, 0x5a8ddb0)
LOG = ("9drop_slow", 0x64e7208, 0x5a8c110)
COUNT = ("main..Count", 0x5a56e20, None)
SUBS = ("9drop_slow", 0x64e72c0, 0x5a8c530)
B = ("9drop_slow", 0x64e7260, 0x5a8e320)
FOUR = ("main..Four", 0x5a4e6a0, None)
THREE = ("main..Three", 0x5a56f00, None)
HASH = ("9drop_slow", 0x64e72c8, 0x5a8f2e0)
FIELDS = {
    50: (".Lanon", 0x457d30, None), 64: (".Lanon", 0x457d20, None),
    97: ("9drop_slow", 0x64e6f20, 0x5a8ca60), 123: NAME, 149: LOG, 158: COUNT,
    184: SUBS, 202: ("9drop_slow", 0x64e7258, 0x5a8e800), 222: B, 231: FOUR,
    343: ("10dying_next", 0x51dc470, None), 363: THREE, 401: HASH, 446: B,
    457: arc.PANIC, 496: NAME, 522: LOG, 531: COUNT, 572: SUBS,
    580: ("drop..Guard", 0x5a4dd90, None), 589: FOUR, 598: ("BTreeMap", 0x5242510, None),
    615: THREE, 644: HASH, 652: arc.RESUME, 658: arc.PANIC,
}


def locate(img):
    pc, = [p for p, (name, _) in img.functions.items() if TAG in name]
    return pc


def compare(src, repeat, target):
    pc = locate(src)
    a, b = src.body(pc), target.body(VA)
    if not (locate(repeat) == pc and src.functions[pc] == repeat.functions[pc]):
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
                   bindings=bindings, data_sha256=arc.digest(data), cfi=cfi.hex(), lsda=lsda.hex())


def main():
    if not __debug__ or sys.argv[1:] not in ([], ["--register"]):
        raise SystemExit("Use check.py [--register] with assertions enabled")
    target = arc.Image(arc.prior.target_data())
    if not (arc.digest(target.data) == arc.SHA):
        raise AssertionError()
    print("RE-001 #3906 node #115", arc.SHA, "pyelftools", arc.elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    caller = 0x5a5cd10
    b = target.body(caller)
    for off in (0x26, 0x3c, 0x70, 0x8d):
        if not (b[off] == 0xe8 and arc.destination(b, caller, off+1) == VA):
            raise AssertionError()
        print("direct", hex(caller+off), b[off:off+5].hex(), hex(VA))
    subprocess.run(["bash", str(HERE / "build.sh")], check=True)
    arc.OUT = Path("work/re001-out-capture")
    src, repeat = map(arc.Build, ("first", "repeat"))
    elf = arc.ELFFile(arc.BytesIO((arc.OUT / "plain").read_bytes()))
    size, = [s["st_size"] for s in elf.get_section_by_name(".symtab").iter_symbols() if TAG in s.name]
    if not (size == 667):
        raise AssertionError()
    print("without force-import-all", size)
    for mode in ("first", "repeat"):
        lines = (arc.OUT / mode / "diagnostics.log").read_text().splitlines()
        print(mode, "compiler diagnostics", len(lines), "sample", sorted(set(lines))[:2])
    a, rec = compare(src, repeat, target)
    binary, ev = HERE / "body.bin", HERE / "windows.json"
    result = dict(target_sha256=arc.SHA, windows=[rec])
    files = {ev: (json.dumps(result, indent=2)+"\n").encode(), binary: a}
    row = dict(id="node115-foundation-out-capture-5a4e800",
               label="out_recver ordered capture teardown, layout witness",
               component="foundation", dependency="rust-core", target="node115",
               start=VA, end=rec["end"], target_body_sha256=rec["target_body_sha256"],
               source=dict(path=str(binary), encoding="binary", offset=0, body_sha256=arc.digest(a)),
               source_kind="rustc 1.95.0 ThinLTO drop glue with Tokio 1.53.1 and batch-17 message model",
               boundary_basis="Complete .text FDE with four incoming calls and matching CFI and LSDA",
               evidence=str(ev), relocations=dict(path=str(ev), pointer=["windows", 0, "relocations"]))
    registry = arc.load()
    overlaps = [w for w in registry["windows"] if w["target"] == "node115"
                and w["start"] < row["end"] and w["end"] > VA]
    pins = {str(k): arc.digest(v) for k, v in files.items()}
    if "--register" in sys.argv:
        if not (overlaps in ([], [row])):
            raise AssertionError([w["id"] for w in overlaps])
        for path, data in files.items():
            path.write_bytes(data)
        arc.upsert_windows([row], shard=arc.SHARD, evidence=pins)
    else:
        if not (overlaps == [row] and all(path.read_bytes() == data for path, data in files.items())):
            raise AssertionError()
        if not (all(registry["evidence_sha256"][k] == v for k, v in pins.items())):
            raise AssertionError()
    print("one rust-core FDE", len(a), "raw", rec["raw_equal_bytes"], "outside", rec["unmasked_equal_bytes"])


if __name__ == "__main__":
    main()

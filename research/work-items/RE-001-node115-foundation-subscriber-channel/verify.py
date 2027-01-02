"""RE-001 #3906 | Bounded channel reached from the sender map."""
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, "research/work-items/RE-001-node115-foundation-lock-finalizers")
import compare as arc

START, END = 0x5a43f70, 0x5a4403d
POP, SLOW = 0x58193b0, 0x5a8e7c0
FIELDS = {27: ("9drop_slow", 0x64e4cb8, SLOW), 42: ("3pop17", POP, None),
          88: arc.FREE, 195: arc.RESUME, 201: arc.PANIC}
arc.OUT = Path("work/re001-subscriber-channel")


def locate(img):
    pc, = [pc for pc, (name, size) in img.functions.items()
           if "drop_in_place$LT$tokio..sync..mpsc..chan..Chan" in name and "bounded..Semaphore" in name]
    if not (img.functions[pc][1] == len(img.body(pc))):
        raise AssertionError()
    return pc


def compare(src, target, pc, *, imports=False):
    a, b = src.body(pc), target.body(START)
    if not (len(a) == len(b) == END-START):
        raise AssertionError()
    for img, start in ((src, pc), (target, START)):
        text = arc.ELFFile(arc.BytesIO(img.data)).get_section_by_name(".text")
        if not (text["sh_addr"] <= start < start+len(a) <= text["sh_addr"]+text["sh_size"]):
            raise AssertionError()
    print("symbol", src.functions[pc][0], hex(pc), arc.digest(a))
    cf, ls = arc.unwind(src, pc)
    tc, tl = arc.unwind(target, START)
    if not (cf.rstrip(b"\0") == tc.rstrip(b"\0")):
        raise AssertionError()
    if not (tl.hex() == "ff9b190115200ea601002e8e010000bc0103c70101bf010e00007f00"):
        raise AssertionError()
    if imports:
        if not (ls == tl):
            raise AssertionError()
    else:
        if not (ls.hex() == "ff9b190114202ca601004c700000bc0103c70101bf010e00007f0000"):
            raise AssertionError()
    print("target FDE", hex(target.frames[START]["fde"]), tc.hex(), "LSDA", tl.hex())
    print("source CFI", cf.hex(), "LSDA", ls.hex())
    if not ({q-pc for q in src.fields if pc <= q < pc+len(a)} == set(FIELDS)):
        raise AssertionError()
    mask, rels, bindings = set(), [], []
    for i, (tag, va, ref) in FIELDS.items():
        kind, name, sym, add = src.fields[pc+i]
        dest = arc.destination(a, pc, i)
        if not (arc.destination(b, START, i) == va and tag in name and add == -4):
            raise AssertionError()
        if ref:
            if not (kind == 9 and src.slots[dest] == sym and target.slots[va] == ref):
                raise AssertionError()
            if not (sym in src.frames and ref in target.frames):
                raise AssertionError()
        elif va == POP:
            if not (kind == 4 and dest == sym and a[i-1] == 0xe8):
                raise AssertionError()
        else:
            if not (kind == 4):
                raise AssertionError()
            for img, addr in ((src, dest), (target, va)):
                j = img.read(addr, 6)
                if not (j[:2] == b"\xff\x25" and img.plt[arc.destination(j, addr, 2)] == tag):
                    raise AssertionError()
        print("field", i, kind, add, name, hex(dest), hex(va), hex(ref) if ref else "-")
        rels.append(dict(offset=i, width=4, kind=kind, addend=add))
        bindings.append(dict(symbol=name, source=dest, target=va, relative_addend=ref))
        mask.update(range(i, i+4))

    def accepts(x):
        return (len(x) == len(a) and all(t == a[i] for i, t in enumerate(x) if i not in mask)
                and all(arc.destination(x, START, i) == row[1] for i, row in FIELDS.items()))

    if not (accepts(b) and not accepts(b[1:]) and not accepts(b+b"\0")):
        raise AssertionError()
    for i in range(len(b)):
        bad = bytearray(b)
        bad[i] ^= 1
        if not (not accepts(bad)):
            raise AssertionError()
    raw = sum(x == y for x, y in zip(a, b))
    print(hex(START), hex(END), "raw", raw, "outside", len(b)-len(mask), "flips rejected", len(b))
    return dict(start=START, end=END, source_body_sha256=arc.digest(a),
                target_body_sha256=arc.digest(b), raw_equal_bytes=raw, unmasked_equal_bytes=len(a)-len(mask),
                relocations=rels, bindings=bindings, lsda_equal=ls == tl)


def controls(src, target, pc):
    for va, q, fields in [(POP, arc.destination(src.body(pc), pc, 42), [126, 468, 474]),
                           (SLOW, src.slots[arc.destination(src.body(pc), pc, 27)], [21, 51])]:
        x, y = src.body(q), target.body(va)
        if not (len(x) == len(y) and sorted(k-q for k in src.fields if q <= k < q+len(x)) == fields):
            raise AssertionError()
        mask = {i+j for i in fields for j in range(4)}
        if not (all(v == y[i] for i, v in enumerate(x) if i not in mask)):
            raise AssertionError()
        print("control", hex(va), len(x), "raw", sum(v == w for v, w in zip(x, y)), "outside", len(x)-len(mask))
        for i in fields:
            kind, name, sym, add = src.fields[q+i]
            s, t = arc.destination(x, q, i), arc.destination(y, va, i)
            if i == 468:
                if not (kind == 2 and s == sym+add+4 and t == 0x64b0d50):
                    raise AssertionError()
                for img, addr in ((src, s), (target, t)):
                    n, line, col = struct.unpack("<QII", img.read(addr+8, 16))
                    if not ((line, col) == (416, 45)):
                        raise AssertionError()
                    if not (img.read(img.slots[addr], n).endswith(b"/src/sync/mpsc/list.rs")):
                        raise AssertionError()
                    print("list.rs", n, line, col)
            else:
                tag, slot, dest = ("unwrap_failed", 0x64df830, 0x1680c10) if i == 474 else arc.FREE
                if not (kind == 9 and add == -4 and tag in name and t == slot):
                    raise AssertionError()
                if not (src.slots[s] == sym and target.slots[t] == dest):
                    raise AssertionError()


def replay():
    target = arc.Image(arc.prior.target_data())
    if not (arc.digest(target.data) == arc.SHA):
        raise AssertionError()
    print("RE-001 #3906 node #115", arc.SHA, "pyelftools", arc.elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    caller = 0x5a8bd00
    body = target.body(caller)
    if not (body[14] == 0xe8 and arc.destination(body, caller, 15) == START):
        raise AssertionError()
    print("caller", hex(caller+14), body[14:19].hex(), hex(START))
    subprocess.run(["bash", str(HERE / "build.sh")], check=True)
    src, repeat = map(arc.Build, ("first", "repeat"))
    pc = locate(src)
    if not (pc == locate(repeat) and src.body(pc) == repeat.body(pc)):
        raise AssertionError()
    if not (arc.unwind(src, pc) == arc.unwind(repeat, pc)):
        raise AssertionError()
    if not (all(src.fields[pc+i] == repeat.fields[pc+i] for i in FIELDS)):
        raise AssertionError()
    elf = arc.ELFFile(arc.BytesIO((arc.OUT / "defaults").read_bytes()))
    size, = [s["st_size"] for s in elf.get_section_by_name(".symtab").iter_symbols()
             if "drop_in_place$LT$tokio..sync..mpsc..chan..Chan" in s.name]
    print("default rotation and cold threshold", size)
    if not (size == 88):
        raise AssertionError()
    record = compare(src, target, pc)
    controls(src, target, pc)
    print("ThinLTO force-import-all control only")
    alt = arc.Build("imports")
    diagnostics = (arc.OUT / "imports/diagnostics.log").read_text().splitlines()
    print("import diagnostics", len(diagnostics), "including", sorted(set(diagnostics))[:2])
    control = compare(alt, target, locate(alt), imports=True)
    if not (control["lsda_equal"] and not record["lsda_equal"]):
        raise AssertionError()
    controls(alt, target, locate(alt))
    return src.body(pc), dict(target_sha256=arc.SHA, drain=record)
def main():
    if not __debug__ or sys.argv[1:] not in ([], ["--register"]):
        raise SystemExit("Run python3 verify.py [--register] with assertions enabled")
    body, result = replay()
    record = result["drain"]
    ev, binary = HERE / "windows.json", HERE / "body.bin"
    files = {ev: (json.dumps(result, indent=2)+"\n").encode(), binary: body}
    pins = {str(path): arc.digest(data) for path, data in files.items()}
    row = dict(id="node115-foundation-subscriber-channel-5a43f70",
               label="Tokio Chan drop for a 24-byte shared message (layout witness)",
               component="foundation", dependency="rust-core", target="node115",
               start=START, end=END, target_body_sha256=record["target_body_sha256"],
               source=dict(path=str(binary), encoding="binary", offset=0, body_sha256=arc.digest(body)),
               source_kind="rustc 1.95.0 ThinLTO drop glue, Tokio 1.53.1",
               boundary_basis="Complete .text FDE reached from 0x5a8bd0e with matching CFI and differing LSDA",
               evidence=str(ev), relocations=dict(path=str(ev), pointer=["drain", "relocations"]))
    registry = arc.load()
    overlaps = [w for w in registry["windows"] if w["target"] == "node115"
                and w["start"] < END and w["end"] > START]
    if "--register" in sys.argv:
        if not (overlaps in ([], [row])):
            raise AssertionError([w["id"] for w in overlaps])
        for path, data in files.items():
            path.write_bytes(data)
        arc.upsert_windows([row], shard=arc.SHARD, evidence=pins)
    else:
        if not (overlaps == [row]):
            raise AssertionError()
        if not (all(path.read_bytes() == data for path, data in files.items())):
            raise AssertionError()
        if not (all(registry["evidence_sha256"][key] == val for key, val in pins.items())):
            raise AssertionError()
    print("verified one rust-core window", len(body), "bytes")


if __name__ == "__main__":
    main()

"""Rebuild and place the nested delay cleanup without executing any target code."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path.cwd() / "tools"))
from byte_progress import compare
from unwind_compare_115 import Object, SHA256, load_target, require

HERE = Path(__file__).resolve().parent
FLAGS = ("rustc +1.95.0 --target=x86_64-unknown-linux-gnu --edition=2021 "
         "-O -Ccodegen-units=1 -Coverflow-checks=yes").split()
DEP = FLAGS + ["--crate-type=rlib", "scheduler.rs"]
MAIN = FLAGS + ("--extern scheduler=libscheduler.rlib --crate-type=cdylib --emit=obj "
                "-Csave-temps -Clto=thin -Cllvm-args=-inline-threshold=225 "
                "-Cllvm-args=-inline-cold-callsite-threshold=25 delay.rs").split()

RECORD, CLEANUP, BOX = 0x15da930, 0x15ddc80, 0x15e7650
TIMER, RESUME = 0x15df190, 0x63f0a50
COUNTS = {RECORD: (406, 364, 354), CLEANUP: (96, 76, 72), BOX: (43, 39, 39)}
TAGS = {RECORD: "drop_in_place$LT$delay..Record$GT$",
        CLEANUP: "drop_in_place$LT$delay..Cleanup$GT$", BOX: "alloc..boxed..Box"}
GOT = {0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab,
       0x64dfdc8: 0x5ce8da0, 0x64dfdb8: 0x5ce86d0}
SITES = [(58, 5, 384, 0), (107, 5, 363, 0), (192, 9, 333, 0), (263, 23, 313, 0),
         (290, 5, 365, 0), (320, 5, 327, 1), (347, 8, 357, 1), (355, 51, 0, 0)]


def digest(data):
    return sha256(data).hexdigest()


def build(control=False):
    result = {}
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "scheduler.rs").write_bytes((HERE / "scheduler.rs").read_bytes())
        source = (HERE / "delay.rs").read_text()
        if control:
            require(source.count("self.outer != 3") == 1, "outer guard")
            source = source.replace("self.outer != 3", "self.outer != 2")
        (root / "delay.rs").write_text(source)
        for command in (DEP, MAIN):
            subprocess.run(command, cwd=root, check=True)
        path, = root.glob("delay.delay.*.o")
        obj = Object(path.read_bytes())
        for names, sec, off, size in obj.functions():
            for name in names:
                for va, tag in TAGS.items():
                    if tag not in name:
                        continue
                    require(va not in result and off == 0, "unique section")
                    raw, spans = obj.body(sec, off, size)
                    rel = [dict(offset=p, kind=k, symbol=obj.symbol(s), addend=a, width=4)
                           for p, (k, s, a) in sorted(obj.relocations(sec).items())]
                    require(spans == tuple((r["offset"], 4) for r in rel), "RELA spans")
                    result[va] = name, raw, rel, obj.frame(sec, off)
    require(set(result) == set(TAGS), "three symbols")
    return result


def context(image):
    require(image.fdes[0x15d88a0]["end"] == 0x15d88a0+713, "caller")
    for pc, extra in ((0x15d8995, "41be58020000"), (0x15d89a3, "")):
        prefix = bytes.fromhex("488dbb98020000" + extra + "e8")
        require(image.body(pc+1-len(prefix), len(prefix)) == prefix and
                pc+5+struct.unpack("<i", image.body(pc+1, 4))[0] == RECORD, "caller argument")
    for part, off, va, size in (("delay", 768, CLEANUP, 96), ("runtime", 2354, TIMER, 136)):
        study = Path("research/work-items") / f"RE-002-node115-tokio-{part}-drops-link"
        require(image.fdes[va]["end"] == va+size and
                (study / "linked-code.bin").read_bytes()[off:off+size] == image.body(va, size),
                "registered " + part)
    for slot, dest in GOT.items():
        require(image.slots[slot] == hex(dest), "GOT binding")
    pos = image._offset(".plt", RESUME)
    require(image.data[pos:pos + 2] == b"\xff\x25", "resume stub")
    slot = RESUME + 6 + struct.unpack_from("<i", image.data, pos + 2)[0]
    sec = image.secs[".rela.plt"]
    data = image.data[sec["offset"]:sec["offset"] + sec["size"]]
    info, = [v for at, v, _ in struct.iter_unpack("<QQq", data) if at == slot]
    symbols = list(image._symtab(".dynsym", ".dynstr"))
    require(info & 0xffffffff == 7 and symbols[info >> 32][0] == "_Unwind_Resume", "PLT")


def bindings(result):
    # Reuse the two distinct external Arc symbols and the timer from the
    # independently registered 96-byte Sleep cleanup. No per-site fitting.
    table = {r["offset"]: r["symbol"] for r in result[CLEANUP][2]}
    first, second, timer, panic = (table[p] for p in (27, 44, 63, 92))
    require(first != second and all("9drop_slow" in s for s in (first, second)), "Arc pair")
    require("delay..Timer" in timer and "16panic_in_cleanup" in panic, "delay bindings")
    return {first: 0x64dfdc8, second: 0x64dfdb8, timer: TIMER, panic: 0x64df4c0,
            "_rjem_sdallocx": 0x64df4a0, "_Unwind_Resume": RESUME,
            result[CLEANUP][0]: CLEANUP, result[BOX][0]: BOX}


def place(va, raw, rel, symbols):
    require(len(raw) == COUNTS[va][0] and len(rel) == (len(raw)-COUNTS[va][2])//4, "extent")
    linked = bytearray(raw)
    for r in rel:
        pos = r["offset"]
        require(r["symbol"] in symbols, "unknown binding")
        addr = symbols[r["symbol"]]
        if addr in GOT:
            kind = 9
            opcode = b"\xff\x25" if (va, pos) in ((RECORD, 163), (BOX, 38)) else b"\xff\x15"
        else:
            kind = 4
            opcode = b"\xe9" if (va, pos) == (CLEANUP, 63) else b"\xe8"
        require((r["kind"], r["width"], r["addend"]) == (kind, 4, -4), "RELA type")
        require(linked[pos-len(opcode):pos+4] == opcode + bytes(4), "field template")
        struct.pack_into("<i", linked, pos, addr - 4 - (va + pos))
    return bytes(linked)


def inspect(image, va, result):
    name, raw, rel, frame = result[va]
    size, raw_equal, fixed = COUNTS[va]
    require(TAGS[va] in name and image.fdes[va]["end"] == va+size, "FDE")
    target = image.frame(va)
    for key in ("range", "cie", "cfa", "personality", "lsda", "sites", "types", "filters"):
        require(frame[key] == target[key], key)
    require(va != RECORD or frame["sites"] == SITES, "cleanup sites")
    body = image.body(va, size)
    stats = compare(raw, body, rel)
    require(stats["raw_equal_bytes"] == raw_equal and
            stats["equal_non_relocation_bytes"] == stats["non_relocation_bytes"] == fixed, "counts")
    placed = place(va, raw, rel, bindings(result))
    require(placed == body, "placement")
    return placed


def report(image, result, control):
    context(image)
    symbols = bindings(result)
    records = []
    print("node #115", SHA256, flush=True)
    for va in COUNTS:
        linked = inspect(image, va, result)
        name, raw, rel, frame = result[va]
        size, n, fixed = COUNTS[va]
        print(hex(va), hex(va+size), f"raw {n}/{size} fixed {fixed}/{fixed} placed {size}/{size}", digest(linked), flush=True)
        print("unwind sites", frame["sites"], flush=True)
        for r in rel:
            print(r["offset"], r["kind"], r["symbol"], hex(symbols[r["symbol"]]), flush=True)
        records.append(dict(start=va, end=va+size, registered_here=va == RECORD, symbol=name,
                            raw=raw.hex(), raw_sha256=digest(raw), placed_sha256=digest(linked),
                            raw_equal=n, fixed=fixed, fields=rel,
                            frame={k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items()}))
    raw, fields = control[RECORD][1:3]
    diff = compare(raw, image.body(RECORD, 406), fields)["non_relocation_difference_offsets"]
    require(list(diff) == [15] and raw[15] == 2 and result[RECORD][1][15] == 3, "control")
    print("outer state 2 fixed difference", list(diff), flush=True)
    doc = dict(target_sha256=SHA256, commands=[DEP, MAIN],
               sources={f: digest((HERE / f).read_bytes()) for f in ("delay.rs", "scheduler.rs")},
               bindings=symbols, slots=GOT, records=records, control_raw=raw.hex(), control_fixed_diff=list(diff))
    return inspect(image, RECORD, result), (json.dumps(doc, indent=2)+"\n").encode()


if __name__ == "__main__":
    image = load_target()
    result = build()
    require(result == build(), "two independent builds")
    linked, doc = report(image, result, build(control=True))
    for name, blob in (("placed.bin", linked), ("records.json", doc)):
        if "--write" in sys.argv:
            (HERE / name).write_bytes(blob)
        require((HERE / name).read_bytes() == blob, name)

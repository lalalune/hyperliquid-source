"""Rebuild and place the four-suspension cleanup without executing any target code."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path.cwd() / "tools"))
from byte_progress import compare
from unwind_compare_115 import Object, SHA256, load_target, require, trimmed

HERE = Path(__file__).resolve().parent
FLAGS = ("rustc +1.95.0 --target=x86_64-unknown-linux-gnu --edition=2021 "
         "-O -Ccodegen-units=1 -Coverflow-checks=yes").split()
DEP = FLAGS + ["--crate-type=rlib", "scheduler.rs"]
MAIN = FLAGS + ("--extern scheduler=libscheduler.rlib --crate-type=cdylib --emit=obj "
                "-Csave-temps -Clto=thin -Cllvm-args=-inline-threshold=225 "
                "-Cllvm-args=-inline-cold-callsite-threshold=100 delay.rs").split()

RECORD, SIZE = 0x2ca4090, 493
TABLE, TIMER, RESUME = 0x60b9c0, 0x2ca0790, 0x63f0a50
CASES = [0x2a, 0xbd, 0x40, 0x77]
GOT = {0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab,
       0x64dfdc8: 0x5ce8da0, 0x64dfdb8: 0x5ce86d0}
CALLEES = {"First": (0x2caaf60, 273), "Early": (0x2c92940, 141),
           "Item": (0x2ca5820, 312), "Late": (0x2c91ef0, 141),
           "Common": (0x2c9d280, 184), "Timer": (TIMER, 136)}
SITES = [(0, 109, 0, 0), (109, 5, 420, 0), (178, 6, 349, 0),
         (205, 5, 425, 0), (246, 5, 381, 0), (292, 5, 475, 0),
         (321, 6, 349, 0), (327, 32, 0, 0), (359, 8, 375, 1),
         (367, 95, 0, 0), (462, 5, 469, 1), (467, 26, 0, 0)]


def digest(data):
    return sha256(data).hexdigest()


def build(control=False):
    result = []
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "scheduler.rs").write_bytes((HERE / "scheduler.rs").read_bytes())
        source = (HERE / "delay.rs").read_text(encoding="utf-8")
        if control:
            require(source.count("x.outer == 3 &&") == 1, "outer guard")
            source = source.replace("x.outer == 3 &&", "x.outer == 2 &&")
        (root / "delay.rs").write_text(source, encoding="utf-8")
        for command in (DEP, MAIN):
            subprocess.run(command, cwd=root, check=True)
        path, = root.glob("delay.delay.*.o")
        obj = Object(path.read_bytes())
        for names, sec, off, size in obj.functions():
            for name in names:
                if "drop_in_place$LT$delay..process.." not in name:
                    continue
                require(off == 0 and size == SIZE, "complete coroutine")
                raw, spans = obj.body(sec, off, size)
                fields = obj.relocations(sec)
                rel = [dict(offset=p, kind=k, symbol=obj.symbol(s), addend=a, width=4)
                       for p, (k, s, a) in sorted(fields.items())]
                require(spans == tuple((r["offset"], 4) for r in rel), "RELA spans")
                kind, sym, addend = fields[29]
                _, _, table, value, _ = obj.syms[sym]
                require((kind, value, addend) == (2, 0, -4) and
                        obj.section_name(table) == ".rodata." + name and
                        obj.section(table) == bytes(16), "switch template")
                cases = []
                for pos, ref in sorted(obj.relocations(table).items()):
                    target, offset = obj.place(ref)
                    require(target == sec and pos == 4 * len(cases), "local PC32 case")
                    cases.append(offset - pos)
                result.append((name, raw, rel, obj.frame(sec, off), cases))
    compiled, = result
    return compiled


def context(image):
    # Check all six direct edges, including two distinct tails from a single owner.
    for caller, length, pc, op in (
            (0x2c870b0, 124, 0x2c870bb, 0xe8), (0x2cc1120, 34299, 0x2cc7c5d, 0xe8),
            (0x2c92a70, 97, 0x2c92a99, 0xe9), (0x2c92a70, 97, 0x2c92aa5, 0xe9),
            (0x2c92ee0, 64, 0x2c92f0a, 0xe9), (0x2ca8130, 265, 0x2ca81c4, 0xe9)):
        require(image.fdes[caller]["end"] == caller + length and
                caller <= pc <= caller + length - 5 and
                image.body(pc, 5) == bytes([op]) + struct.pack("<i", RECORD-pc-5),
                "caller edge")
    for addr, size in CALLEES.values():
        require(image.fdes[addr]["end"] == addr + size, "callee FDE")
    studies = Path("research/work-items")
    tcp = studies / "RE-012-i3911-transport-relocations-final/placed.bin"
    require(tcp.read_bytes()[13358:13631] == image.body(0x2caaf60, 273), "connect drop")
    runtime = studies / "RE-002-node115-tokio-runtime-drops-link"
    doc = json.loads((runtime / "linked-comparison.json").read_bytes())
    timer, = [row for row in doc["records"] if row["start"] == TIMER]
    start = timer["offset"]
    require(doc["target_sha256"] == SHA256 and timer["length"] == 136 and
            (runtime / "linked-code.bin").read_bytes()[start:start+136] ==
            image.body(TIMER, 136), "timer bytes")
    bindings = {p: dest for p, _, _, dest, _ in timer["builds"][0]["fields"]}
    require([bindings[p] for p in (38, 55, 126, 132)] ==
            [0x64dfdc8, 0x64dfdb8, RESUME, 0x64df4c0], "timer references")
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


def bindings(name, fields):
    indexed = {r["offset"]: r["symbol"] for r in fields}
    first, second, panic = (indexed[p] for p in (180, 323, 377))
    require(first != second and all("9drop_slow" in s for s in (first, second)),
            "Arc pair")
    require("16panic_in_cleanup" in panic, "abort")
    out = {first: 0x64dfdc8, second: 0x64dfdb8, panic: 0x64df4c0,
           "_rjem_sdallocx": 0x64df4a0, "_Unwind_Resume": RESUME,
           ".rodata." + name: TABLE}
    for role, (addr, _) in CALLEES.items():
        symbol, = {s for s in indexed.values() if "delay.." + role + "$u20$as" in s}
        out[symbol] = addr
    require(set(indexed.values()) == set(out), "closed symbol list")
    return out


def place(raw, fields, symbols):
    require(len(raw) == SIZE and len(fields) == 19, "extent")
    buf = bytearray(raw)
    for r in fields:
        pos = r["offset"]
        dest = symbols[r["symbol"]]
        if dest == TABLE:
            kind, op = 2, bytes.fromhex("488d0d")
        elif dest in GOT:
            kind, op = 9, bytes.fromhex("ff15")
        else:
            kind, op = 4, bytes([0xe9 if pos in (60, 345) else 0xe8])
        require((r["kind"], r["width"], r["addend"]) == (kind, 4, -4), "RELA type")
        require(buf[pos-len(op):pos+4] == op + bytes(4), "field template")
        struct.pack_into("<i", buf, pos, dest - 4 - (RECORD + pos))
    return bytes(buf)


def inspect(image, compiled):
    name, raw, fields, frame, cases = compiled
    require("drop_in_place$LT$delay..process.." in name and
            image.fdes[RECORD]["end"] == RECORD + SIZE, "FDE")
    target = image.frame(RECORD)
    for key in ("range", "cie", "personality", "lsda", "sites", "types", "filters"):
        require(frame[key] == target[key], key)
    require(frame["cfa"] == target["cfa"] + bytes(4) and
            trimmed(frame["cfa"]) == target["cfa"], "CFA padding")
    require(frame["sites"] == SITES, "cleanup sites")
    pos = image._offset(".rodata", TABLE)
    require(cases == CASES and image.data[pos:pos+16] ==
            struct.pack("<4i", *(RECORD + offset - TABLE for offset in cases)), "switch")
    body = image.body(RECORD, SIZE)
    stats = compare(raw, body, fields)
    require(stats["raw_equal_bytes"] == 421 and
            stats["equal_non_relocation_bytes"] == stats["non_relocation_bytes"] == 417,
            "counts")
    linked = place(raw, fields, bindings(name, fields))
    require(linked == body, "placement")
    return linked


def report(image, compiled, control):
    context(image)
    linked = inspect(image, compiled)
    name, raw, fields, frame, cases = compiled
    symbols = bindings(name, fields)
    print("node #115", SHA256)
    print(hex(RECORD), hex(RECORD + SIZE), "raw 421/493 fixed 417/417 placed 493/493",
          digest(linked))
    print("state 3 through 6 targets", [hex(RECORD + p) for p in cases])
    print("unwind sites", frame["sites"])
    for r in fields:
        print(r["offset"], r["kind"], r["symbol"], hex(symbols[r["symbol"]]))
    altered = control[1]
    require(control[2:] == compiled[2:], "negative structure")
    diff = compare(altered, image.body(RECORD, SIZE), fields)["non_relocation_difference_offsets"]
    require(list(diff) == [125] and altered[125] == 2 and raw[125] == 3, "control")
    print("fourth guard 2 fixed difference", list(diff))
    record = dict(start=RECORD, end=RECORD + SIZE, symbol=name, raw=raw.hex(),
                  raw_sha256=digest(raw), placed_sha256=digest(linked),
                  raw_equal=421, fixed=417, fields=fields, case_offsets=cases,
                  frame={k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items()})
    doc = dict(target_sha256=SHA256, commands=[DEP, MAIN],
               sources={f: digest((HERE / f).read_bytes()) for f in ("delay.rs", "scheduler.rs")},
               bindings=symbols, slots=GOT, records=[record], control_raw=altered.hex(),
               control_fixed_diff=list(diff))
    return linked, (json.dumps(doc, indent=2)+"\n").encode()


if __name__ == "__main__":
    image = load_target()
    result = build()
    require(result == build(), "two independent builds")
    linked, doc = report(image, result, build(control=True))
    for name, blob in (("placed.bin", linked), ("records.json", doc)):
        if "--write" in sys.argv:
            (HERE / name).write_bytes(blob)
        require((HERE / name).read_bytes() == blob, name)

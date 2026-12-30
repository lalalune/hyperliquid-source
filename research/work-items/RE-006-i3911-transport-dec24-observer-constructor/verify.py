"""RE-006 #3911. Latency observer constructor, 0x1548bb0, as a whole #115 FDE.

No arguments: recheck the stored body against #115. --self-test adds corruption
controls. --rebuild compiles source/ twice offline, each with an empty
CARGO_HOME. --write refreshes the stored files. Nothing captured or built runs.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / "RE-012-node115-pool-constructor"))
from proof import SHA256, compare, displacement, eh_frame_records, image, require, sections, sha, stable

unwind = runpy.run_path(str(HERE.parent / "RE-001-node115-residual-collection-drops/check.py"))
START, SIZE = 0x1548bb0, 909
ROLE = "Latency observer constructor"
PC32, PLT32, GOTPCREL = 2, 4, 9
CALL_GOT, MOV_R12, CALL = b"\xff\x15", b"\x4c\x8b\x25", b"\xe8"
LEA_RDI, LEA_RDX = b"\x48\x8d\x3d", b"\x48\x8d\x15"
RELEASE, RESUME, MESSAGE, LOCATION = 0x154f790, 0x63f0a50, 0x465ab7, 0x63fc160
NOW = ("chrono6offset3utc3Utc3now", GOTPCREL, 0x64e0990, CALL_GOT)
DROP = ("drop_in_place$LT$core..option..Option$LT$observer..liner..DailyLiner", PLT32, RELEASE, CALL)
# (symbol part, relocation kind, #115 destination, opcode bytes before the field)
EDGES = [
    NOW, ("raw_vec12handle_error", GOTPCREL, 0x64df498, CALL_GOT), ("_rjem_malloc", GOTPCREL, 0x64df480, CALL_GOT),
    ("memcpy", GOTPCREL, 0x64df508, CALL_GOT), NOW,
    ("NaiveDateTime18checked_add_offset", GOTPCREL, 0x64e0ab8, CALL_GOT),
    ("memcpy", GOTPCREL, 0x64df508, MOV_R12), ("observer5scale6factor", GOTPCREL, 0x64e1008, CALL_GOT),
    ("anon", PC32, MESSAGE, LEA_RDI), ("anon", PC32, LOCATION, LEA_RDX),
    ("option13expect_failed", GOTPCREL, 0x64df770, CALL_GOT), DROP, DROP,
    ("_rjem_sdallocx", GOTPCREL, 0x64df4a0, CALL_GOT), DROP, DROP, ("_Unwind_Resume", PLT32, RESUME, CALL),
    ("panicking16panic_in_cleanup", GOTPCREL, 0x64df4c0, CALL_GOT),
]
RELATIVE = {0x64e0990: 0x1629690, 0x64df498: 0x141e264, 0x64df480: 0x6355830, 0x64e0ab8: 0x1629fb0,
            0x64e1008: 0x15474d0, 0x64df770: 0x1680bd0, 0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab}
TEXT = b"Local time out of range for `NaiveDateTime`"
LINE_COLUMN = struct.pack("<II", 579, 14)
LIB = "observer/lib.rs"
# One edit per control: the date read in line, the timer built already set, two fields swapped.
CONTROLS = {
    "date read in line": [(LIB, "date: utc_today()", "date: Utc::now().naive_local().date()")],
    "timer built set": [(LIB, "let mut report = Every::new(30.0);\n        report.reset(now);",
                         "let report = Every { last: Some(now), ..Every::new(30.0) };")],
    "capacity declared before totals": [(LIB, "    day: Totals,\n    capacity: NonZeroUsize,",
                                         "    capacity: NonZeroUsize,\n    day: Totals,")],
}
TRIPLE = "x86_64-unknown-linux-gnu"
BUILD = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--target", TRIPLE]
FLAGS = "-Csave-temps -Clinker=true"


def _strict_object_pairs_217_2304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def build(edits=()):
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        src = Path(tmp) / "packet" / "source"  # same depth as the packet: vendored paths are relative
        shutil.copytree(HERE / "source", src)
        for name, old, new in edits:
            text = (src / name).read_text()
            require(text.count(old) == 1, "control edit")
            (src / name).write_text(text.replace(old, new))
        home, out = Path(tmp) / "cargo-home", Path(tmp) / "target"
        home.mkdir()
        env = dict(os.environ, CARGO_HOME=str(home), CARGO_TARGET_DIR=str(out), RUSTFLAGS=FLAGS, CARGO_BUILD_JOBS="4")
        subprocess.run(BUILD, cwd=src, env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return [p.read_bytes() for p in sorted((out / TRIPLE / "release/deps").glob("probe*.observer*.rcgu.o"))]


def constructor(blobs):
    """The one compiled constructor: body, relocations, literals, unwind record."""
    hits = []
    for blob in blobs:
        elf = ELFFile(io.BytesIO(blob))
        table = elf.get_section_by_name(".symtab")
        for sym in table.iter_symbols():
            if (sym["st_info"]["type"] != "STT_FUNC" or not isinstance(sym["st_shndx"], int)
                    or "8Observer3new" not in sym.name):
                continue
            sec = elf.get_section(sym["st_shndx"])
            body = sec.data()
            require(sym["st_value"] == 0 and sym["st_size"] == len(body), "whole function section")
            refs, literals = [], {}
            for r in elf.get_section_by_name(".rela" + sec.name).iter_relocations():
                dest = table.get_symbol(r["r_info_sym"])
                name = dest.name or elf.get_section(dest["st_shndx"]).name
                refs.append(dict(offset=r["r_offset"], kind=r["r_info_type"], addend=r["r_addend"], symbol=stable(name)))
                if ".Lanon" in name:
                    data = elf.get_section(dest["st_shndx"]).data()[dest["st_value"]:]
                    data = data[:dest["st_size"] or None]
                    # A location starts with its path pointer and length, which depend on the build directory.
                    literals[str(r["r_offset"])] = (data if data == TEXT else data[16:]).hex()
            hits.append((body, refs, literals, unwind["object_unwind"](elf, sym)))
    require(len(hits) == 1, f"one constructor, found {len(hits)}")
    return hits[0]


class Native:
    def __init__(self):
        self.im = image()
        self.elf = ELFFile(io.BytesIO(self.im.blob))
        self.frames = {r["start"]: r for r in eh_frame_records(self.im.blob, sections(self.im.blob))[1]}
        self.relative = self.im.relative()
        self.body = self.im.read(START, SIZE)

    def facts(self):
        im = self.im
        require(im.exact_fde(START) == (START, START + SIZE), "FDE extent")
        require(RELEASE in self.frames, "release FDE")
        for slot, dest in RELATIVE.items():
            require(self.relative[slot] == dest and dest in self.frames, f"slot {slot:#x}")
        require(im.imports[0x64df508] == "memcpy", "memcpy slot")
        stub = im.read(RESUME, 16)
        slot = displacement(RESUME, stub, stub.index(b"\xff\x25") + 2)
        require(im.imports.get(slot) == "_Unwind_Resume", "resume stub")
        # As the expect call passes them: message pointer, length 43, location.
        require(self.body[781:786] == b"\xbe" + len(TEXT).to_bytes(4, "little"), "message length")


def verify_body(native, body, refs):
    """Raises unless body equals the native FDE with every operand bound."""
    require(len(body) == len(native) == SIZE, "extent")
    linked = bytearray(body)
    for (want, kind, dest, opcode), r in zip(EDGES, refs, strict=True):
        off = r["offset"]
        require(want in r["symbol"] and r["kind"] == kind and r["addend"] == -4, "relocation record")
        require(body[off:off + 4] == bytes(4) and body[off - len(opcode):off] == opcode, "operand form")
        linked[off:off + 4] = (dest - 4 - START - off).to_bytes(4, "little", signed=True)
    result = compare(body, native, refs)
    require(result["relocation_qualified"] and bytes(linked) == native, "bytes outside relocations")
    return result


def verify_literals(im, literals):
    """Panic text, and line and column of its location. The source path differs by build directory."""
    text, location = (bytes.fromhex(x) for x in literals.values())
    require(text == TEXT == im.read(MESSAGE, len(TEXT)), "panic text")
    require(location == LINE_COLUMN == im.read(LOCATION + 16, 8), "panic location")


def rejected(call, *args):
    try:
        call(*args)
    except (ValueError, AssertionError):
        return True
    return False


def self_test(nat, body, refs, literals):
    count = 0
    for pos in range(SIZE):
        bad = bytearray(nat.body)
        bad[pos] ^= 1 << (pos % 8)
        require(rejected(verify_body, bytes(bad), body, refs), "accepted target change")
        count += 1
    for pos in (0, SIZE // 2, SIZE - 6):
        bad = bytearray(body)
        bad[pos] ^= 1
        require(rejected(verify_body, nat.body, bytes(bad), refs), "accepted source change")
        count += 1
    moved = [refs[0] | {"offset": refs[0]["offset"] + 1}] + refs[1:]
    for bad in (moved, refs[1:], refs[::-1]):
        require(rejected(verify_body, nat.body, body, bad), "accepted relocation change")
        count += 1
    require(rejected(verify_body, nat.body[:-1], body, refs), "accepted truncation")
    for key, value in literals.items():
        bad = bytes.fromhex(value)[:-1] + bytes([bytes.fromhex(value)[-1] ^ 1])
        require(rejected(verify_literals, nat.im, literals | {key: bad.hex()}), "accepted literal change")
        count += 1
    return count + 1


def load():
    data = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_217_2304)
    body = bytes.fromhex((HERE / "rebuilt.hex").read_text())
    rec, = data["records"]
    require(data["target_sha256"] == SHA256 and sha(body) == rec["source_body_sha256"], "stored body")
    return body, rec["relocations"], rec["literals"]


def unwind_record(*args):
    """Checked unwind data. The offset to the shared CIE depends on function order in the object, so it is blanked."""
    row = unwind["check_unwind"](*args)
    return row | {"fde_hex": row["fde_hex"][:8] + "0" * 8 + row["fde_hex"][16:]}


def rebuild(nat, write):
    with ThreadPoolExecutor(5) as pool:
        first, second, *others = pool.map(build, [(), (), *CONTROLS.values()])
    body, refs, literals, uw = one = constructor(first)
    require(one == constructor(second), "two builds differ")
    control = {}
    for name, blobs in zip(CONTROLS, others, strict=True):
        other = constructor(blobs)
        require(rejected(verify_body, nat.body, other[0], other[1]), f"control matched: {name}")
        control[name] = len(other[0])
    result = verify_body(nat.body, body, refs)
    verify_literals(nat.im, literals)
    for r, (_, _, dest, _) in zip(refs, EDGES):
        r["width"], r["destination"] = 4, dest
    record = dict(role=ROLE, start=START, end=START + SIZE, source_offset=0, source_size=SIZE,
                  source_body_sha256=sha(body), target_body_sha256=sha(nat.body), relocations=refs, literals=literals,
                  comparison=result, unwind=unwind_record(nat.im.blob, nat.elf, nat.frames[START], uw))
    data = dict(target_sha256=SHA256, build=BUILD, rustflags=FLAGS, source_control_sizes=control, records=[record],
                source_sha256={str(p.relative_to(HERE / "source")): sha(p.read_bytes()) for p in sorted((HERE / "source").rglob("*")) if p.is_file()})
    for name, text in (("records.json", json.dumps(data, indent=1) + "\n"), ("rebuilt.hex", body.hex() + "\n")):
        if write:
            (HERE / name).write_text(text)
        require((HERE / name).read_text() == text, f"{name} not reproduced")
    return control


def main():
    ap = argparse.ArgumentParser()
    for flag in ("--self-test", "--rebuild", "--write"):
        ap.add_argument(flag, action="store_true")
    args = ap.parse_args()
    nat = Native()
    nat.facts()
    if args.rebuild:
        print("rebuild: two clean builds are identical; rejected source controls", rebuild(nat, args.write))
    body, refs, literals = load()
    c = verify_body(nat.body, body, refs)
    verify_literals(nat.im, literals)
    print(f"{START:#x} {ROLE}: {SIZE}/{SIZE} bytes, raw equal {c['raw_equal_bytes']}, {len(refs)} bound relocations, "
          f"{len(literals)} checked literals, 0 other differences")
    if args.self_test:
        print(f"self-test: {self_test(nat, body, refs, literals)} corruption controls rejected")
    print("PASS node #115", SHA256)


if __name__ == "__main__":
    main()

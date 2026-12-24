"""RE-006 #3911. Compute-observer factory of the profiled read/write lock, 0x4772530, as a whole #115 FDE.

No arguments: recheck the stored body against #115. --self-test adds corruption
controls. --rebuild compiles source/ twice with rustc only (no crates, empty
CARGO_HOME). --write refreshes the stored files. Nothing captured or built runs.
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
START, SIZE = 0x4772530, 1203
ROLE = "Profiled read/write lock: compute observer for one action"
PC32, PLT32, GOTPCREL = 2, 4, 9
CALL_GOT, MOV_GOT, CALL = b"\xff\x15", b"\x48\x8b\x05", b"\xe8"
LEA_RAX, LEA_RCX, LEA_RSI, MOVSD = b"\x48\x8d\x05", b"\x48\x8d\x0d", b"\x48\x8d\x35", b"\xf2\x0f\x10\x05"
STRING_FMT, SEARCH, RESUME = 0x476f480, 0x476b250, 0x63f0a50
FORMAT = ("format_inner", GOTPCREL, 0x64df6e8, CALL_GOT)
MEMCMP = ("memcmp", GOTPCREL, 0x64dfb50, CALL_GOT)
FREE = ("_rjem_sdallocx", GOTPCREL, 0x64df4a0, CALL_GOT)
FIND = ("16binary_search_by", PLT32, SEARCH, CALL)
# (symbol part, relocation kind, #115 destination, opcode bytes before the field)
EDGES = [
    ("Access$u20$as$u20$core..fmt..Display", GOTPCREL, 0x64eb1a0, MOV_GOT),
    ("5alloc6stringNtB5_6StringNtNtCs_4core3fmt7Display", PC32, STRING_FMT, LEA_RAX),
    (".Lanon", PC32, 0x434d7d, LEA_RSI), FORMAT,
    (".LCPI", PC32, 0x458d18, MOVSD), MEMCMP, FIND,
    (".LCPI", PC32, 0x459490, MOVSD), (".LCPI", PC32, 0x459538, MOVSD), MEMCMP, FIND,
    ("5alloc6stringNtB5_6StringNtNtCs_4core3fmt7Display", PC32, STRING_FMT, LEA_RCX),
    (".Lanon", PC32, 0x432e2d, LEA_RSI), FORMAT,
    ("observer8Observer3new", GOTPCREL, 0x64e1020, CALL_GOT),
    FREE, FREE, FREE, FREE, FREE, FREE, ("_Unwind_Resume", PLT32, RESUME, CALL),
]
RELATIVE = {0x64e1020: 0x1548bb0, 0x64df4a0: 0x635de30}
CONSTANTS = {0x458d18: 0.02, 0x459490: 0.5, 0x459538: 0.25}
VTABLE = 0x64965c8  # both action entries of the capture's table name this function
# One edit per control: the helper in line, the older parameter order, a wrong default.
HELPER = "let first = limit(&primary, &key, 0.02);"
CONTROLS = {
    "lookup without the helper": [("locks.rs", HELPER, "let first = primary.as_ref().and_then(|m| m.get(key.as_str())).copied().unwrap_or(0.02);")],
    "name before threshold": [("locks.rs", "(false, first, &label)", "(false, &label, first)"),
                              ("observer.rs", "primary: f64, name: &str)", "name: &str, primary: f64)")],
    "swapped defaults": [("locks.rs", "Access::Read => 0.5", "Access::Read => 0.25"),
                         ("locks.rs", "Access::Write => 0.25", "Access::Write => 0.5")],
}
RUSTC = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes", "-L", "out", "--out-dir", "out"]
LIB = RUSTC + ["--crate-type=rlib", "-Clinker-plugin-lto", "-Ccodegen-units=16"]
BUILD = [
    LIB + ["base.rs"],
    LIB + ["observer.rs"],
    LIB + ["--extern", "base=out/libbase.rlib", "--extern", "observer=out/libobserver.rlib", "locks.rs"],
    RUSTC + ["-Clto=thin", "-Csave-temps", "-Clinker=true", "--extern", "locks=out/liblocks.rlib", "main.rs"],
]


def build(edits=()):
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        src = Path(tmp) / "source"
        shutil.copytree(HERE / "source", src)
        for name, old, new in edits:
            text = (src / name).read_text()
            require(text.count(old) == 1, "control edit")
            (src / name).write_text(text.replace(old, new))
        (src / "out").mkdir()
        (Path(tmp) / "cargo-home").mkdir()
        env = dict(os.environ, CARGO_HOME=str(Path(tmp) / "cargo-home"))
        for command in BUILD:
            subprocess.run(command, cwd=src, env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return [p.read_bytes() for p in sorted((src / "out").glob("main.locks.*.o"))]


def factory(blobs):
    """The one compiled action closure: body, relocations, literals, unwind record."""
    hits = []
    for blob in blobs:
        elf = ELFFile(io.BytesIO(blob))
        table = elf.get_section_by_name(".symtab")
        for sym in table.iter_symbols():
            if (sym["st_info"]["type"] != "STT_FUNC" or not isinstance(sym["st_shndx"], int)
                    or "factory" not in sym.name or "closure" not in sym.name
                    or "drop_in_place" in sym.name or "vtable.shim" in sym.name):
                continue
            sec = elf.get_section(sym["st_shndx"])
            body = sec.data()
            require(sym["st_value"] == 0 and sym["st_size"] == len(body), "whole function section")
            refs, literals = [], {}
            for r in elf.get_section_by_name(".rela" + sec.name).iter_relocations():
                dest = table.get_symbol(r["r_info_sym"])
                name = dest.name or elf.get_section(dest["st_shndx"]).name
                refs.append(dict(offset=r["r_offset"], kind=r["r_info_type"], addend=r["r_addend"], symbol=stable(name)))
                if name.startswith((".Lanon", ".LCPI")):
                    data = elf.get_section(dest["st_shndx"]).data()[dest["st_value"]:]
                    literals[str(r["r_offset"])] = data[:8 if ".LCPI" in name else dest["st_size"]].hex()
            hits.append((body, refs, literals, unwind["object_unwind"](elf, sym)))
    require(len(hits) == 1, f"one factory closure, found {len(hits)}")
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
        for dest in (STRING_FMT, SEARCH):
            require(dest in self.frames, f"{dest:#x} is no FDE start")
        for slot, dest in RELATIVE.items():
            require(self.relative[slot] == dest and dest in self.frames, f"slot {slot:#x}")
        for slot in (0x64eb1a0, 0x64df6e8):
            require(self.relative[slot] in self.frames, f"slot {slot:#x}")
        for off in (32, 40):
            require(self.relative[VTABLE + off] == START, "capture table entry")
        require(im.imports[0x64dfb50] in ("memcmp", "bcmp"), "memcmp slot")
        stub = im.read(RESUME, 16)
        slot = displacement(RESUME, stub, stub.index(b"\xff\x25") + 2)
        require(im.imports.get(slot) == "_Unwind_Resume", "resume stub")
        for at, value in CONSTANTS.items():
            require(struct.unpack("<d", im.read(at, 8))[0] == value, f"constant {at:#x}")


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


def verify_literals(im, refs, literals):
    """The constants and format templates the body names have the #115 bytes."""
    seen = 0
    for (want, _, dest, _), r in zip(EDGES, refs, strict=True):
        if want in (".Lanon", ".LCPI"):
            data = bytes.fromhex(literals[str(r["offset"])])
            require(data and im.read(dest, len(data)) == data, f"literal {dest:#x}")
            seen += 1
    require(seen == len(literals) == 5, "literal count")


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
        bad = bytes([bytes.fromhex(value)[0] ^ 1]) + bytes.fromhex(value)[1:]
        require(rejected(verify_literals, nat.im, refs, literals | {key: bad.hex()}), "accepted literal change")
        count += 1
    return count + 1


def load():
    data = json.loads((HERE / "records.json").read_text())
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
    body, refs, literals, uw = one = factory(first)
    require(one == factory(second), "two builds differ")
    control = {}
    for name, blobs in zip(CONTROLS, others, strict=True):
        other = factory(blobs)
        same_body = not rejected(verify_body, nat.body, other[0], other[1])
        require(not same_body or rejected(verify_literals, nat.im, other[1], other[2]), f"control matched: {name}")
        control[name] = len(other[0])
    result = verify_body(nat.body, body, refs)
    verify_literals(nat.im, refs, literals)
    for r, (_, _, dest, _) in zip(refs, EDGES):
        r["width"], r["destination"] = 4, dest
    record = dict(role=ROLE, start=START, end=START + SIZE, source_offset=0, source_size=SIZE,
                  source_body_sha256=sha(body), target_body_sha256=sha(nat.body), relocations=refs, literals=literals,
                  comparison=result, unwind=unwind_record(nat.im.blob, nat.elf, nat.frames[START], uw))
    data = dict(target_sha256=SHA256, build=BUILD, source_control_sizes=control, records=[record],
                source_sha256={p.name: sha(p.read_bytes()) for p in sorted((HERE / "source").iterdir())})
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
    verify_literals(nat.im, refs, literals)
    print(f"{START:#x} {ROLE}: {SIZE}/{SIZE} bytes, raw equal {c['raw_equal_bytes']}, {len(refs)} bound relocations, "
          f"{len(literals)} equal literals, 0 other differences")
    if args.self_test:
        print(f"self-test: {self_test(nat, body, refs, literals)} corruption controls rejected")
    print("PASS node #115", SHA256)


if __name__ == "__main__":
    main()

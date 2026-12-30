"""RE-006 #3911. Slow ABCI engine constructor, 0x5649680, as a whole #115 FDE.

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
START, SIZE = 0x5649680, 1899
ROLE = "Slow ABCI engine: constructor with its profiled state lock and worker pool"
PC32, PLT32, GOTPCREL = 2, 4, 9
CALL_GOT, LOAD_RAX, LOAD_R15, CALL = b"\xff\x15", b"\x48\x8b\x05", b"\x4c\x8b\x3d", b"\xe8"
LEA_RDX, LEA_RSI, LEA_RDI, MOVSD = b"\x48\x8d\x15", b"\x48\x8d\x35", b"\x48\x8d\x3d", b"\xf2\x0f\x10\x05"
RESUME, LOCK_SITE, UNWRAP_SITE = 0x63f0a50, 0x64ab898, 0x64a3eb8


def _strict_object_pairs_213_2104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def got(symbol, slot, opcode=CALL_GOT):
    return (symbol, GOTPCREL, slot, opcode)


def call(symbol, dest):
    return (symbol, PLT32, dest, CALL)


MEMCPY, MALLOC = got("memcpy", 0x64df508), got("_rjem_malloc", 0x64df480)
FAILED, FLAG = got("7raw_vec12handle_error", 0x64df498), got("SAMPLE", 0x64e5bf8, LOAD_RAX)
PROFILE, UNWRAP = got("Profile3new", 0x64e5c00), got("13unwrap_failed", 0x64df830)
INSERT, COLLECT = "BTreeMap$LT$K$C$V$C$A$GT$6insert", "L1Map$LT$K$C$V$GT$$u20$as$u20$core..iter..traits..collect"
SUBTREE, ROWS = "5clone13clone_subtree", "VecDeque$LT$T$C$A$GT$$u20$as$u20$core..clone..Clone"
TREE_DROP, NONE_SITE = "BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop", ("anon", PC32, UNWRAP_SITE, LEA_RDI)
STATE_DROP = call("drop_in_place$LT$lk..State", 0x56419c0)
WARN_DROP, SAMPLE_DROP = call("net..Warn$GT$$GT$$GT$", 0x5624390), call("net..Sample$GT$$GT$$GT$", 0x5643d10)
CLEANUP = got("16panic_in_cleanup", 0x64df4c0)
# (symbol part, relocation kind, #115 destination, opcode bytes before the field)
EDGES = [
    (".Lanon", PC32, 0x92a814, LEA_RDX), got("4Pool3new", 0x64e1210), MEMCPY,
    (".Lanon", PC32, 0x92a82b, LEA_RSI), (".LCPI", PC32, 0x459038, MOVSD), call(INSERT, 0x51d4530), call(COLLECT, 0x4d56560),
    (".Lanon", PC32, 0x92a82b, LEA_RSI), (".LCPI", PC32, 0x458f50, MOVSD), call(INSERT, 0x51d4df0), call(COLLECT, 0x4d54eb0),
    MEMCPY, FAILED, MALLOC, MEMCPY, FLAG, MALLOC, MEMCPY, FLAG,
    ("anon", PC32, LOCK_SITE, LEA_RDX), got("6LockId3new", 0x64e1078),
    call(SUBTREE, 0x521cde0), call(SUBTREE, 0x521f010), call(ROWS, 0x5841410), call(ROWS, 0x5852ff0),
    PROFILE, PROFILE, got("memcpy", 0x64df508, LOAD_R15), NONE_SITE, UNWRAP, NONE_SITE, UNWRAP, FAILED,
    call("drop_in_place$LT$net..Profile", 0x5620af0), call(TREE_DROP, 0x52421a0), WARN_DROP, call(TREE_DROP, 0x52421a0),
    STATE_DROP, STATE_DROP, WARN_DROP, got("LockId$u20$as$u20$core..ops..drop..Drop", 0x64e1088),
    got("_rjem_sdallocx", 0x64df4a0), STATE_DROP, call("drop_in_place$LT$base..Pool", 0x56385a0),
    call("_Unwind_Resume", RESUME), SAMPLE_DROP, WARN_DROP, CLEANUP, CLEANUP,
]
RELATIVE = {0x64e1078: 0x154c700, 0x64e1088: 0x15516f0, 0x64df480: 0x6355830, 0x64df4a0: 0x635de30,
            0x64df498: 0x141e264, 0x64df4c0: 0x1680cab}
CONSTANTS = {0x459038: 0.05, 0x458f50: 0.35}
STRINGS = {0x92a814: b"SlowAbciThreadPool::new", 0x92a82b: b"compute_write/spawn_slow_abci_driver_apply_block"}
ORDERED = "load(Ordering::Acquire)"
CONTROLS = {
    "relaxed flag load": [("net.rs", ORDERED, "load(Ordering::Relaxed)")],
    "swapped limits": [("lk.rs", "WARN: f64 = 0.05", "WARN: f64 = 0.35"), ("lk.rs", "SAMPLED: f64 = 0.35", "SAMPLED: f64 = 0.05")],
    "one spare function": [("lk.rs", "spare!(part1,", "#[cfg(any())]\nspare!(part1,")],
}
# The bytes cannot tell these two orderings apart; the check requires an equal body.
SAME = [("net.rs", ORDERED, "load(Ordering::SeqCst)")]
RUSTC = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes", "-L", "out", "--out-dir", "out"]
LIB = RUSTC + ["--crate-type=rlib", "-Clinker-plugin-lto"]
BUILD = [
    LIB + ["-Ccodegen-units=16", "base.rs"],
    LIB + ["-Ccodegen-units=16", "--extern", "base=out/libbase.rlib", "net.rs"],
    LIB + ["-Ccodegen-units=5", "--extern", "base=out/libbase.rlib", "--extern", "net=out/libnet.rlib", "lk.rs"],
    RUSTC + ["-Clto=thin", "-Csave-temps", "-Clinker=true", "--extern", "lk=out/liblk.rlib", "main.rs"],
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
        return [p.read_bytes() for p in sorted((src / "out").glob("main.lk.*.o"))]


def definition(blobs, name):
    """The one object of the crate that defines a promoted constant."""
    found = []
    for blob in blobs:
        elf = ELFFile(io.BytesIO(blob))
        for sym in elf.get_section_by_name(".symtab").get_symbol_by_name(name) or []:
            if isinstance(sym["st_shndx"], int):
                found.append((elf, sym))
    require(len(found) == 1, "one definition")
    return found[0]


def constructor(blobs):
    """The one compiled constructor: body, relocations, literals, unwind record."""
    hits = []
    for blob in blobs:
        elf = ELFFile(io.BytesIO(blob))
        table = elf.get_section_by_name(".symtab")
        for sym in table.iter_symbols():
            if (sym["st_info"]["type"] != "STT_FUNC" or not isinstance(sym["st_shndx"], int)
                    or "10SlowEngine3new" not in sym.name):
                continue
            sec = elf.get_section(sym["st_shndx"])
            body = sec.data()
            require(sym["st_value"] == 0 and sym["st_size"] == len(body), "whole function section")
            refs, literals = [], {}
            for r in elf.get_section_by_name(".rela" + sec.name).iter_relocations():
                dest = table.get_symbol(r["r_info_sym"])
                name = dest.name or elf.get_section(dest["st_shndx"]).name
                refs.append(dict(offset=r["r_offset"], kind=r["r_info_type"], addend=r["r_addend"], symbol=stable(name)))
                if r["r_info_type"] == PC32:
                    owner = elf
                    if dest["st_shndx"] == "SHN_UNDEF":
                        owner, dest = definition(blobs, name)
                    data = owner.get_section(dest["st_shndx"]).data()[dest["st_value"]:]
                    size = 8 if ".LCPI" in name else dest["st_size"] or len(data)
                    # Of a caller location (pointer, length, line, column) only line and column are values.
                    literals[str(r["r_offset"])] = data[16 if name.startswith("anon.") else 0:size].hex()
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
        for _, kind, dest, _ in EDGES:
            if kind == PLT32 and dest != RESUME:
                require(dest in self.frames, f"{dest:#x} is no FDE start")
            if kind == GOTPCREL and dest not in (0x64df508, 0x64e5bf8):
                require(self.relative[dest] in self.frames, f"slot {dest:#x}")
        for slot, dest in RELATIVE.items():
            require(self.relative[slot] == dest, f"slot {slot:#x}")
        require(im.imports[0x64df508] == "memcpy", "memcpy slot")
        stub = im.read(RESUME, 16)
        slot = displacement(RESUME, stub, stub.index(b"\xff\x25") + 2)
        require(im.imports.get(slot) == "_Unwind_Resume", "resume stub")
        for at, value in CONSTANTS.items():
            require(struct.unpack("<d", im.read(at, 8))[0] == value, f"constant {at:#x}")
        for at, value in STRINGS.items():
            require(im.read(at, len(value)) == value, f"string {at:#x}")
        require(im.location(LOCK_SITE, self.relative) == ("net_utils/src/rw_lock.rs", 110, 14), "lock id call site")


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
    """Constants, strings and the line and column of the two unwrap sites have the #115 values.

    The lock-id call site is this packet's own source position and is not compared.
    """
    seen = 0
    for (want, kind, dest, _), r in zip(EDGES, refs, strict=True):
        if kind != PC32 or dest == LOCK_SITE:
            continue
        data = bytes.fromhex(literals[str(r["offset"])])
        at = dest + 16 if dest == UNWRAP_SITE else dest
        size = 8 if dest not in STRINGS else len(STRINGS[dest])
        require(len(data) == size and im.read(at, size) == data, f"literal {dest:#x}")
        seen += 1
    require(seen == 7, "literal count")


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
    site = str(next(r["offset"] for e, r in zip(EDGES, refs) if e[2] == LOCK_SITE))
    for key, value in literals.items():
        if key == site:
            continue
        bad = bytes([bytes.fromhex(value)[0] ^ 1]) + bytes.fromhex(value)[1:]
        require(rejected(verify_literals, nat.im, refs, literals | {key: bad.hex()}), "accepted literal change")
        count += 1
    return count + 1


def load():
    data = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_213_2104)
    body = bytes.fromhex((HERE / "rebuilt.hex").read_text())
    rec, = data["records"]
    require(data["target_sha256"] == SHA256 and sha(body) == rec["source_body_sha256"], "stored body")
    return body, rec["relocations"], rec["literals"]


def unwind_record(*args):
    """Checked unwind data. The offset to the shared CIE depends on function order in the object, so it is blanked."""
    row = unwind["check_unwind"](*args)
    return row | {"fde_hex": row["fde_hex"][:8] + "0" * 8 + row["fde_hex"][16:]}


def rebuild(nat, write):
    with ThreadPoolExecutor(3) as pool:
        first, second, same, *others = pool.map(build, [(), (), SAME, *CONTROLS.values()])
    body, refs, literals, uw = one = constructor(first)
    require(one == constructor(second), "two builds differ")
    require(constructor(same)[0] == body, "sequentially consistent load gives another body")
    control = {}
    for name, blobs in zip(CONTROLS, others, strict=True):
        other = constructor(blobs)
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
          f"{len(literals) - 1} equal literals, 0 other differences")
    if args.self_test:
        print(f"self-test: {self_test(nat, body, refs, literals)} corruption controls rejected")
    print("PASS node #115", SHA256)


if __name__ == "__main__":
    main()

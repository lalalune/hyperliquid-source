"""RE-006 #3911. Latency observer record, 0x1547530, as a whole #115 FDE.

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
START, SIZE = 0x1547530, 5747
ROLE = "Latency observer: record one value and report"
PC32, PLT32, GOTPCREL = 2, 4, 9
RESUME, FLUSH_SLOT, LAST_TIME = 0x63f0a50, 0x64e0f88, 0x4679d0
# (symbol part, relocation kind, #115 destination, addend, instruction bytes before the field)
EDGES = [
    ("6offset3utc3Utc3now", 9, 0x64e0990, -4, "ff15"),
    (".LCPI", 2, 0x451210, -4, "660f6205"),
    (".LCPI", 2, 0x450170, -4, "660f5c05"),
    (".LCPI", 2, 0x459090, -4, "f20f100d"),
    ("_deque21VecDeque$LT$T$C$A$GT$4grow", 9, 0x64e0ea0, -4, "ff15"),
    (".LCPI", 2, 0x459090, -4, "f20f1005"),
    ("_vec19RawVec$LT$T$C$A$GT$8grow_one", 9, 0x64e0080, -4, "ff15"),
    ("21duration_from_seconds", 9, 0x64e0f70, -4, "ff15"),
    ("9NaiveTime22overflowing_add_signed", 9, 0x64e0f78, -4, "ff15"),
    ("5naive4date9NaiveDate8add_days", 9, 0x64e0aa0, -4, "ff15"),
    ("anon", 2, 0x4679d0, -4, "4c8d35"),
    ("anon", 2, 0x4679d0, 4, "488d05"),
    ("anon", 2, 0x4679d0, 0, "488d0d"),
    (".LCPI", 2, 0x458fa0, -4, "660f2e15"),
    (".LCPI", 2, 0x451210, -4, "660f620d"),
    (".LCPI", 2, 0x450170, -4, "660f5c0d"),
    (".LCPI", 2, 0x458fa0, -4, "f20f100d"),
    ("_rjem_sdallocx", 9, 0x64df4a0, -4, "ff15"),
    ("11daily_liner10DailyLiner8rotation", 9, 0x64e0f80, -4, "ff15"),
    ("_rjem_sdallocx", 9, 0x64df4a0, -4, "ff15"),
    ("13record_writer12RecordWriter4open", 9, 0x64e0020, -4, "ff15"),
    ("base..record_writer..RecordWriter", 4, 0x154f2a0, -4, "e8"),
    ("5frame5frame", 4, 0x14c34f0, -4, "e8"),
    ("11daily_liner11EXTRA_FLUSH", 9, 0x64e0f88, -4, "488b05"),
    ("3record_writer12RecordWriter5flush", 9, 0x64e0038, -4, "ff15"),
    ("_rjem_sdallocx", 9, 0x64df4a0, -4, "ff15"),
    ("iveDateTime21signed_duration_since", 9, 0x64e0fc0, -4, "ff15"),
    (".LCPI", 2, 0x458d50, -4, "f20f5e0d"),
    (".LCPI", 2, 0x459010, -4, "660f2e0d"),
    (".LCPI", 2, 0x459ba0, -4, "f20f100d"),
    (".LCPI", 2, 0x458fa0, -4, "660f2e0d"),
    (".LCPI", 2, 0x451210, -4, "660f6205"),
    (".LCPI", 2, 0x450170, -4, "660f5c05"),
    ("rNested$LT$T$C$I$GT$$GT$9from_iter", 4, 0x1540d80, -4, "e8"),
    (".LCPI", 2, 0x459458, -4, "f20f1005"),
    (".LCPI", 2, 0x459458, -4, "f20f1005"),
    (".LCPI", 2, 0x459ba0, -4, "f20f100d"),
    (".LCPI", 2, 0x459458, -4, "f20f1005"),
    ("iveDateTime21signed_duration_since", 9, 0x64e0fc0, -4, "ff15"),
    (".LCPI", 2, 0x458d50, -4, "f20f5e0d"),
    (".LCPI", 2, 0x459010, -4, "660f2e0d"),
    (".LCPI", 2, 0x458fa0, -4, "660f2e15"),
    (".LCPI", 2, 0x459ba0, -4, "f20f100d"),
    (".LCPI", 2, 0x459ba0, -4, "f20f100d"),
    (".LCPI", 2, 0x459458, -4, "f20f1005"),
    (".LCPI", 2, 0x459458, -4, "f20f1005"),
    (".LCPI", 2, 0x459458, -4, "f20f100d"),
    (".LCPI", 2, 0x459458, -4, "f20f100d"),
    (".LCPI", 2, 0x458fa0, -4, "660f2e0d"),
    (".LCPI", 2, 0x458fa0, -4, "f20f1015"),
    ("_rjem_sdallocx", 9, 0x64df4a0, -4, "ff15"),
    (".LCPI", 2, 0x459568, -4, "f20f1005"),
    ("8deadline", 9, 0x64e1018, -4, "ff15"),
    ("_rjem_sdallocx", 9, 0x64df4a0, -4, "ff15"),
    ("11daily_liner10DailyLiner8rotation", 9, 0x64e0f80, -4, "ff15"),
    ("13record_writer12RecordWriter4open", 9, 0x64e0020, -4, "ff15"),
    ("base..record_writer..RecordWriter", 4, 0x154f2a0, -4, "e8"),
    ("5frame5frame", 4, 0x14c3370, -4, "e8"),
    ("11daily_liner11EXTRA_FLUSH", 9, 0x64e0f88, -4, "488b05"),
    ("3record_writer12RecordWriter5flush", 9, 0x64e0038, -4, "ff15"),
    ("allsort25insertion_sort_shift_left", 4, 0x14c71f0, -4, "e8"),
    ("allsort25insertion_sort_shift_left", 4, 0x14c71f0, -4, "e8"),
    ("5slice4sort6stable14driftsort_main", 9, 0x64e0e88, -4, "ff15"),
    ("5slice4sort6stable14driftsort_main", 9, 0x64e0e50, -4, "ff15"),
    ("_Unwind_Resume", 4, 0x63f0a50, -4, "e8"),
    ("_rjem_sdallocx", 9, 0x64df4a0, -4, "ff15"),
    ("_Unwind_Resume", 4, 0x63f0a50, -4, "e8"),
]
# GOT slot -> function (the flush flag is data)
RELATIVE = {
    0x64df4a0: 0x635de30, 0x64e0020: 0x14c3b30, 0x64e0038: 0x14c3c90, 0x64e0080: 0x14ca9a0,
    0x64e0990: 0x1629690, 0x64e0aa0: 0x16290d0, 0x64e0e50: 0x152d270, 0x64e0e88: 0x152dc10,
    0x64e0ea0: 0x152e190, 0x64e0f70: 0x15ed960, 0x64e0f78: 0x162a9a0, 0x64e0f80: 0x1546570,
    0x64e0f88: 0x64ffe50, 0x64e0fc0: 0x162a290, 0x64e1018: 0x1570f30,
}
# Literal -> value; 0x4679d0 is NaiveDateTime::MAX (date, seconds, nanoseconds)
CONSTANTS = {
    0x450170: struct.pack("<2d", 2.0**52, 2.0**84), 0x451210: struct.pack("<4I", 0x43300000, 0x45300000, 0, 0),
    0x458d50: struct.pack("<d", 1e9), 0x458fa0: struct.pack("<d", -1e-15), 0x459010: struct.pack("<d", float("inf")),
    0x459090: struct.pack("<d", 2.0**64), 0x459458: struct.pack("<d", -0.0), 0x459568: struct.pack("<d", 600.0),
    0x459ba0: struct.pack("<d", 1e-15), LAST_TIME: struct.pack("<i2I", (262142 << 13) | (365 << 4) | 14, 86399, 999_999_999),
}
LIB, SMALL_SORT = "base/observer.rs", "insertion_sort_shift_left"
BAD = "    let bad = !sum.is_finite();\n    if bad { compiler_fence(Ordering::SeqCst); return None; }"
SMALL = "if seconds < 1e-15 { compiler_fence(Ordering::SeqCst); return None; }"
# One edit per control: each construct that only steers the compiler is needed.
CONTROLS = {
    "no fence, sum not finite": [(LIB, BAD, "    let bad = !sum.is_finite();\n    if bad { return None; }")],
    "no fence, small divisor": [(LIB, SMALL, "if seconds < 1e-15 { return None; }")],
    "finite test not bound first": [(LIB, BAD, "    if !sum.is_finite() { compiler_fence(Ordering::SeqCst); return None; }")],
    "plain window length": [(LIB, "if window_len(self) <", "if self.window.samples.len() <")],
    "window totals in line": [(LIB, "crate::window::tally(self, count, product);", "self.window.totals.add(count, product);")],
    "no cold mark, percentile": [(LIB, "{ cold_path(); usize::MAX }", "{ usize::MAX }")],
    "no cold mark, empty window": [(LIB, " else { cold_path(); }", "")],
    "percentile takes a slice": [(LIB, "fn percentile(sorted: &Vec<f64>", "fn percentile(sorted: &[f64]")],
}
TRIPLE = "x86_64-unknown-linux-gnu"
BUILD = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--target", TRIPLE]
FLAGS = "-Csave-temps -Clinker=true"


def _strict_object_pairs_224_0234(pairs):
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
        env = dict(os.environ, CARGO_HOME=str(home), CARGO_TARGET_DIR=str(out), RUSTFLAGS=FLAGS, CARGO_BUILD_JOBS="3")
        subprocess.run(BUILD, cwd=src, env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return [p.read_bytes() for p in sorted((out / TRIPLE / "release/deps").glob("probe-*.rcgu.o"))]


def literal(units, owner, symbol, size):
    """The bytes of a promoted constant, defined in the function's object or in one other."""
    for elf in [owner, *units]:
        for sym in elf.get_section_by_name(".symtab").get_symbol_by_name(symbol) or []:
            if isinstance(sym["st_shndx"], int):
                return elf.get_section(sym["st_shndx"]).data()[sym["st_value"]:][:size].hex()
    raise ValueError(f"no definition of {symbol}")


def function(blobs):
    """The one compiled record function: body, relocations, literals, unwind record."""
    units, hits = [ELFFile(io.BytesIO(blob)) for blob in blobs], []
    for elf in units:
        table = elf.get_section_by_name(".symtab")
        for sym in table.iter_symbols():
            if (sym["st_info"]["type"] != "STT_FUNC" or not isinstance(sym["st_shndx"], int)
                    or "8observer8Observer6record" not in sym.name):
                continue
            sec = elf.get_section(sym["st_shndx"])
            body = sec.data()
            require(sym["st_value"] == 0 and sym["st_size"] == len(body), "whole function section")
            refs, literals, names = [], {}, {}
            for r in elf.get_section_by_name(".rela" + sec.name).iter_relocations():
                dest = table.get_symbol(r["r_info_sym"])
                name = dest.name or elf.get_section(dest["st_shndx"]).name
                # Distinct symbols keep distinct numbers after their hashes are removed.
                refs.append(dict(offset=r["r_offset"], kind=r["r_info_type"], addend=r["r_addend"], symbol=stable(name),
                                 number=names.setdefault(name, len(names))))
                if r["r_info_type"] == PC32:
                    literals[str(r["r_offset"])] = literal(units, elf, name, 16)
            hits.append((body, refs, literals, unwind["object_unwind"](elf, sym)))
    require(len(hits) == 1, f"one record function, found {len(hits)}")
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
        for _, kind, dest, _, _ in EDGES:
            require(kind != PLT32 or dest == RESUME or dest in self.frames, f"{dest:#x} is no FDE start")
            require(kind != GOTPCREL or dest in RELATIVE, f"slot {dest:#x}")
        for slot, dest in RELATIVE.items():
            require(self.relative[slot] == dest and (dest in self.frames) == (slot != FLUSH_SLOT), f"slot {slot:#x}")
        stub = im.read(RESUME, 16)
        slot = displacement(RESUME, stub, stub.index(b"\xff\x25") + 2)
        require(im.imports.get(slot) == "_Unwind_Resume", "resume stub")


def verify_body(native, body, refs):
    """Raises unless body equals the native FDE with every operand bound."""
    require(len(body) == len(native) == SIZE, "extent")
    linked, bound = bytearray(body), {}
    for (want, kind, dest, addend, before), r in zip(EDGES, refs, strict=True):
        off, opcode = r["offset"], bytes.fromhex(before)
        require(want in r["symbol"] and r["kind"] == kind and r["addend"] == addend, "relocation record")
        require(body[off:off + 4] == bytes(4) and body[off - len(opcode):off] == opcode, "operand form")
        require(bound.setdefault(r["number"], dest) == dest, "one destination per symbol")
        linked[off:off + 4] = (dest + addend - START - off).to_bytes(4, "little", signed=True)
    # The two sort calls have a small-sort copy each in our object; #115 calls one function for both.
    require(len(set(bound.values())) == len(bound) - 1 and len(sorts := [r["number"] for r in refs if SMALL_SORT in r["symbol"]]) == 2
            and {bound[n] for n in sorts} == {0x14c71f0}, "one symbol per destination")
    result = compare(body, native, refs)
    require(result["relocation_qualified"] and bytes(linked) == native, "bytes outside relocations")
    return result


def verify_literals(im, refs, literals):
    """Every constant the function reads has the #115 value."""
    seen = 0
    for (_, kind, dest, _, _), r in zip(EDGES, refs, strict=True):
        if kind == PC32:
            value = CONSTANTS[dest]
            ours = bytes.fromhex(literals[str(r["offset"])])[:len(value)]
            require(ours == value == im.read(dest, len(value)), f"literal {dest:#x}")
            seen += 1
    require(seen == len(literals), "literal count")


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
    data = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_224_0234)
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
    body, refs, literals, uw = one = function(first)
    require(one == function(second), "two builds differ")
    control = {}
    for name, blobs in zip(CONTROLS, others, strict=True):
        other = function(blobs)
        require(rejected(verify_body, nat.body, other[0], other[1]), f"control matched: {name}")
        control[name] = len(other[0])
    result = verify_body(nat.body, body, refs)
    verify_literals(nat.im, refs, literals)
    for r, (_, _, dest, _, _) in zip(refs, EDGES):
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
    verify_literals(nat.im, refs, literals)
    print(f"{START:#x} {ROLE}: {SIZE}/{SIZE} bytes, raw equal {c['raw_equal_bytes']}, {len(refs)} bound relocations, "
          f"{len(literals)} checked literals, 0 other differences")
    if args.self_test:
        print(f"self-test: {self_test(nat, body, refs, literals)} corruption controls rejected")
    print("PASS node #115", SHA256)


if __name__ == "__main__":
    main()

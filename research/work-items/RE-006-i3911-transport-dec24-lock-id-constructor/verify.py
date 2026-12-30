"""RE-006 #3911. Named lock id constructor, 0x154c700, as a whole #115 FDE.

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
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / "RE-012-node115-pool-constructor"))
from proof import SHA256, compare, displacement, eh_frame_records, image, require, sections, sha, stable

unwind = runpy.run_path(str(HERE.parent / "RE-001-node115-residual-collection-drops/check.py"))
START, SIZE = 0x154c700, 1547
ROLE = "Named lock id constructor"
PC32, PLT32, GOTPCREL = 2, 4, 9
CALL_GOT, CALL, LEA_RDI, LEA_RDX = b"\xff\x15", b"\xe8", b"\x48\x8d\x3d", b"\x48\x8d\x15"
CMPXCHG_RCX, CMPXCHG_RBX = b"\xf0\x48\x0f\xb1\x0d", b"\xf0\x48\x0f\xb1\x1d"
NEXT, NAMES, VTABLE, LOCATION, RESUME = 0x64ffe58, 0x64f0130, 0x63fdb88, 0x63fdad0, 0x63f0a50
TABLE, ONCE = NAMES + 8, NAMES + 40  # inside NAMES: lock word, hash table, items, Once state
FREE = ("_rjem_sdallocx", GOTPCREL, 0x64df4a0, CALL_GOT)
UNLOCK = ("unlock_exclusive_slow", GOTPCREL, 0x64e1000, CALL_GOT)
UNWIND = ("_Unwind_Resume", PLT32, RESUME, CALL)
name = lambda at, opcode, tail=0: ("registry5NAMES", PC32, at, opcode, tail)
# (symbol part, relocation kind, #115 address, opcode bytes before the field, immediate bytes after it)
EDGES = [row if len(row) == 5 else (*row, 0) for row in [
    ("registry4NEXT", PC32, NEXT, b"\xf0\x48\x0f\xc1\x05"),
    name(ONCE, b"\x8b\x05"), name(NAMES, CMPXCHG_RCX), name(TABLE + 16, b"\x48\x83\x3d", 1),
    name(TABLE, b"\x4c\x8b\x35"), name(TABLE + 8, b"\x48\x8b\x3d"),
    ("bcmp", GOTPCREL, 0x64df9f8, b"\x48\x8b\x1d"), FREE,
    name(TABLE + 16, b"\x48\x29\x05"), name(TABLE, b"\x48\x8b\x0d"), name(TABLE + 24, b"\x48\xff\x05"),
    name(TABLE, b"\x48\x8b\x05"), name(NAMES, CMPXCHG_RCX), name(NAMES, b"\x48\x8d\x05"), name(ONCE, LEA_RDI),
    ("anon", PC32, VTABLE, b"\x48\x8d\x0d"), ("anon", PC32, LOCATION, b"\x4c\x8d\x05"),
    ("futexNtB5_4Once4call", GOTPCREL, 0x64df9f0, CALL_GOT), name(NAMES, LEA_RDI),
    ("19lock_exclusive_slow", GOTPCREL, 0x64e0ff0, CALL_GOT), name(TABLE, LEA_RDI), name(ONCE, LEA_RDX),
    ("14reserve_rehash", GOTPCREL, 0x64e1080, CALL_GOT), name(NAMES, LEA_RDI), UNLOCK, FREE,
    name(NAMES, CMPXCHG_RBX), name(NAMES, LEA_RDI), UNLOCK,
    ("registry..LockId$u20$as$u20$core..ops..drop..Drop", GOTPCREL, 0x64e1088, CALL_GOT), UNWIND, FREE, UNWIND,
    ("panicking16panic_in_cleanup", GOTPCREL, 0x64df4c0, CALL_GOT),
]]
RELATIVE = {0x64df4a0: 0x635de30, 0x64e1000: 0x5bb35f0, 0x64df9f0: 0x5c87d50, 0x64e0ff0: 0x5bb2440,
            0x64e1080: 0x1559e80, 0x64e1088: 0x15516f0, 0x64df4c0: 0x1680cab}
LIB = "registry/lib.rs"
# One edit per control: a named guard, the name inserted by a &self method, and a layout with one codegen unit.
CONTROLS = {
    "named guard": [(LIB, "NAMES.write().insert(id.key, name);",
                     "{ let mut names = NAMES.write(); names.insert(id.key, name); }")],
    "key copied first": [(LIB, "NAMES.write().insert(id.key, name);",
                          "let key = id.key;\n        NAMES.write().insert(key, name);")],
    "one codegen unit": [("Cargo.toml", "codegen-units = 3", "codegen-units = 1")],
}
TRIPLE = "x86_64-unknown-linux-gnu"
BUILD = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--target", TRIPLE]
FLAGS = "-Csave-temps -Clinker=true"


def _strict_object_pairs_211_2004(pairs):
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
        return [p.read_bytes() for p in sorted((out / TRIPLE / "release/deps").glob("probe*.registry*.rcgu.o"))]


def constructor(blobs):
    """The one compiled constructor: body, relocations, literals, unwind record."""
    hits = []
    for blob in blobs:
        elf = ELFFile(io.BytesIO(blob))
        table = elf.get_section_by_name(".symtab")
        for sym in table.iter_symbols():
            if (sym["st_info"]["type"] != "STT_FUNC" or not isinstance(sym["st_shndx"], int)
                    or "registry6LockId3new" not in sym.name):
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
                    # Offset 8 on: size and align of the callback, or path length, line and column.
                    data = elf.get_section(dest["st_shndx"]).data()[dest["st_value"]:]
                    literals[str(r["r_offset"])] = data[8:24].hex()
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
        for slot, dest in RELATIVE.items():
            require(self.relative[slot] == dest and dest in self.frames, f"slot {slot:#x}")
        require(im.imports[0x64df9f8] in ("bcmp", "memcmp"), "bcmp slot")
        stub = im.read(RESUME, 16)
        slot = displacement(RESUME, stub, stub.index(b"\xff\x25") + 2)
        require(im.imports.get(slot) == "_Unwind_Resume", "resume stub")
        # The initialised table: its constructor, and the Once callback that runs it.
        require(self.relative[NAMES] == 0x154d220, "table constructor")
        for off in (24, 32):
            require(self.relative[VTABLE + off] in self.frames, "Once callback")


def verify_body(native, body, refs):
    """Raises unless body equals the native FDE with every operand bound."""
    require(len(body) == len(native) == SIZE, "extent")
    linked = bytearray(body)
    for (want, kind, dest, opcode, tail), r in zip(EDGES, refs, strict=True):
        off, inner = r["offset"], dest - NAMES if want == "registry5NAMES" else 0
        require(want in r["symbol"] and r["kind"] == kind and r["addend"] == inner - tail - 4, "relocation record")
        require(body[off:off + 4] == bytes(4) and body[off - len(opcode):off] == opcode, "operand form")
        linked[off:off + 4] = (dest - tail - 4 - START - off).to_bytes(4, "little", signed=True)
    result = compare(body, native, refs)
    require(result["relocation_qualified"] and bytes(linked) == native, "bytes outside relocations")
    return result


def verify_literals(im, literals):
    """Size and align of the Once callback; path length, line and column of the lazy-lock location."""
    for at, value in zip((VTABLE, LOCATION), literals.values(), strict=True):
        require(len(value) == 32 and bytes.fromhex(value) == im.read(at + 8, 16), f"literal {at:#x}")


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
    data = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_211_2004)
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
    verify_literals(nat.im, literals)
    print(f"{START:#x} {ROLE}: {SIZE}/{SIZE} bytes, raw equal {c['raw_equal_bytes']}, {len(refs)} bound relocations, "
          f"{len(literals)} checked literals, 0 other differences")
    if args.self_test:
        print(f"self-test: {self_test(nat, body, refs, literals)} corruption controls rejected")
    print("PASS node #115", SHA256)


if __name__ == "__main__":
    main()

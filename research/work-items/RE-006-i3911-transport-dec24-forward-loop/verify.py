"""RE-006 #3911. Body of the "in_msg forwarder" thread, 0x5a35480, as a whole #115 FDE.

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
import re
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
START, SIZE = 0x5A35480, 2760
ROLE = "In-message forwarder: blocking receive, replay copy, forward"
PC32, PLT32, GOTPCREL, GOTTPOFF, TPOFF32 = 2, 4, 9, 22, 23
RESUME, VTABLE, LAUNCH_LEA = 0x63F0A50, 0x64B8DF8, 0x5A79276
CONTEXT, PARKER = -0x1130, -0x418  # thread-local offsets from the thread pointer
DESTROY = (0x5CDF410, 0x4E39140, 0x5CDF410, 0x5CDF410)  # #115 has several copies of the thread-local destructor
# Function symbol part -> direct callee
CALLS = {
    "4list11Rx$LT$T$GT$3pop": 0x5818E00, "5defer5Defer5defer": 0x5CFC310, "4park11wake_by_ref": 0x5CFD600,
    "4park10drop_waker": 0x5CFD5E0, "16get_or_init_slow": 0x5CDF300, "drop_in_place$LT$messages..Task$GT$": 0x5A4C620,
    "drop_in_place$LT$caller..start..": 0x5A5BA50, "_Unwind_Resume": RESUME,
}
PUSHES = (0x581B0C0, 0x581B6B0)  # the two item types share one stable symbol, in this order
# Function symbol part -> GOT slot, function in the slot
SLOTS = {
    "10linux_like8register": 0x64E0510, "15register_by_ref": 0x64E0518, "19wait_until_internal": 0x64E73B8,
    "8RawMutex9lock_slow": 0x64E01F8, "8RawMutex11unlock_slow": 0x64E0F38, "Arc$LT$T$C$A$GT$9drop_slow": 0x64E4CB8,
    "6result13unwrap_failed": 0x64DF6A0, "7process5abort": 0x64E02E8, "7Display3fmt": 0x64DF6C8, "9panic_fmt": 0x64DF6B8,
    "6option13expect_failed": 0x64DF770, "30panic_already_mutably_borrowed": 0x64E1090,
    "28panic_const_async_fn_resumed": 0x64E1368, "RestoreOnPending$u20$as": 0x64E0528, "16panic_in_cleanup": 0x64DF4C0,
    "with_budget..ResetGuard$u20$as": 0x64E13B0,
}
# Offset of each data operand -> #115 address and what is there
UNWRAP = b"called `Result::unwrap()` on an `Err` value"
BLOCK = (b"Cannot block the current thread from within a runtime. This happens because a function attempted to block the "
         b"current thread while the thread is being used to drive asynchronous tasks.")
TOKIO = b"/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/src/"
CHANNEL = (b"net_utils/src/channel.rs", 117, 30)
DATA = {
    180: (0x64C6EF8, "waker"), 2322: (0x93A9F7, UNWRAP), 2329: (0x64B8378, "layout"), 2336: (0x64BB1D0, CHANNEL),
    2437: (0x438162, b'"inconsistent park state; actual = \xc0\0'), 2444: (0x64C6F48, (TOKIO + b"runtime/park.rs", 107, 28)),
    2467: (0x93BCC0, BLOCK), 2474: (0x64BB1D0, CHANNEL),
    2494: (0x64C6380, (TOKIO + b"runtime/scheduler/multi_thread/worker.rs", 922, 22)),
    2509: (0x64B9528, (TOKIO + b"sync/mpsc/unbounded.rs", 167, 47)), 2524: (0x94DC09, UNWRAP), 2531: (0x64C6E60, "layout"),
    2538: (0x64C6EE0, (TOKIO + b"runtime/park.rs", 258, 14)),
}
WAKER = (0x5CFDCE0, 0x5CFD8C0, 0x5CFD600, 0x5CFD5E0)  # clone, wake, wake_by_ref, drop
CALLER, LINKS = "caller/lib.rs", "links_up/lib.rs"
SENT = "    let sent = plain.end.send(Frame::Plain(item)).is_ok();"
# One edit per control: what the bytes need beyond the obvious loop.
CONTROLS = {
    "publish keeps the error in an if-let": [(LINKS, SENT, "    let sent = if let Err(err) = plain.end.send(Frame::Plain(item)) { drop(err); false } else { true };")],
    "links crate in one unit": [("Cargo.toml", "package.links_up]\ncodegen-units = 3", "package.links_up]\ncodegen-units = 1")],
    "links crate in two units": [("Cargo.toml", "package.links_up]\ncodegen-units = 3", "package.links_up]\ncodegen-units = 2")],
    "no oneshot users": [(CALLER, "    fill::shots::keep();\n", "")],
    "no queue users": [(CALLER, "    fill::queues::keep();\n", "")],
    "receive wrapper not inlined early": [(CALLER, "    #[inline]\n    fn next(", "    #[inline(never)]\n    fn next(")],
    "closure bound before boxing": [(CALLER, 'launch::launch("in_msg forwarder", Box::new(move || {', "let work = move || {"),
                                    (CALLER, "    }));\n    result", '    };\n    launch::launch("in_msg forwarder", Box::new(work));\n    result')],
}
TRIPLE = "x86_64-unknown-linux-gnu"
BUILD = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--target", TRIPLE]
FLAGS = "-Csave-temps -Clinker=true"


def _strict_object_pairs_225_0304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def build(edits=()):
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        # The tree is two levels below work/, so its relative vendored paths are made absolute.
        src = Path(tmp) / "source"
        shutil.copytree(HERE / "source", src)
        for path in src.rglob("Cargo.toml"):
            text = re.sub(r'"(?:\.\./){4}', f'"{ROOT}/', path.read_text())
            path.write_text(re.sub(r'"(?:\.\./){3}RE-', f'"{HERE.parent}/RE-', text))
        for name, old, new in edits:
            text = (src / name).read_text()
            require(text.count(old) == 1, "control edit")
            (src / name).write_text(text.replace(old, new))
        home, out = Path(tmp) / "cargo-home", Path(tmp) / "target"
        home.mkdir()
        env = dict(os.environ, CARGO_HOME=str(home), CARGO_TARGET_DIR=str(out), RUSTFLAGS=FLAGS, CARGO_BUILD_JOBS="3")
        subprocess.run(BUILD, cwd=src, env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return [p.read_bytes() for p in sorted((out / TRIPLE / "release/deps").glob("probe-*.rcgu.o"))]


def data_bytes(units, owner, sym):
    """Up to 256 bytes of a constant, from the function's object or the one that defines it, and its pointers."""
    for elf in [owner, *units]:
        table = elf.get_section_by_name(".symtab")
        for s in [sym] if elf is owner else table.get_symbol_by_name(sym.name) or []:
            if isinstance(s["st_shndx"], int):
                sec = elf.get_section(s["st_shndx"])
                size = s["st_size"] or sec["sh_size"] - s["st_value"]
                rela = elf.get_section_by_name(".rela" + sec.name)
                ptrs = [[r["r_offset"] - s["st_value"], stable(table.get_symbol(r["r_info_sym"]).name)]
                        for r in (rela.iter_relocations() if rela else ()) if 0 <= r["r_offset"] - s["st_value"] < size]
                return dict(bytes=sec.data()[s["st_value"]:][:min(size, 256)].hex(), pointers=[p for p in ptrs if p[1]])
    raise ValueError(f"no definition of {sym.name}")


def function(blobs):
    """The one compiled closure body: body, relocations, constants, unwind record."""
    units, hits = [ELFFile(io.BytesIO(blob)) for blob in blobs], []
    for elf in units:
        table = elf.get_section_by_name(".symtab")
        for sym in table.iter_symbols():
            if sym["st_info"]["type"] != "STT_FUNC" or not isinstance(sym["st_shndx"], int) or "FnOnce40call_once" not in sym.name:
                continue
            sec = elf.get_section(sym["st_shndx"])
            rela = elf.get_section_by_name(".rela" + sec.name)
            rows = [(r, table.get_symbol(r["r_info_sym"])) for r in (rela.iter_relocations() if rela else ())]
            names = [d.name or elf.get_section(d["st_shndx"]).name for _, d in rows]
            if not any("Rx$LT$T$GT$3pop" in n for n in names):
                continue  # another closure
            body = sec.data()
            require(sym["st_value"] == 0 and sym["st_size"] == len(body), "whole function section")
            refs, constants, number = [], {}, {}
            for (r, dest), name in zip(rows, names):
                kind = r["r_info_type"]
                text = re.sub(r"anon\.[0-9a-f]{32}\.(\d+)(\.llvm\.\d+)?", r"anon.\1", stable(name))
                row = dict(offset=r["r_offset"], kind=kind, addend=r["r_addend"], symbol=text, number=number.setdefault(name, len(number)))
                if kind == GOTTPOFF:
                    row["relaxation"] = "gottpoff-ie-le"  # static link: mov reg, [rip+x] becomes mov reg, imm32
                if kind == PC32 and "7destroy" not in name:
                    constants[str(r["r_offset"])] = data_bytes(units, elf, dest)
                refs.append(row)
            hits.append((body, refs, constants, unwind["object_unwind"](elf, sym)))
    require(len(hits) == 1, f"one forwarder, found {len(hits)}")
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
        for dest in (*CALLS.values(), *PUSHES, *DESTROY, *WAKER, *(self.relative[s] for s in SLOTS.values())):
            require(dest == RESUME or dest in self.frames, f"{dest:#x} is no FDE start")
        stub = im.read(RESUME, 16)
        require(im.imports.get(displacement(RESUME, stub, stub.index(b"\xff\x25") + 2)) == "_Unwind_Resume", "resume stub")
        # The launcher passes this vtable: destructor, 152 bytes, alignment 8, this body.
        require(self.relative[VTABLE] == CALLS["drop_in_place$LT$caller..start.."] and self.relative[VTABLE + 24] == START
                and im.read(VTABLE + 8, 16) == struct.pack("<2Q", 152, 8), "closure vtable")
        lea = im.read(LAUNCH_LEA, 7)
        require(lea[1] == 0x8D and displacement(LAUNCH_LEA, lea, 3) == VTABLE, "launcher operand")
        require([self.relative[0x64C6EF8 + 8 * i] for i in range(4)] == list(WAKER), "park waker table")
        for at, want in DATA.values():
            if isinstance(want, bytes):
                require(im.read(at, len(want)) == want, f"text {at:#x}")
            elif isinstance(want, tuple):
                size, line, column = struct.unpack("<QII", im.read(at + 8, 16))
                require((im.read(self.relative[at], size), line, column) == want, f"location {at:#x}")


def expected(ref, turn):
    """The #115 address (or thread-local offset) this relocation must reach."""
    kind, name = ref["kind"], ref["symbol"]
    if kind in (GOTTPOFF, TPOFF32):
        require(("7context7CONTEXT" in name) == (kind == GOTTPOFF) and ("CURRENT_PARKER" in name) == (kind == TPOFF32), "thread local")
        return CONTEXT if kind == GOTTPOFF else PARKER
    if kind == PC32:
        if "7destroy" in name:
            return DESTROY[turn("destroy")]
        return DATA[ref["offset"]][0]
    require(kind in (PLT32, GOTPCREL), "relocation kind")
    if "Tx$LT$T$GT$4push" in name:
        return PUSHES[turn("push")]
    want = [at for part, at in (CALLS if kind == PLT32 else SLOTS).items() if part in name]
    require(len(want) == 1, f"operand {name}")
    return want[0]


def verify_body(native, body, refs):
    """Raises unless body equals the native FDE with every operand bound."""
    require(len(body) == len(native) == SIZE, "extent")
    linked, bound, used = bytearray(body), {}, {}

    def turn(key):
        used[key] = used.get(key, -1) + 1
        return used[key]
    for r in refs:
        off, dest = r["offset"], expected(r, turn)
        require(body[off:off + 4] == bytes(4), "relocation field")
        if r["kind"] == GOTTPOFF:
            require(r["addend"] == -4, "thread-local addend")
            rex, op, modrm = body[off - 3:off]
            require(rex in (0x48, 0x4C) and op == 0x8B and modrm & 0xC7 == 5, "thread-local load")
            linked[off - 3:off] = bytes((0x48 if rex == 0x48 else 0x49, 0xC7, 0xC0 | modrm >> 3 & 7))
            value = dest
        elif r["kind"] == TPOFF32:
            require(r["addend"] in (0, 8), "thread-local field")
            value = dest + r["addend"]
        else:
            require(r["addend"] == -4, "operand addend")
            value = dest - 4 - START - off
            # One address per symbol; the destructor copies are the only exception.
            require("7destroy" in r["symbol"] or bound.setdefault(r["number"], dest) == dest, "one destination per symbol")
        linked[off:off + 4] = value.to_bytes(4, "little", signed=True)
    require(used == {"destroy": 3, "push": 1} and {r["offset"] for r in refs if r["kind"] == PC32 and "7destroy" not in r["symbol"]} == set(DATA), "operand set")
    require(len(set(bound.values())) == len(bound), "one symbol per destination")
    result = compare(body, native, refs)
    require(result["relocation_qualified"] and bytes(linked) == native, "bytes outside relocations")
    return result


def verify_constants(constants):
    """Text and tables the function refers to have the #115 content. Our own source line and paths differ."""
    require({int(k) for k in constants} == set(DATA), "constant count")
    for off, (at, want) in DATA.items():
        ours, ptrs = bytes.fromhex(constants[str(off)]["bytes"]), constants[str(off)]["pointers"]
        if isinstance(want, bytes):
            require(ours[:len(want)] == want, f"text {at:#x}")
        elif isinstance(want, tuple):
            require(len(ours) == 24 and (want is CHANNEL or struct.unpack("<II", ours[16:]) == want[1:]), f"location {at:#x}")
        elif want == "waker":
            require([o for o, _ in ptrs] == [0, 8, 16, 24] and all(n in p[1] for n, p in
                    zip(("park5clone", "park4wake", "park11wake_by_ref", "park10drop_waker"), ptrs)), "waker table")
        else:
            require(ours == struct.pack("<4Q", 0, 0, 1, 0) and [o for o, _ in ptrs] == [24], "debug table of a zero-sized error")


def rejected(call, *args):
    try:
        call(*args)
    except (ValueError, AssertionError, KeyError, IndexError):
        return True
    return False


def self_test(nat, body, refs, constants):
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
    for bad in (moved, refs[1:], refs[:-1], refs[::-1]):
        require(rejected(verify_body, nat.body, body, bad), "accepted relocation change")
        count += 1
    require(rejected(verify_body, nat.body[:-1], body, refs), "accepted truncation")
    for off, (_, want) in DATA.items():
        if want is CHANNEL or want == "waker":
            continue
        row = constants[str(off)]
        data = bytearray.fromhex(row["bytes"])
        data[16] ^= 1
        require(rejected(verify_constants, constants | {str(off): row | {"bytes": data.hex()}}), "accepted constant change")
        count += 1
    return count + 1


def load():
    data = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_225_0304)
    body = bytes.fromhex((HERE / "rebuilt.hex").read_text())
    rec, = data["records"]
    require(data["target_sha256"] == SHA256 and sha(body) == rec["source_body_sha256"], "stored body")
    return body, rec["relocations"], rec["constants"]


def unwind_record(*args):
    """Checked unwind data. The offset to the shared CIE depends on function order in the object, so it is blanked."""
    row = unwind["check_unwind"](*args)
    return row | {"fde_hex": row["fde_hex"][:8] + "0" * 8 + row["fde_hex"][16:]}


def rebuild(nat, write):
    with ThreadPoolExecutor(4) as pool:
        first, second, *others = pool.map(build, [(), (), *CONTROLS.values()])
    body, refs, constants, uw = one = function(first)
    require(one == function(second), "two builds differ")
    control = {}
    for name, blobs in zip(CONTROLS, others, strict=True):
        try:
            other = function(blobs)
        except ValueError as error:
            require("found 0" in str(error), "control build")
            control[name] = "receive not in the closure body"
            continue
        body_differs = rejected(verify_body, nat.body, other[0], other[1])
        table_differs = rejected(unwind_record, nat.im.blob, nat.elf, nat.frames[START], other[3])
        require(body_differs or table_differs, f"control matched: {name}")
        control[name] = f"{len(other[0])} B" + ("" if body_differs else ", body equal, exception table differs")
    result = verify_body(nat.body, body, refs)
    verify_constants(constants)
    for r in refs:
        r["width"] = 4
    record = dict(role=ROLE, start=START, end=START + SIZE, source_offset=0, source_size=SIZE,
                  source_body_sha256=sha(body), target_body_sha256=sha(nat.body), relocations=refs, constants=constants,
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
    body, refs, constants = load()
    c = verify_body(nat.body, body, refs)
    verify_constants(constants)
    print(f"{START:#x} {ROLE}: {SIZE}/{SIZE} bytes, raw equal {c['raw_equal_bytes']}, {len(refs)} bound relocations, "
          f"{len(constants)} checked constants, 0 other differences")
    if args.self_test:
        print(f"self-test: {self_test(nat, body, refs, constants)} corruption controls rejected")
    print("PASS node #115", SHA256)


if __name__ == "__main__":
    main()

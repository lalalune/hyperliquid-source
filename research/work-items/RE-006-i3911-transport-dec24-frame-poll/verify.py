"""RE-006 #3911. TCP frame reader poll (TcpRead::read_bytes), 0x5ab4390, as one whole #115 FDE.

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
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / "RE-012-node115-pool-constructor"))
from proof import SHA256, compare, displacement, eh_frame_records, image, require, sections, sha, stable

unwind = runpy.run_path(str(HERE.parent / "RE-001-node115-residual-collection-drops/check.py"))
PC32, PLT32, GOTPCREL, GOTTPOFF = 2, 4, 9, 22
RESUME, CONTEXT = 0x63f0a50, -0x1130  # unwind stub; thread-pointer offset of Tokio's runtime context
FUNCTIONS = [  # start, size, role, symbol
    (0x5ab4390, 6077, "TCP frame reader poll", "wire7TcpRead10read_bytes28_"),
]
# Named operands: part of the rebuilt symbol, #115 address. Every other operand is a constant.
# "#2" marks the second function whose names differ only in their hash, in order of first use.
NAMED = {
    "5alloc3fmt6format12format_inner": 0x64df6e8, "memcpy": 0x64df508, "Timespec3now": 0x5c842e0,
    "Timespec12sub_timespec": 0x5c84210, "cadence21duration_from_seconds": 0x64e0f70, "Sleep10far_future": 0x64e1438,
    "scheduler6Handle7current": 0x64e0848, "context7CONTEXT": CONTEXT, "eager7destroy": 0x4e39140,
    "destructors10linux_like8register": 0x64e0510, "timeout10poll_delay": 0x64e1358,
    "Elapsed$u20$as$u20$core..fmt..Display": 0x64e0178, "$RF$T$u20$as$u20$core..fmt..Display": 0x5616320,
    "format_err": 0x5aa9050, "_rjem_sdallocx": 0x64df4a0, "_rjem_calloc": 0x64df598, "raw_vec12handle_error": 0x64df498,
    "option13expect_failed": 0x64df770, "panic_const_async_fn_resumed_panic": 0x64e1360,
    "28panic_const_async_fn_resumed": 0x64e1368, "panic_in_cleanup": 0x64df4c0, "_Unwind_Resume": RESUME,
    "index16slice_index_fail": 0x64df570, "5futexNtB5_4Once4call": 0x64df9f0, "stdio6__print": 0x64e0ae8,
    "7Display3fmt|3num3imp": 0x64df6c8, "anyhow..Error$GT$3msg": 0x4ece230,
    "9drop_slow|#1": 0x64dfdc8, "9drop_slow|#2": 0x64dfdb8,
    "LimitedDisplay$LT$T$GT$$u20$as$u20$core..fmt..Di": 0x582a220,
    "LimitedDisplay$LT$T$GT$$u20$as$u20$core..fmt..De|#1": 0x5829ba0, "LimitedDisplay$LT$T$GT$$u20$as$u20$core..fmt..De|#2": 0x582a1a0,
    "utc3Utc3now": 0x64e0990, "DelayedFormat$LT$I$GT$": 0x4ee55d0, "wire7PROGRAM": 0x64f0190,
    "8critical6report": 0x64e0b18, "wire12decode_block": 0x64e7790, "wire11Compression6record": 0x64e7798,
    "wire6Stream10read_exact28_": 0x5ab3a50, "drop_in_place$LT$tokio..runtime..scheduler..Handle": 0x5cf1ce0,
    "Option$LT$tokio..runtime..Timer": 0x5a52490, "Timeout$LT$wire..Stream..read_exact": 0x5a423a0,
    # deadline futures of the header (u32, u8) and of the body (usize)
    "drop_in_place$LT$lu..transfer$LT$|$LP$u32$C$u8": 0x5a47120, "drop_in_place$LT$lu..measure$LT$|$LP$u32$C$u8": 0x5a47790,
    "drop_in_place$LT$lu..transfer$LT$|Result$LT$usize": 0x5a462f0, "drop_in_place$LT$lu..measure$LT$|Result$LT$usize": 0x5a466a0,
}
# Source locations the constants name in #115: path, line, column.
LU, READ, STREAM = "base/src/lu.rs", "net_utils/src/tcp/read.rs", "net_utils/src/tcp/tcp_stream.rs"
LOCATIONS = {
    0x64b8148: (LU, 35, 15), 0x64b8160: (LU, 33, 16), 0x64b81f0: (LU, 16, 16), 0x64bb080: (STREAM, 50, 73),
    0x64bb0f8: (READ, 24, 77), 0x64bb110: (READ, 35, 13), 0x64bb128: (READ, 51, 47),
}
ONCE = "/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs"
# Constants defined outside the rebuilt unit; facts() checks their #115 content.
FOREIGN = {"anon.425 std": 0x94ca6b, "anon.7 std": 0x93a6a3, "anon.0 std": 0x63fe250, "anon.2 std": 0x63fe278}
SOURCE = "wire/lib.rs"
# One edit per control; each changes the body.
CONTROLS = {
    "limit check as a plain if": (0x5ab4390, [(SOURCE, "        (if len as u64 > limit {", "        if len as u64 > limit {"),
                                              (SOURCE, "            Err(Error::msg(format!(", "            return Err(Error::msg(format!("),
                                              (SOURCE, "            )))\n        } else {\n            Ok(())\n        })?;", "            )));\n        }")]),
    "timer bound first": (0x5ab4390, [("lu/lib.rs", "timeout(duration_from_seconds(seconds), operation)\n        .await\n",
                                       "{\n        let timer = timeout(duration_from_seconds(seconds), operation);\n        timer.await\n    }\n")]),
    "one codegen unit": (0x5ab4390, [("Cargo.toml", "codegen-units = 3", "codegen-units = 1")]),
    "buffer declared before it is made": (0x5ab4390, [(SOURCE, "let mut body = vec![0; len];", "let mut body;\n        body = vec![0; len];")]),
}
TRIPLE = "x86_64-unknown-linux-gnu"
BUILD = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--target", TRIPLE]
FLAGS = "-Csave-temps -Clinker=true -Awarnings"


def _strict_object_pairs_218_2334(pairs):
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
        return [p.read_bytes() for p in sorted((out / TRIPLE / "release/deps").glob("probe-*.caller*.rcgu.o.rcgu.o"))]


def label(name, home):
    """Stable symbol name. Unnamed constants keep their number and section, not the hash of their unit."""
    if ".LCPI" in name:  # floating-point constant pool
        return f"anon.pool{name.rsplit('_', 1)[1]} {home.name}"
    hit = re.search(r"anon\.[0-9a-f]{32}\.(\d+)", name)
    return f"anon.{hit[1]} {home.name[:12] if home is not None else 'std'}" if hit else stable(name)


def polls(blobs):
    """The compiled polls in FUNCTIONS order: body, relocations, constants, unwind record."""
    out = []
    for _, _, _, want in FUNCTIONS:
        hits = []
        for blob in blobs:
            elf = ELFFile(io.BytesIO(blob))
            table = elf.get_section_by_name(".symtab")
            for sym in table.iter_symbols():
                if (sym["st_info"]["type"] != "STT_FUNC" or not isinstance(sym["st_shndx"], int)
                        or want not in sym.name or "drop_in_place" in sym.name):
                    continue
                sec = elf.get_section(sym["st_shndx"])
                body = sec.data()
                require(sym["st_value"] == 0 and sym["st_size"] == len(body), "whole function section")
                refs, constants, same = [], {}, {}
                for r in elf.get_section_by_name(".rela" + sec.name).iter_relocations():
                    dest = table.get_symbol(r["r_info_sym"])
                    home = elf.get_section(dest["st_shndx"]) if isinstance(dest["st_shndx"], int) else None
                    name, kind, addend = dest.name or home.name, r["r_info_type"], r["r_addend"]
                    text = label(name, home)
                    if "9drop_slow" in text or "core..fmt..Debug" in text:
                        seen = same.setdefault(text, [])
                        if name not in seen:
                            seen.append(name)
                        text += f" #{seen.index(name) + 1}"
                    row = dict(offset=r["r_offset"], kind=kind, addend=addend, symbol=text)
                    if home is not None and home.name.startswith(".rodata") and name.startswith(".rodata._ZN4wire"):
                        # One section of jump tables per poll: entry offsets relative to the function start.
                        at = addend + 4
                        rows = {q["r_offset"]: q["r_addend"] - (q["r_offset"] - at)
                                for q in elf.get_section_by_name(".rela" + home.name).iter_relocations()}
                        row["symbol"] = f"jump table +{at}"
                        ends = [t for t in {q["r_addend"] + 4 for q in elf.get_section_by_name(".rela" + sec.name).iter_relocations()
                                            if q["r_info_sym"] == r["r_info_sym"]} if t > at]
                        constants[row["symbol"]] = [rows[o] for o in range(at, min(ends, default=home["sh_size"]), 4)]
                    elif home is not None and home.name.startswith((".rodata", ".Lanon")):
                        data = home.data()[dest["st_value"]:]
                        constants[row["symbol"]] = data[:dest["st_size"] or home["sh_entsize"] or None].hex()
                    if kind == GOTTPOFF:
                        row["relaxation"] = "gottpoff-ie-le"  # static link: mov reg, [rip+x] becomes mov reg, imm32
                    refs.append(row)
                hits.append((body, refs, constants, unwind["object_unwind"](elf, sym)))
        require(len(hits) == 1, f"one {want}, found {len(hits)}")
        out.append(hits[0])
    return out


class Native:
    def __init__(self):
        self.im = image()
        self.elf = ELFFile(io.BytesIO(self.im.blob))
        self.frames = {r["start"]: r for r in eh_frame_records(self.im.blob, sections(self.im.blob))[1]}
        self.relative = self.im.relative()
        self.bodies = {start: self.im.read(start, size) for start, size, _, _ in FUNCTIONS}

    def facts(self):
        im = self.im
        for start, size, _, _ in FUNCTIONS:
            require(im.exact_fde(start) == (start, start + size), "FDE extent")
        stub = im.read(RESUME, 16)
        require(im.imports.get(displacement(RESUME, stub, stub.index(b"\xff\x25") + 2)) == "_Unwind_Resume", "resume stub")
        require(im.imports.get(0x64df508) == "memcpy", "memcpy slot")
        require(im.read(0x94ca6b, 47) == b"A Tokio 1.x context was found, but timers are d", "Tokio message")
        require(im.read(0x93a6a3, 22) == b"%Y-%m-%dT%H:%M:%S%.3fZ", "time format")
        require([self.relative[at] in self.frames for at in (0x63fe268, 0x63fe270)] == [True, True], "closure vtable")
        require(im.read(0x63fe250, 24) == bytes(8) + (8).to_bytes(8, "little") * 2, "closure layout")
        require(im.read(self.relative[0x63fe278], len(ONCE)) == ONCE.encode(), "std location path")
        require(im.read(0x63fe288, 8) == (219).to_bytes(4, "little") + (20).to_bytes(4, "little"), "std location line")
        for at, (path, line, column) in LOCATIONS.items():
            size = int.from_bytes(im.read(at + 8, 8), "little")
            require(im.read(self.relative[at], size) == path.encode(), "location path")
            require(im.read(at + 16, 8) == line.to_bytes(4, "little") + column.to_bytes(4, "little"), "location line")


def section_of(nat, address):
    for sec in nat.elf.iter_sections():
        if sec["sh_addr"] and sec["sh_addr"] <= address < sec["sh_addr"] + sec["sh_size"]:
            return sec.name
    raise ValueError(f"unmapped {address:#x}")


def operand(nat, start, native, ref):
    """What the target's field at this relocation refers to."""
    off = ref["offset"]
    value = int.from_bytes(native[off:off + 4], "little", signed=True)
    return value if ref["kind"] == GOTTPOFF else start + off + value - ref["addend"]


def verify_body(nat, start, native, body, refs):
    """Raises unless body equals the native FDE and its operands bind one to one to checked addresses."""
    require(len(body) == len(native) == len(nat.bodies[start]), "extent")
    forward, back = {}, {}
    for ref in refs:
        off, kind, name = ref["offset"], ref["kind"], ref["symbol"]
        require(body[off:off + 4] == bytes(4) and kind in (PC32, PLT32, GOTPCREL, GOTTPOFF), "relocation field")
        dest = operand(nat, start, native, ref)
        if name.startswith("jump table"):
            dest += ref["addend"] + 4
        elif kind == PC32 and ref["addend"] != -4:
            require(name.startswith("anon") or "wire7PROGRAM" in name, "section offset")  # string constant, once state
        want = [address for parts, address in NAMED.items() if all(part in name for part in parts.split("|"))]
        if want:
            require(dest == want[0] and len(want) == 1, f"named operand {name}")
        else:
            require(name.startswith("anon") or name.startswith("jump table"), f"unnamed operand {name}")
            require(section_of(nat, dest) in (".rodata", ".data.rel.ro"), "constant")
            require(".data.rel.ro" not in name or dest in LOCATIONS, "source location")
            require(not name.endswith("std") or dest == FOREIGN.get(name), "constant of another unit")
        if kind == PLT32:
            require(dest == RESUME or dest in nat.frames, "call lands on an FDE start")
            require(body[off - 1] in (0xe8, 0xe9), "call opcode")
        if kind == GOTPCREL:
            require(dest in nat.im.imports or nat.relative[dest] in nat.frames, "GOT slot")
        require(forward.setdefault(name, dest) == dest and back.setdefault(dest, name) == name, "one-to-one binding")
    result = compare(body, native, refs)
    require(result["relocation_qualified"], "bytes outside relocations")
    return result, forward


def verify_constants(nat, start, forward, constants):
    """Jump tables entry by entry; string and message constants byte by byte."""
    require(set(constants) <= set(forward), "constant without operand")
    for name, value in constants.items():
        at = forward[name]
        if isinstance(value, list):
            entries = nat.im.read(at, 4 * len(value))
            for i, target in enumerate(value):
                require(at + int.from_bytes(entries[4 * i:4 * i + 4], "little", signed=True) == start + target, "jump table")
        else:
            data = bytes.fromhex(value)
            require(data and nat.im.read(at, len(data)) == data, f"constant {name}")


def rejected(call, *args):
    try:
        call(*args)
    except (ValueError, AssertionError, KeyError):
        return True
    return False


def self_test(nat, start, body, refs, constants):
    native, count = nat.bodies[start], 0
    fields = {i for r in refs for i in range(r["offset"], r["offset"] + 4)}
    for pos in range(len(native)):
        bad = bytearray(native)
        bad[pos] ^= 1 << (pos % 8)
        require(rejected(verify_body, nat, start, bytes(bad), body, refs) or pos in fields, "accepted target change")
        count += pos not in fields
    require(count + len(fields) == len(native), "control coverage")
    for ref in refs:  # one flipped bit in each operand field: a wrong address, name or constant
        bad = bytearray(native)
        bad[ref["offset"]] ^= 1
        def both(native_body):
            verify_constants(nat, start, verify_body(nat, start, native_body, body, refs)[1], constants)
        require(rejected(both, bytes(bad)), "accepted operand change")
        count += 1
    for pos in (0, len(body) // 2, len(body) - 1):
        bad = bytearray(body)
        bad[pos] ^= 1
        require(rejected(verify_body, nat, start, native, bytes(bad), refs), "accepted source change")
        count += 1
    for bad in ([refs[0] | {"offset": refs[0]["offset"] + 1}] + refs[1:], refs[1:],
                [refs[0] | {"symbol": refs[1]["symbol"]}] + refs[1:]):
        require(rejected(verify_body, nat, start, native, body, bad), "accepted relocation change")
        count += 1
    require(rejected(verify_body, nat, start, native[:-1], body, refs), "accepted truncation")
    forward = verify_body(nat, start, native, body, refs)[1]
    for key, value in constants.items():
        bad = value[:-1] + [value[-1] ^ 1] if isinstance(value, list) else f"{int(value[:2], 16) ^ 1:02x}" + value[2:]
        require(rejected(verify_constants, nat, start, forward, constants | {key: bad}), "accepted constant change")
        count += 1
    return count + 1


def load():
    data = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_218_2334)
    blob = bytes.fromhex((HERE / "rebuilt.hex").read_text())
    require(data["target_sha256"] == SHA256, "target")
    for rec in data["records"]:
        body = blob[rec["source_offset"]:][:rec["source_size"]]
        require(sha(body) == rec["source_body_sha256"], "stored body")
        yield rec["start"], body, rec["relocations"], rec["constants"]


def unwind_record(*args):
    """Checked unwind data. The offset to the shared CIE depends on function order in the object, so it is blanked."""
    row = unwind["check_unwind"](*args)
    return row | {"fde_hex": row["fde_hex"][:8] + "0" * 8 + row["fde_hex"][16:]}


def rebuild(nat, write):
    with ThreadPoolExecutor(3) as pool:
        first, second, *others = pool.map(build, [(), (), *(edits for _, edits in CONTROLS.values())])
    built = polls(first)
    require(built == polls(second), "two builds differ")
    control = {}
    index = {start: i for i, (start, *_) in enumerate(FUNCTIONS)}
    for (name, (start, _)), blobs in zip(CONTROLS.items(), others, strict=True):
        body, refs, *_ = polls(blobs)[index[start]]
        require(rejected(verify_body, nat, start, nat.bodies[start], body, refs), f"control matched: {name}")
        control[name] = len(body)
    records, blob = [], b""
    for (start, size, role, _), (body, refs, constants, uw) in zip(FUNCTIONS, built, strict=True):
        native = nat.bodies[start]
        result, forward = verify_body(nat, start, native, body, refs)
        verify_constants(nat, start, forward, constants)
        rows = [r | dict(width=4, destination=operand(nat, start, native, r)) for r in refs]
        records.append(dict(
            role=role, start=start, end=start + size, source_offset=len(blob), source_size=size,
            source_body_sha256=sha(body), target_body_sha256=sha(native), relocations=rows, constants=constants,
            comparison=result, unwind=unwind_record(nat.im.blob, nat.elf, nat.frames[start], uw)))
        blob += body
    data = dict(target_sha256=SHA256, build=BUILD, rustflags=FLAGS, source_control_sizes=control, records=records,
                source_sha256={str(p.relative_to(HERE / "source")): sha(p.read_bytes()) for p in sorted((HERE / "source").rglob("*")) if p.is_file()})
    for name, text in (("records.json", json.dumps(data, indent=1) + "\n"), ("rebuilt.hex", blob.hex() + "\n")):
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
    roles = {start: role for start, _, role, _ in FUNCTIONS}
    for start, body, refs, constants in load():
        c, forward = verify_body(nat, start, nat.bodies[start], body, refs)
        verify_constants(nat, start, forward, constants)
        print(f"{start:#x} {roles[start]}: {len(body)}/{len(body)} bytes, raw equal {c['raw_equal_bytes']}, {len(refs)} "
              f"relocations bound to {len(forward)} addresses, {len(constants)} checked constants, 0 other differences")
        if args.self_test:
            print(f"self-test: {self_test(nat, start, body, refs, constants)} corruption controls rejected")
    print("PASS node #115", SHA256)


if __name__ == "__main__":
    main()

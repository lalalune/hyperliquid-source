"""RE-008 #3926. The outbound worker's poll 0x5a7f6f0 and its drop glue 0x5a59630 as whole #115 FDEs.

Rechecks the stored bodies, compiles source/ twice offline, each time with an empty CARGO_HOME, and compiles the
source edits that must not match. --write refreshes the stored files. Nothing captured or built is run.
The ELF reader, comparison and unwind check are those of the TcpClient packet of #3911.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location("tcp_client_polls", HERE.parent / "RE-006-i3911-transport-dec24-tcp-client-polls/verify.py")
tcp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tcp)
from_tcp = ("SHA256", "RESUME", "CONTEXT", "Native", "compare", "require", "section_of", "sha", "stable", "unwind", "unwind_record")
SHA256, RESUME, CONTEXT, Native, compare, require, section_of, sha, stable, unwind, unwind_record = (getattr(tcp, n) for n in from_tcp)
PC32, PLT32, GOTPCREL, GOTTPOFF = 2, 4, 9, 22

tcp.FUNCTIONS = FUNCTIONS = [  # start, size, role, pattern of the rebuilt symbol
    (0x5a7f6f0, 2907, "outbound worker poll", r"^_ZN4node7deliver28_"),
    (0x5a59630, 451, "outbound worker drop glue", r"drop_in_place\$LT\$node\.\.deliver\.\."),
]
# Source locations that the resumed-after-completion panics name in #115 (path, line, column).
tcp.LOCATIONS = LOCATIONS = {
    0x64b9068: ("node/src/consensus/network.rs", 242, 3),
    0x64b9510: ("/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/src/sync/mpsc/bounded.rs", 243, 47),
    0x64c6648: ("/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/src/task/coop/mod.rs", 397, 13),
    0x63fe278: ("/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs", 219, 20),
}
VTABLE = 0x63fe250  # of the closure that initializes the cached arguments: no drop, size 8, align 8, two calls
# Pattern of the operand label and its #115 address. All other operands are constants, checked by value.
NAMED = [(re.compile(pattern), address) for pattern, address in (
    (r"list\d+Rx.*3pop", 0x58193b0), (r"register_by_ref", 0x64e0518), (r"add_permits_locked", 0x5ce5310), (r"lock_slow", 0x64e01f8),
    (r"Timespec3now", 0x5c842e0), (r"Timespec12sub_timespec", 0x5c84210), (r"Once4call", 0x64df9f0), (r"ARGUMENTS", 0x64f01c0),
    (r"^(\.text\.)?_ZN4wire6Client7connect", 0x5ab2680), (r"^(\.text\.)?_ZN4wire6Client5write", 0x5ab2e60),
    (r"drop_in_place\$LT\$wire\.\.Client\.\.connect", 0x5a5b2e0), (r"drop_in_place\$LT\$wire\.\.Client\.\.write", 0x5a5c270),
    (r"drop_in_place\$LT\$lu\.\.transfer", 0x5a47f20), (r"drop_in_place\$LT\$wire\.\.Stream\$GT", 0x5a50650),
    (r"drop_in_place\$LT\$wire\.\.Client\$GT", 0x5a505e0), (r"drop_in_place\$LT\$tokio\.\.sync\.\.mpsc\.\.bounded\.\.Receiver", 0x5a3f4e0),
    (r"chan\.\.Rx.*4drop", 0x5aab270), (r"drop_slow.* #1$", 0x64e4cb8), (r"drop_slow.* #2$", 0x64e5b80),
    (r"7context5defer", 0x64e0520), (r"RestoreOnPending", 0x64e0528), (r"7context7CONTEXT", CONTEXT),
    (r"destructors10linux_like8register", 0x64e0510), (r"eager7destroy.* #1$", 0x4e39140), (r"eager7destroy.* #2$", 0x5cdf410),
    (r"34panic_const_async_fn_resumed_panic", 0x64e1360), (r"28panic_const_async_fn_resumed", 0x64e1368),
    (r"panic_in_cleanup", 0x64df4c0), (r"_rjem_sdallocx", 0x64df4a0), (r"^_Unwind_Resume", RESUME),
    (r"^external constant #1$", 0x64c6648), (r"^external constant #2$", VTABLE), (r"^external constant #3$", 0x63fe278),
)]
WORKER, CLIENT = "node/lib.rs", "wire/lib.rs"
# One edit per control. Each must change the poll.
CONTROLS = {
    "pause test the other way round": [(WORKER, "self.failed_at.is_none_or(|at| lu::elapsed(at) >= 2.0)", "!self.failed_at.is_some_and(|at| lu::elapsed(at) < 2.0)")],
    "connection tested only after the pause": [(WORKER, "        let open = client.is_connected();\n        if ready && !open {", "        if ready && !client.is_connected() {")],
    "a sent item skips the rest of the loop": [(WORKER, "                Ok(()) => true,", "                Ok(()) => continue,")],
    "stream first in the client": [(CLIENT, "pub struct Client { address: SocketAddr, stream: Option<Stream>, description: String }",
                                    "#[repr(C)]\npub struct Client { stream: Option<Stream>, description: String, address: SocketAddr }")],
    "no other owner of a queue": [(WORKER, "pub struct Pair(pub Receiver<Queued>, pub u64);", "pub struct Pair(pub std::mem::ManuallyDrop<Receiver<Queued>>, pub u64);")],
}
TRIPLE = "x86_64-unknown-linux-gnu"
BUILD = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--target", TRIPLE]
FLAGS = "-Csave-temps -Clinker=true -Awarnings"


def build(edits=()):
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        src = Path(tmp) / "packet" / "source"  # as deep as the packet: vendored paths are relative
        shutil.copytree(HERE / "source", src)
        for name, old, new in edits:
            text = (src / name).read_text()
            require(text.count(old) == 1, "control edit")
            (src / name).write_text(text.replace(old, new))
        home, out = Path(tmp) / "cargo-home", Path(tmp) / "target"
        home.mkdir()
        env = dict(os.environ, CARGO_HOME=str(home), CARGO_TARGET_DIR=str(out), RUSTFLAGS=FLAGS, CARGO_BUILD_JOBS="4")
        done = subprocess.run(BUILD, cwd=src, env=env, capture_output=True, text=True)
        require(done.returncode == 0, f"build failed: {done.stderr[-2000:]}")
        return [p.read_bytes() for p in sorted((out / TRIPLE / "release/deps").glob("probe-*.rcgu.o.rcgu.o"))]


def operands(elf, table, sec):
    """Relocations with labels that do not depend on hashes, and the constants they name."""
    relas = list(elf.get_section_by_name(".rela" + sec.name).iter_relocations())
    refs, constants, seen = [], {}, {}
    for r in relas:
        dest = table.get_symbol(r["r_info_sym"])
        home = elf.get_section(dest["st_shndx"]) if isinstance(dest["st_shndx"], int) else None
        raw, kind, addend = dest.name or home.name, r["r_info_type"], r["r_addend"]
        data = None
        if home is not None and home.name.startswith(".rodata") and elf.get_section_by_name(".rela" + home.name) is not None:
            at = addend + 4  # jump tables: entries are relative to their table
            entries = {q["r_offset"]: q["r_addend"] - (q["r_offset"] - at)
                       for q in elf.get_section_by_name(".rela" + home.name).iter_relocations()}
            later = [t for t in {q["r_addend"] + 4 for q in relas if q["r_info_sym"] == r["r_info_sym"]} if t > at]
            name, data = f"jump table +{at}", [entries[o] for o in range(at, min(later, default=home["sh_size"]), 4)]
        elif home is not None and home.name.startswith((".rodata", ".Lanon")):
            data = home.data()[dest["st_value"]:][:dest["st_size"] or home["sh_entsize"] or None].hex()
            name = f"constant {data}"
        elif home is not None and home.name.startswith(".data.rel.ro"):
            name = "source location"
        elif home is None and raw.startswith("anon."):
            name = "external constant"
        else:
            name = stable(re.sub(r"\.llvm\.\d+$", "", raw))
        group = seen.setdefault(re.sub(r"^\.text\.", "", name), [])
        if raw not in group:
            group.append(raw)
        if "constant #" not in name and not name.startswith(("jump table", "constant ")):
            name = f"{name} #{group.index(raw) + 1}"
        row = dict(offset=r["r_offset"], kind=kind, addend=addend, symbol=name)
        if kind == GOTTPOFF:
            row["relaxation"] = "gottpoff-ie-le"  # static link: mov reg, [rip+x] becomes mov reg, imm32
        if data is not None:
            constants[name] = data
        refs.append(row)
    return refs, constants


def functions(blobs):
    """The compiled functions in FUNCTIONS order: body, operands, constants, unwind record."""
    out = []
    for _, _, role, want in FUNCTIONS:
        hits = []
        for blob in blobs:
            elf = ELFFile(io.BytesIO(blob))
            table = elf.get_section_by_name(".symtab")
            for sym in table.iter_symbols():
                if sym["st_info"]["type"] == "STT_FUNC" and isinstance(sym["st_shndx"], int) and re.search(want, sym.name):
                    sec = elf.get_section(sym["st_shndx"])
                    body = sec.data()
                    require(sym["st_value"] == 0 and sym["st_size"] == len(body), "whole function section")
                    hits.append((body, *operands(elf, table, sec), unwind["object_unwind"](elf, sym)))
        require(len(hits) == 1, f"one {role}, found {len(hits)}")
        out.append(hits[0])
    return out


def destination(start, native, ref):
    """The address that the target's field at this relocation refers to."""
    off = ref["offset"]
    value = int.from_bytes(native[off:off + 4], "little", signed=True)
    return value if ref["kind"] == GOTTPOFF else start + off + value - ref["addend"]


def verify_body(nat, start, native, body, refs, constants):
    """Raises unless body equals the native FDE and its operands bind one to one to checked addresses."""
    require(len(body) == len(native) == len(nat.bodies[start]), "extent")
    forward, back = {}, {}
    for ref in refs:
        off, kind, name = ref["offset"], ref["kind"], ref["symbol"]
        require(body[off:off + 4] == bytes(4) and kind in (PC32, PLT32, GOTPCREL, GOTTPOFF), "relocation field")
        dest = destination(start, native, ref)
        want = [address for pattern, address in NAMED if pattern.search(name)]
        if name.startswith("jump table"):
            dest += ref["addend"] + 4
            require(section_of(nat, dest) == ".rodata", "jump table")
        elif name in constants:
            require(section_of(nat, dest) == ".rodata", "constant")
        elif name.startswith("source location"):
            require(dest in LOCATIONS, "source location")
        else:
            require(want == [dest], f"operand {name}: {dest:#x}")
        if kind == PLT32:
            require((dest == RESUME or dest in nat.frames) and body[off - 1] in (0xe8, 0xe9), "call lands on an FDE start")
        if kind == GOTPCREL:
            require(dest in nat.im.imports or nat.relative[dest] in nat.frames, "GOT slot")
        require(forward.setdefault(name, dest) == dest and back.setdefault(dest, name) == name, "one-to-one binding")
    for name, value in constants.items():
        at = forward[name]
        if isinstance(value, list):
            for i, target in enumerate(value):
                entry = int.from_bytes(nat.im.read(at + 4 * i, 4), "little", signed=True)
                require(at + entry == start + target, "jump table entry")
        else:
            data = bytes.fromhex(value)
            require(data and nat.im.read(at, len(data)) == data, "constant bytes")
    result = compare(body, native, refs)
    require(result["relocation_qualified"], "bytes outside relocations")
    return result, forward


def rejected(call, *args):
    try:
        call(*args)
    except (ValueError, AssertionError, KeyError, IndexError):
        return True
    return False


def corruptions(nat, start, body, refs, constants):
    """One flipped bit in every byte of the target body, and changed operands and constants."""
    native, count = nat.bodies[start], 0
    for pos in range(len(native)):
        bad = bytearray(native)
        bad[pos] ^= 1
        require(rejected(verify_body, nat, start, bytes(bad), body, refs, constants), f"accepted target change at {pos}")
        count += 1
    swapped = [refs[0] | {"symbol": refs[-1]["symbol"]}] + refs[1:]
    for args in ((native[:-1], body, refs), (native, body[:-1], refs), (native, body, refs[1:]), (native, body, swapped)):
        require(rejected(verify_body, nat, start, *args, constants), "accepted wrong input")
        count += 1
    for name, value in constants.items():
        bad = value[:-1] + [value[-1] ^ 1] if isinstance(value, list) else f"{int(value[:2], 16) ^ 1:02x}" + value[2:]
        require(rejected(verify_body, nat, start, native, body, refs, constants | {name: bad}), "accepted constant change")
        count += 1
    return count


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    write = ap.parse_args().write
    nat = Native()
    nat.facts()
    require([nat.relative.get(VTABLE + 8 * i) for i in (0, 1, 2)] == [None] * 3 and [nat.im.read(VTABLE + 8 * i, 8)[0] for i in (0, 1, 2)] == [0, 8, 8]
            and all(nat.relative[VTABLE + 8 * i] in nat.frames for i in (3, 4)), "closure vtable")
    with ThreadPoolExecutor(3) as pool:
        first, second, *others = pool.map(build, [(), (), *CONTROLS.values()])
    built = functions(first)
    require(built == functions(second), "two builds differ")
    records, blob, controls = [], b"", {}
    for (start, size, role, _), (body, refs, constants, frame) in zip(FUNCTIONS, built, strict=True):
        native = nat.bodies[start]
        result, forward = verify_body(nat, start, native, body, refs, constants)
        rows = [r | dict(width=4, destination=destination(start, native, r)) for r in refs]
        records.append(dict(role=role, start=start, end=start + size, source_offset=len(blob), source_size=size,
                            source_body_sha256=sha(body), target_body_sha256=sha(native), relocations=rows, constants=constants,
                            comparison=result, unwind=unwind_record(nat.im.blob, nat.elf, nat.frames[start], frame)))
        blob += body
        count = corruptions(nat, start, body, refs, constants)
        print(f"{start:#x} {role}: {size}/{size} bytes, raw equal {result['raw_equal_bytes']}, {len(refs)} relocations bound to "
              f"{len(forward)} addresses, {len(constants)} constants, unwind equal, 0 other differences, {count} corruptions rejected")
    for name, blobs in zip(CONTROLS, others, strict=True):
        start = FUNCTIONS[0][0]
        body, refs, constants, _ = functions(blobs)[0]
        require(rejected(verify_body, nat, start, nat.bodies[start], body, refs, constants), f"control matched: {name}")
        controls[name] = len(body)
        print(f"control, {name}: {len(body)} bytes, rejected")
    data = dict(target_sha256=SHA256, build=BUILD, rustflags=FLAGS, source_control_sizes=controls, records=records,
                source_sha256={str(p.relative_to(HERE / "source")): sha(p.read_bytes()) for p in sorted((HERE / "source").rglob("*")) if p.is_file()})
    for name, text in (("records.json", json.dumps(data, indent=1, sort_keys=True) + "\n"), ("rebuilt.hex", blob.hex() + "\n")):
        if write:
            (HERE / name).write_text(text)
        require((HERE / name).read_text() == text, f"{name} not reproduced")
    print("two clean builds are identical and equal the stored files")
    print("PASS node #115", SHA256)


if __name__ == "__main__":
    main()

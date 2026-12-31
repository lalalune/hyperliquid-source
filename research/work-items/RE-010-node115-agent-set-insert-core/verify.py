"""Offline #115 agent pending-set insertion, complete IndexMapCore FDE."""
import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(HERE.parent / "RE-010-node115-agent-erase-partial"))
from byte_progress import compare, digest, require
from elf_index import sections
from erase_links import read, symtab, table, unwind
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x3eca790, 0x3ecac0b
SIZE = END - START
BINARY = "agent_set_insert_probe"
ARCH = "x86_64-unknown-linux-gnu"
SYMBOL = "_ZN8indexmap3map4core25IndexMapCore$LT$K$C$V$GT$11insert_full17h"
CARGO = ["cargo", "+1.95.0", "build", "--locked", "--offline", "--release", "--target", ARCH]


def compiler_body(directory):
    matches = []
    for path in directory.glob("deps/" + BINARY + "-*." + BINARY + "-*.rcgu.o.rcgu.o"):
        obj = path.read_bytes()
        secs = sections(obj)
        for index, sec in enumerate(secs):
            prefix = ".text." + SYMBOL
            if not sec["name"].startswith(prefix) or sec["size"] != SIZE:
                continue
            name = sec["name"][6:]
            syms = symtab(obj, secs, ".symtab", ".strtab")
            require((name, 2, index, 0, SIZE) in syms, "not a full STT_FUNC")
            raw = bytes(table(obj, secs, sec["name"]))
            rels = table(obj, secs, ".rela" + sec["name"])
            rows, names = [], {}
            for off, info, add in struct.iter_unpack("<QQq", rels):
                kind = info & 0xffffffff
                require(kind in (2, 4, 9) and add == -4 and raw[off:off+4] == bytes(4),
                        "unexpected compiler relocation")
                rows.append(dict(offset=off, type=kind, addend=add, width=4))
                names[off] = syms[info >> 32][0]
            require(len(names) == len(rows) == 28, "unexpected relocation count")
            matches.append((name, raw, rows, names))
    match, = matches
    return match


class Image:
    def __init__(self, data):
        self.data = data
        self.secs = sections(data)
        self.slots = {addr: add for addr, info, add in
                      struct.iter_unpack("<QQq", table(data, self.secs, ".rela.dyn"))
                      if info == 8}

    def read(self, address, length):
        return read(self.data, self.secs, address, length)

    def location(self, address):
        n, line, column = struct.unpack("<QII", self.read(address + 8, 16))
        return self.read(self.slots[address], n).decode(), line, column


def dst(body, start, offset):
    return start + offset + 4 + struct.unpack_from("<i", body, offset)[0]

# The two erase/approval paths and adjacent named approval all call this FDE.
CALLERS = (0x3be7871, 0x3be7dc1, 0x3be8d4d)
INDEX = "indexmap/src/map/core.rs"
HASH = "hashbrown-0.15.2/src/raw/mod.rs"
LOCATIONS = {
    0x05c: (0x647aaa8, HASH, 1677, 29),
    0x3a9: (0x647a850, INDEX, 59, 35),
    0x3be: (0x647a958, HASH, 89, 9),
    0x3c7: (0x647a940, HASH, 88, 9),
    0x3d0: (0x647a8c8, INDEX, 344, 56),
    0x3e5: (0x647aa90, HASH, 1606, 18),
    0x3fc: (0x647aa60, HASH, 2312, 9),
    0x40b: (0x647aa00, HASH, 2444, 22),
    0x414: (0x647aa78, HASH, 2314, 9),
    0x41d: (0x647a838, HASH, 1252, 9),
    0x42c: (0x647a880, INDEX, 527, 19),
}
# Caller offset -> called target (or GOT slot), target function, role,
# target FDE length, probe helper symbol length. The two lengths may differ.
FUNCTIONS = {
    0x25b: (0x43bd880, 0x43bd880, "17try_reserve_exact", 138, 138),
    0x28f: (0x43bd700, 0x43bd700, "13reserve_exact", 128, 128),
    0x2db: (0x64e63c8, 0x43bbe90, "8grow_one", 100, 38),
    0x39a: (0x64e63d0, 0x3ee2470, "14reserve_rehash", 1953, 1155),
    **dict.fromkeys((0x3b5, 0x3dc), (0x64df620, 0x1680cbf, "18panic_bounds_check", 61, 61)),
    **dict.fromkeys((0x3f3, 0x423), (0x64df520, 0x1681da0, "24panic_const_add_overflow", 25, 25)),
    **dict.fromkeys((0x402, 0x432), (0x64df848, 0x1681e40, "24panic_const_sub_overflow", 25, 25)),
    **dict.fromkeys((0x43f, 0x454, 0x469),
                    (0x392ffe0, 0x392ffe0, "BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop", 849, 773)),
    **dict.fromkeys((0x447, 0x45c, 0x477), (0x64df4c0, 0x1680cab, "16panic_in_cleanup", 20, 20)),
}
PLT = 0x471


def location_path(path, probe):
    if not probe:
        return "/home/ubuntu/hl/code_Mainnet/z_vendor/" + path
    vendor = ROOT / "src"
    if path == INDEX:
        return str(vendor / "node115-risk-spot-hold-release/vendor/indexmap-2.10.0/src/map/core.rs")
    return str(vendor / "node115-risk-spot-hold-reserve/vendor" / path)


def check_links(image, start, body, rows, names, frames, syms=None):
    probe = syms is not None
    require(len(body) == SIZE and frames.get(start) == END - START, "function extent")
    require({r["offset"] for r in rows} == set(LOCATIONS) | set(FUNCTIONS) | {PLT}, "field set")
    result = []
    for r in rows:
        off = r["offset"]
        ref = dst(body, start, off)
        kind = r["type"]
        why = f"wrong binding +{off:#x}"
        if off in LOCATIONS:
            target, path, line, column = LOCATIONS[off]
            require(kind == 2 and (probe or ref == target) and ref in image.slots, why)
            require(image.location(ref) == (location_path(path, probe), line, column), why)
            extra = dict(location=[path, line, column])
        elif off == PLT:
            target = 0x63f0a50
            require(kind == 4 and names[off] == "_Unwind_Resume" and (probe or ref == target), why)
            unwind(image.data, image.secs, ref)
            extra = dict(import_name=names[off])
        else:
            target, callee, role, target_len, probe_len = FUNCTIONS[off]
            indirect = target != callee
            require(kind == (9 if indirect else 4) and role in names[off], why)
            linked = image.slots.get(ref) if indirect else ref
            if probe:
                # Use the full mangled name selected by this particular object,
                # not merely the generic name or the callee length.
                require((names[off], linked, probe_len) in syms, why)
            else:
                require(ref == target and linked == callee and frames.get(linked) == target_len, why)
            extra = dict(probe_role=role, target_callee=hex(callee),
                         target_fde_length=target_len, probe_symbol_length=probe_len)
        result.append(dict(r, target_va=hex(target), **extra))
    return result


def negative(call, label):
    try:
        call()
    except ValueError:
        return
    raise ValueError("accepted corruption: " + label)


def check_destinations(image, start, body, rows, names, syms=None):
    frames = {f["start"]: f["end"] - f["start"] for f in eh_frame_records(image.data, image.secs)[1]}
    def check(candidate):
        return check_links(image, start, candidate, rows, names, frames, syms)
    links = check(body)
    for r in rows:
        bad = bytearray(body)
        bad[r["offset"]] ^= 1
        negative(lambda: check(bad), "displaced field")
    return links


def rebuild(directory):
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("CARGO_PROFILE_") and k not in
           ("CARGO_ENCODED_RUSTFLAGS", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "RUSTC")}
    env["RUSTFLAGS"] = "-C save-temps"
    subprocess.run(CARGO + ["--manifest-path", str(HERE / "probe/Cargo.toml"),
                            "--target-dir", str(directory)], check=True, env=env)
    out = directory / ARCH / "release"
    name, raw, rows, names = compiler_body(out)
    probe = Image((out / BINARY).read_bytes())
    syms = {(n, addr, length) for n, kind, sec, addr, length in
            symtab(probe.data, probe.secs, ".symtab", ".strtab") if kind == 2 and sec and length}
    va, = [a for n, a, length in syms if name == n and length == SIZE]
    linked = probe.read(va, SIZE)
    require(compare(raw, linked, rows)["relocation_qualified"], "link changed instructions")
    links = check_destinations(probe, va, linked, rows, names, syms)
    return raw, rows, names, linked, links

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="regenerate compiler section and stable report")
    args = parser.parse_args()
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == SHA, "wrong node")
    image = Image(data)
    for pc in CALLERS:
        call = image.read(pc, 5)
        require(call[0] == 0xe8 and dst(call, pc, 1) == START, "lost caller")
    target = image.read(START, SIZE)
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        first = rebuild(Path(tmp) / "a")
        require(first == rebuild(Path(tmp) / "b"), "two independent builds disagree")
    raw, rows, names, linked, links = first
    require(check_destinations(image, START, target, rows, names) == links, "callee drift")
    result = compare(raw, target, rows)
    require(result["relocation_qualified"] and result["raw_equal_bytes"] == 1037
            and result["equal_non_relocation_bytes"] == 1035, "unmatched compiler section")
    require(compare(linked, target, rows)["relocation_qualified"], "linked comparison")
    for index in range(len(rows)):
        require(not compare(raw, target, rows[:index] + rows[index+1:])["relocation_qualified"],
                "unnecessary mask")
    masked = {r["offset"] + j for r in rows for j in range(r["width"])}
    for i in range(SIZE):
        if i not in masked:
            bad = bytearray(raw)
            bad[i] ^= 1
            require(compare(bad, target, rows)["non_relocation_difference_offsets"] == [i],
                    "unmasked mutation")
    report = dict(target_sha256=SHA, target_body_sha256=digest(target), start=START, end=END,
                  callers=[hex(pc) for pc in CALLERS], source_body_sha256=digest(raw),
                  compiler=subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(),
                  cargo=CARGO, rustflags="-C save-temps", builds=2, comparison=result,
                  relocations=links, controls=dict(removed_masks=len(rows),
                  displaced_target_fields=len(rows), displaced_probe_fields_per_build=len(rows),
                  unmasked_mutations=SIZE - len(masked)))
    for path, content in [(HERE / "body.bin", raw),
                          (HERE / "records.json", (json.dumps(report, indent=2, sort_keys=True) + "\n").encode())]:
        if args.write:
            path.write_bytes(content)
        require(path.read_bytes() == content, "drift in " + path.name)
    print(json.dumps(dict(source=digest(raw), live_link=digest(linked), target=digest(target),
                          size=SIZE, unmasked=SIZE-len(masked), raw_equal=result["raw_equal_bytes"],
                          controls=report["controls"]), sort_keys=True))


if __name__ == "__main__":
    main()

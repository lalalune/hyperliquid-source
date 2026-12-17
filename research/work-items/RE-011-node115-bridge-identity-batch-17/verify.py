"""Recompile the validator set finalization vote step. Only its 25 RELA fields are masked."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, SIZE = 0x44d7f10, 1234
FLAGS = ["-C", "save-temps", "-C", "llvm-args=-import-instr-limit=70",
         "-C", "link-arg=-Wl,--unresolved-symbols=ignore-all"]
SLOT, CALL, DATA = 9, 4, 2
PLT_RESUME, CLEANUP_PANIC, RELEASE = 0x63f0a50, 0x1680cab, 0x3934540
# Offset, RELA type, addend, symbol fragment, role, destination observed in the target.
# For a GOT slot the destination is the function the slot holds.
EDGES = [
    (0x031, SLOT, -4, "validator", "validator", 0x36ca5b0),
    (0x0ad, SLOT, -4, "check", "set check", 0x364cc80),
    (0x0f7, SLOT, -4, "recorded", "recorded set", 0x36c7b30),
    (0x136, CALL, -4, "same", "member comparison", 0x392b930),
    (0x14d, CALL, -4, "release", "release recorded set", RELEASE),
    (0x1b2, CALL, -4, "vote", "vote", 0x3f0e920),
    (0x1be, DATA, 20, "FLAG", "lazy state", 0x64f01d8),
    (0x1dd, DATA, -4, "", "location 385:43", 0x648c400),
    (0x1f6, CALL, -4, "signatures", "signature pruning", 0x368a570),
    (0x211, SLOT, -4, "sdallocx", "free", 0x635de30),
    (0x2cc, CALL, -4, "release", "release checked set", RELEASE),
    (0x418, CALL, -4, "release", "release set", RELEASE),
    (0x434, DATA, -4, "FLAG", "lazy value", 0x64f01c0),
    (0x450, DATA, 20, "FLAG", "lazy state", 0x64f01d8),
    (0x457, DATA, -4, "", "closure vtable", 0x63fe250),
    (0x45e, DATA, -4, "", "location once.rs", 0x63fe278),
    (0x46e, SLOT, -4, "Once4call", "Once::call", 0x5c87d50),
    (0x483, CALL, -4, "release", "unwind release", RELEASE),
    (0x48b, SLOT, -4, "panic_in_cleanup", "cleanup panic", CLEANUP_PANIC),
    (0x49b, CALL, -4, "release", "unwind release", RELEASE),
    (0x4ad, CALL, -4, "release", "unwind release", RELEASE),
    (0x4b5, SLOT, -4, "panic_in_cleanup", "cleanup panic", CLEANUP_PANIC),
    (0x4c0, CALL, -4, "release", "unwind release", RELEASE),
    (0x4c8, CALL, -4, "_Unwind_Resume", "resume", PLT_RESUME),
    (0x4ce, SLOT, -4, "panic_in_cleanup", "cleanup panic", CLEANUP_PANIC),
]
LOCATIONS = {0x1dd: (b"l1/src/bridge2.rs", 385, 43),
             0x45e: (b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs", 219, 20)}


def build(tmp):
    """Every function section of every object that ThinLTO hands to the linker."""
    vendor = ROOT / "src/node-runtime/vendor"
    subprocess.run(["cargo", "+1.95.0", "--config", 'source.crates-io.replace-with="vendored"',
                    "--config", f'source.vendored.directory="{vendor}"', "rustc", "--release",
                    "--offline", "--locked", "--manifest-path", HERE / "Cargo.toml",
                    "--target-dir", tmp, "--lib", "--", *FLAGS], cwd=ROOT, check=True)
    found = {}
    for path in sorted((tmp / "release/deps").glob("finalize_set_probe.*.rcgu.o")):
        data = path.read_bytes()
        if data[:4] != b"\x7fELF":
            continue
        secs = sections(data)
        tables = {s["name"]: data[s["offset"]:s["offset"] + s["size"]] for s in secs}
        names, symbols = tables[".strtab"], []
        for at, info, _, sec, pos, size in struct.iter_unpack("<IBBHQQ", tables[".symtab"]):
            symbols.append((names[at:names.index(b"\0", at)].decode(), info & 15, sec, pos, size))
        for name, kind, sec, pos, size in symbols:
            if kind != 2 or not 0 < sec < len(secs):
                continue
            section = secs[sec]["name"]
            if size != secs[sec]["size"] or pos:
                continue
            rows = [(off, info & 0xffffffff, add, symbols[info >> 32][0]) for off, info, add in
                    struct.iter_unpack("<QQq", tables.get(".rela" + section, b""))]
            found.setdefault(name, []).append((tables[section], rows))
    return found


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == SHA, "artifact digest")
    bounds = {f["start"]: f["end"] for f in eh_frame_records(image)[1]}
    secs = {s["name"]: s for s in sections(image)}

    def read(va, size, section):
        sec = secs[section]
        delta = va - sec["address"]
        require(0 <= delta <= sec["size"] - size, "section extent")
        return image[sec["offset"] + delta:sec["offset"] + delta + size]

    table = read(secs[".rela.dyn"]["address"], secs[".rela.dyn"]["size"], ".rela.dyn")
    dynamic = {off: (info, add) for off, info, add in struct.iter_unpack("<QQq", table)}

    def pointer(va):
        info, add = dynamic[va]
        require(info == 8, "relative relocation")
        return add

    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        found = build(Path(tmp))
    name, = [n for n in found if "vote_finalized_validator_set" in n]
    (body, rela), = found[name]
    require(bounds[START] == START + SIZE, "FDE extent")
    target = read(START, SIZE, ".text")
    require(len(body) == SIZE and len(rela) == len(EDGES), "step shape")

    rows, callees = [], {}
    for (off, kind, add, symbol), (want, want_kind, want_add, part, role, dest) in zip(sorted(rela), EDGES):
        require((off, kind, add) == (want, want_kind, want_add) and part in symbol, "RELA " + role)
        require(body[off:off + 4] == bytes(4), "RELA input")
        seen = START + off + 4 + struct.unpack_from("<i", target, off)[0]
        if kind == SLOT:
            require(body[off - 2:off] == b"\xff\x15" and pointer(seen) == dest, "GOT slot " + role)
        else:
            require(seen == dest, "destination " + role)
        if kind == CALL:
            require(body[off - 1] == 0xe8, "direct call")
        if kind != DATA:
            require(callees.setdefault(symbol, dest) == dest, "one callee per symbol")
            require(dest in bounds or dest == PLT_RESUME, "callee boundary")
        if off in LOCATIONS:
            path, *place = LOCATIONS[off]
            size, *seen_place = struct.unpack("<QII", read(seen + 8, 16, ".data.rel.ro"))
            require(place == seen_place and size == len(path), "location line")
            require(read(pointer(seen), size, ".rodata") == path, "location file")
        rows.append(dict(offset=off, width=4, kind=kind, addend=add, role=role, observed_destination=seen))
    require(len(callees) == len(set(callees.values())), "distinct callees")
    by_role = {}
    for row in rows:
        by_role.setdefault(row["role"], set()).add(row["observed_destination"])
    lazy, = by_role["lazy value"]
    require(by_role["lazy state"] == {lazy + 24}, "lazy state follows its value")
    require(read(lazy + 24, 4, ".data") == struct.pack("<I", 3), "lazy state starts incomplete")

    result = compare(body, target, rows)
    require(result["relocation_qualified"] and not result["raw_equal"], "comparison")
    for i in range(len(rows)):
        require(not compare(body, target, rows[:i] + rows[i + 1:])["relocation_qualified"],
                "missing relocation undetected")
    masked = {r["offset"] + i for r in rows for i in range(4)}
    flips = sorted({i * (SIZE - 1) // 31 for i in range(32)} - masked)
    for off in flips:
        bad = bytearray(body)
        bad[off] ^= 1
        require(not compare(bad, target, rows)["relocation_qualified"], "undetected flip")

    report = dict(sha256=SHA, flags=FLAGS, rustc=subprocess.check_output(
        ["rustc", "+1.95.0", "--version"], text=True).strip(), records=[dict(
            start=START, end=START + SIZE, source_offset=0, source_body_sha256=digest(body),
            target_sha256=digest(target), relocations=rows, comparison=result,
            omissions_rejected=len(rows), flips_rejected=flips)])
    for path, data in [(HERE / "body.bin", body),
                       (HERE / "records.json", (json.dumps(report, indent=2) + "\n").encode())]:
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, path.name + " drift")
    print(SHA, f"{result['equal_non_relocation_bytes']}/{result['non_relocation_bytes']} outside RELA,",
          f"{result['raw_equal_bytes']}/{SIZE} raw; {len(rows)} omissions and {len(flips)} flips rejected")


if __name__ == "__main__":
    main()

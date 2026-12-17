"""Recompile both vote decision wrappers. Only their 14 RELA fields are masked."""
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
FLAGS = ["-C", "save-temps", "-C", "link-arg=-Wl,--unresolved-symbols=ignore-all"]
SLOT, CALL = 9, 4
MAP_DROP, RESUME = 0x3f46120, 0x63f0a50
# Symbol, start, size, calling state step, call site, recording callee, RELA offsets.
CASES = [
    ("vote_epoch", 0x3f0e920, 488, 0x44d7f10, 0x44d80c1, 0x368b9d0,
     [0x33, 0xe1, 0x117, 0x1a7, 0x1d6, 0x1de, 0x1e4]),
    ("vote_withdrawal", 0x3f0eb10, 618, 0x44d7b10, 0x44d7df5, 0x368c5b0,
     [0x33, 0x12f, 0x167, 0x1f7, 0x258, 0x260, 0x266]),
]
# The same roles in both bodies. Destinations were observed in the target.
ROLES = [(CALL, "record", "5calls", None), (SLOT, "free", "_rjem_sdallocx", 0x635de30),
         (CALL, "first map iterator", "dying_next", 0x3911120),
         (CALL, "second map iterator", "dying_next", 0x3909ff0),
         (CALL, "second map release", "drop_in_place", MAP_DROP),
         (CALL, "resume", "_Unwind_Resume", RESUME),
         (SLOT, "cleanup panic", "panic_in_cleanup", 0x1680cab)]


def build(tmp):
    subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
                    "--manifest-path", HERE / "Cargo.toml", "--target-dir", tmp, "--lib", "--", *FLAGS],
                   cwd=ROOT, check=True)
    found = {}
    for path in sorted((tmp / "release/deps").glob("vote_decision_probe.*.rcgu.o")):
        data = path.read_bytes()
        secs = sections(data)
        tables = {s["name"]: data[s["offset"]:s["offset"] + s["size"]] for s in secs}
        symbols = list(struct.iter_unpack("<IBBHQQ", tables[".symtab"]))
        strings = tables[".strtab"]

        def named(info):
            at, _, _, sec, _, _ = symbols[info >> 32]
            return strings[at:strings.index(b"\0", at)].decode() or secs[sec]["name"]

        for section, body in tables.items():
            key = section.removeprefix(".text.")
            if "drop_in_place" in section and "Map$LT$$LP$$RP$" in section and len(body) == 139:
                key = "map_drop"
            if section.startswith(".text.") and key in ("vote_epoch", "vote_withdrawal", "map_drop"):
                rows = [(off, info & 0xffffffff, add, named(info)) for off, info, add in
                        struct.iter_unpack("<QQq", tables[".rela" + section])]
                found.setdefault(key, (body, sorted(rows)))
    require(len(found) == 3, "probe symbols")
    return found


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == SHA, "artifact digest")
    bounds = {f["start"]: f["end"] for f in eh_frame_records(image)[1]}
    secs = {s["name"]: s for s in sections(image)}

    def table(name):
        return image[secs[name]["offset"]:secs[name]["offset"] + secs[name]["size"]]

    text, base = table(".text"), secs[".text"]["address"]
    dynamic = {off: (info, add) for off, info, add in struct.iter_unpack("<QQq", table(".rela.dyn"))}

    def branch(site):
        require(text[site - base] == 0xe8, "direct call")
        return site + 5 + struct.unpack_from("<i", text, site + 1 - base)[0]

    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        found = build(Path(tmp))

    # The compiled release of the second map is itself the body at its call target.
    body, rela = found["map_drop"]
    require(bounds[MAP_DROP] == MAP_DROP + len(body), "map release extent")
    require(compare(body, text[MAP_DROP - base:MAP_DROP - base + len(body)],
                    [dict(offset=o, kind=k, addend=a) for o, k, a, _ in rela])["relocation_qualified"],
            "map release body")

    objects, records = bytearray(), []
    for name, start, size, caller, site, recorder, offsets in CASES:
        require(bounds[start] == start + size, "FDE extent")
        require(caller < site < bounds[caller] and branch(site) == start, "state step edge")
        body, rela = found[name]
        target = text[start - base:start - base + size]
        require(len(body) == size and [r[0] for r in rela] == offsets, "body shape")
        rows, callees = [], {}
        for (off, kind, add, symbol), (want, role, part, dest) in zip(rela, ROLES):
            dest = recorder if dest is None else dest
            require(kind == want and add == -4 and part in symbol and body[off:off + 4] == bytes(4),
                    "RELA " + role)
            seen = start + off + 4 + struct.unpack_from("<i", target, off)[0]
            if kind == SLOT:
                require(body[off - 2:off] == b"\xff\x15" and dynamic[seen] == (8, dest), "GOT slot " + role)
            else:
                require(body[off - 1] == 0xe8 and seen == dest, "destination " + role)
            require(dest in bounds or dest == RESUME, "callee boundary")
            callees[symbol] = dest
            rows.append(dict(offset=off, width=4, kind=kind, addend=add, role=role, observed_destination=seen))
        require(len(callees) == len(set(callees.values())) == 7, "distinct callees")
        result = compare(body, target, rows)
        require(result["relocation_qualified"] and not result["raw_equal"], "comparison")
        for i in range(len(rows)):
            require(not compare(body, target, rows[:i] + rows[i + 1:])["relocation_qualified"],
                    "missing relocation undetected")
        masked = {r["offset"] + i for r in rows for i in range(4)}
        flips = sorted({i * (size - 1) // 23 for i in range(24)} - masked)
        for off in flips:
            bad = bytearray(body)
            bad[off] ^= 1
            require(not compare(bad, target, rows)["relocation_qualified"], "undetected flip")
        records.append(dict(start=start, end=start + size, source_offset=len(objects),
                            source_body_sha256=digest(body), target_sha256=digest(target), relocations=rows,
                            comparison=result, omissions_rejected=len(rows), flips_rejected=flips))
        objects.extend(body)

    report = dict(sha256=SHA, flags=FLAGS, rustc=subprocess.check_output(
        ["rustc", "+1.95.0", "--version"], text=True).strip(), records=records)
    for path, data in [(HERE / "bodies.bin", bytes(objects)),
                       (HERE / "records.json", (json.dumps(report, indent=2) + "\n").encode())]:
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, path.name + " drift")
    for r in records:
        c = r["comparison"]
        print(hex(r["start"]), f"{c['equal_non_relocation_bytes']}/{c['non_relocation_bytes']} outside RELA,",
              f"{c['raw_equal_bytes']}/{c['bytes']} raw, {len(r['flips_rejected'])} flips rejected")


if __name__ == "__main__":
    main()

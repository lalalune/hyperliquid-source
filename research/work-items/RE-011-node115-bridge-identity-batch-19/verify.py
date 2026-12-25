"""Recompile the member comparison 0x392b930. Only its six RELA fields are masked."""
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
FLAGS = ["-C", "save-temps"]
START, SIZE = 0x392b930, 1264
# State steps that call the comparison, with the call site.
CALLERS = [(0x44d69f0, 0x44d6eee), (0x44d7f10, 0x44d8045)]
PC32, SLOT = 2, 9
UNWRAP_SLOT, UNWRAP = 0x64df830, 0x1680c10


def remap_std():
    """Keep std paths at /rustc/COMMIT/ (as in 115) when the toolchain has rust-src installed."""
    sysroot = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()
    info = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True)
    commit = next(line.split()[1] for line in info.splitlines() if line.startswith("commit-hash:"))
    return "--remap-path-prefix=%s/lib/rustlib/src/rust=/rustc/%s" % (sysroot, commit)


def build(tmp):
    """The comparison body, its RELA rows, and each panic location as (file, line, column)."""
    subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
                    "--manifest-path", HERE / "Cargo.toml", "--target-dir", tmp, "--lib", "--", *FLAGS, remap_std()],
                   cwd=ROOT, check=True)
    found = []
    for path in sorted((tmp / "release/deps").glob("member_equality_probe.*.rcgu.o")):
        data = path.read_bytes()
        secs = sections(data)

        def content(sec):
            return data[sec["offset"]:sec["offset"] + sec["size"]]

        by_name = {s["name"]: s for s in secs}
        symbols = list(struct.iter_unpack("<IBBHQQ", content(by_name[".symtab"])))
        strings = content(by_name[".strtab"])

        def rela(name):
            return sorted(struct.iter_unpack("<QQq", content(by_name[".rela" + name])))

        def named(info):
            at = symbols[info >> 32][0]
            return strings[at:strings.index(b"\0", at)].decode()

        def location(info, addend):
            """Follow one reference to a Location and its file name."""
            _, _, _, index, value, _ = symbols[info >> 32]
            sec, at = secs[index], value + addend
            length, line, column = struct.unpack_from("<QII", content(sec), at + 8)
            (_, to, add), = [r for r in rela(sec["name"]) if r[0] == at]
            _, _, _, index, value, _ = symbols[to >> 32]
            return content(secs[index])[value + add:value + add + length].decode(), line, column

        for sec in secs:
            if sec["name"].startswith(".text.") and "PartialEq" in sec["name"] and sec["size"] > 1000:
                rows = []
                for off, info, add in rela(sec["name"]):
                    kind = info & 0xffffffff
                    rows.append((off, kind, add,
                                 location(info, add + 4) if kind == PC32 else named(info)))
                found.append((content(sec), rows))
    require(len(found) == 1, "one comparison body")
    return found[0]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == SHA, "artifact digest")
    bounds = {f["start"]: f["end"] for f in eh_frame_records(image)[1]}
    secs = {s["name"]: s for s in sections(image)}

    def read(address, size):
        sec, = [s for s in secs.values() if s["name"] not in (".tbss", ".bss")
                and s["address"] and s["address"] <= address < s["address"] + s["size"]]
        at = sec["offset"] + address - sec["address"]
        return image[at:at + size]

    dyn = secs[".rela.dyn"]
    dynamic = {off: (info, add) for off, info, add in
               struct.iter_unpack("<QQq", image[dyn["offset"]:dyn["offset"] + dyn["size"]])}

    def target_location(address):
        length, line, column = struct.unpack("<QII", read(address + 8, 16))
        info, name = dynamic[address]
        require(info == 8, "location relocation")
        return read(name, length).decode(), line, column

    require(bounds[START] == START + SIZE, "FDE extent")
    for caller, site in CALLERS:
        call = read(site, 5)
        require(caller < site < bounds[caller] and call[0] == 0xe8
                and site + 5 + struct.unpack_from("<i", call, 1)[0] == START, "state step edge")

    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        body, rela = build(Path(tmp))
    target = read(START, SIZE)
    require(len(body) == SIZE and len(rela) == 6, "body shape")
    rows = []
    for off, kind, add, meaning in rela:
        seen = START + off + 4 + struct.unpack_from("<i", target, off)[0]
        require(add == -4 and body[off:off + 4] == bytes(4), "RELA field")
        if kind == PC32:
            # File, line and column come from the compiled object, not from the target.
            require(target_location(seen) == meaning, "panic location")
            role = "{}:{}:{}".format(*meaning)
        else:
            require(kind == SLOT and "unwrap_failed" in meaning and body[off - 2:off] == b"\xff\x15"
                    and seen == UNWRAP_SLOT and dynamic[seen] == (8, UNWRAP), "unwrap slot")
            role = "unwrap failure"
        rows.append(dict(offset=off, width=4, kind=kind, addend=add, role=role, observed_destination=seen))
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

    record = dict(start=START, end=START + SIZE, source_offset=0, source_body_sha256=digest(body),
                  target_sha256=digest(target), relocations=rows, comparison=result,
                  omissions_rejected=len(rows), flips_rejected=flips)
    report = dict(sha256=SHA, flags=FLAGS, rustc=subprocess.check_output(
        ["rustc", "+1.95.0", "--version"], text=True).strip(), records=[record])
    for path, data in [(HERE / "bodies.bin", bytes(body)),
                       (HERE / "records.json", (json.dumps(report, indent=2) + "\n").encode())]:
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, path.name + " drift")
    print(hex(START), f"{result['equal_non_relocation_bytes']}/{result['non_relocation_bytes']} outside RELA,",
          f"{result['raw_equal_bytes']}/{SIZE} raw, {len(rows)} omissions and {len(flips)} flips rejected")
    for row in rows:
        print(hex(row["offset"]), hex(row["observed_destination"]), row["role"])


if __name__ == "__main__":
    main()

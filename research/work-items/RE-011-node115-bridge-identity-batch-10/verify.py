"""Rebuild Bridge2 tracker field writers and verify their calls and literals."""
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
FIELDS = {
    "withdrawal_signatures": 0x80,
    "withdrawal_finalized_votes": 0xb8,
    "validator_set_signatures": 0xf0,
    "validator_set_finalized_votes": 0x128,
}
# Parent bounds, first field call, string writer, field helpers and observed value edges.
COPIES = [
    (0x291e600, 0x291ea40, 0x291e8e5, 0x25e8750,
     [0x293e660, 0x2940ff0, 0x293e600, 0x293d430],
     [0x28a8ea0, 0x28a7a80, 0x28a6990, 0x28a81d0]),
    (0x44d2370, 0x44d279a, 0x44d2658, 0x41c6110,
     [0x44fb690, 0x44f7b50, 0x44f78f0, 0x44f85b0],
     [0x3683980, 0x3683bd0, 0x36842c0, 0x3685e30]),
    (0x5afb950, 0x5afbd84, 0x5afbc35, 0x57cf860,
     [0x5b6b190, 0x5b68d80, 0x5b68ec0, 0x5b69340],
     [0x5370490, 0x5370950, 0x53735b0, 0x5371b90]),
]
FLAGS = ["--edition=2021", "--crate-type=rlib", "--emit=obj", "-C", "opt-level=3",
         "-C", "overflow-checks=yes", "-C", "codegen-units=1"]


def compile_fields(tmp):
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                    "--manifest-path", "src/bridge/Cargo.toml", "--target-dir", tmp],
                   cwd=ROOT, check=True)
    lib = tmp / "release"
    obj = tmp / "probe.o"
    subprocess.run(["rustc", "+1.95.0", *FLAGS, "--extern", f"bridge={lib}/libbridge.rlib",
                    "-L", f"dependency={lib}/deps", HERE / "probe.rs", "-o", obj], check=True)
    data = obj.read_bytes()
    secs = sections(data)
    tables = {s["name"]: data[s["offset"]:s["offset"] + s["size"]] for s in secs}
    symbols = list(struct.iter_unpack("<IBBHQQ", tables[".symtab"]))
    found = {}
    for field in FIELDS:
        name = ".text." + field
        idx, = [i for i, s in enumerate(secs) if s["name"] == name]
        body = tables[name]
        require(len(body) == 92 and any(info & 15 == 2 and sec == idx and pos == 0
                and size == len(body) for _, info, _, sec, pos, size in symbols), "symbol extent")
        rows = []
        for off, info, add in struct.iter_unpack("<QQq", tables[".rela" + name]):
            _, _, _, section, pos, _ = symbols[info >> 32]
            dest = secs[section]["name"]
            if dest.startswith(".rodata."):
                require(tables[dest] == field.encode(), "compiler field name")
                role = "literal"
            elif "3key17h" in dest:
                role = "string"
            elif "5value17h" in dest:
                role = "tracker"
            else:
                raise ValueError(dest)
            require(pos == 0 and add == -4 and body[off:off+4] == bytes(4), "RELA input")
            rows.append(dict(offset=off, width=4, kind=info & 0xffffffff, addend=add, role=role))
        require([(r["offset"], r["kind"], r["role"]) for r in rows] ==
                [(20, 2, "literal"), (36, 4, "string"), (61, 4, "tracker")], "RELA layout")
        found[field] = body, rows
    return found


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == SHA, "artifact digest")
    bounds = {f["start"]: f["end"] for f in eh_frame_records(image)[1]}
    secs = {s["name"]: s for s in sections(image)}

    def read(va, size, section=".text"):
        sec = secs[section]
        delta = va - sec["address"]
        require(0 <= delta <= sec["size"] - size, "section extent")
        start = sec["offset"] + delta
        return image[start:start+size]

    def edge(site, opcode):
        require(read(site, 1) == bytes([opcode]), "edge opcode")
        return site + 5 + struct.unpack("<i", read(site + 1, 4))[0]

    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        fields = compile_fields(Path(tmp))
    report = dict(sha256=SHA, flags=FLAGS, rustc=subprocess.check_output(
        ["rustc", "+1.95.0", "--version"], text=True).strip(), records=[])
    objects = b"".join(body for body, _ in fields.values())
    for parent, end, first, string, wrappers, values in COPIES:
        require(bounds[parent] == end and string in bounds, "caller or string writer")
        for i, (name, state_offset) in enumerate(FIELDS.items()):
            start, value = wrappers[i], values[i]
            site = first + [0, 28, 84, 112][i]
            require(parent <= site - 13 and site + 5 <= end and edge(site, 0xe8) == start
                    and read(site - 13, 7) == bytes.fromhex("498d96") + struct.pack("<I", state_offset),
                    "wrong tracker member")
            require(bounds[start] == start + 92 and bounds[value] - value == (585 if i < 2 else 600),
                    "field or tracker extent")
            body, rows = fields[name]
            target = read(start, len(body))
            literal = start + 24 + struct.unpack_from("<i", target, 20)[0]
            key = read(literal, len(name), ".rodata")
            require(key == name.encode() and edge(start + 35, 0xe8) == string
                    and edge(start + 60, 0xe9) == value, "wrong target binding")
            result = compare(body, target, rows)
            require(result["relocation_qualified"], "instruction mismatch")
            flips = [14, 25, 46, 60, 73]
            for offset in flips:
                bad = bytearray(body)
                bad[offset] ^= 1
                require(not compare(bad, target, rows)["relocation_qualified"], "missed mutation")
            for j in range(len(rows)):
                require(not compare(body, target, rows[:j] + rows[j+1:])["relocation_qualified"],
                        "missing relocation undetected")
            report["records"].append(dict(
                field=name, state_offset=state_offset, caller=parent, site=site, start=start,
                end=bounds[start], literal=literal, string=string, tracker=value,
                tracker_end=bounds[value], source_offset=i * len(body), source_body_sha256=digest(body),
                target_sha256=digest(target), relocations=rows, comparison=result,
                rejected_flips=flips, missing_relocations_rejected=len(rows)))
    for path, data in [(HERE / "bodies.bin", objects),
                       (HERE / "records.json", (json.dumps(report, indent=2) + "\n").encode())]:
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, path.name + " drift")
    print(SHA, "12/12 qualified, 960 unmasked bytes equal, 60 flips and 36 omitted fields rejected")


if __name__ == "__main__":
    main()

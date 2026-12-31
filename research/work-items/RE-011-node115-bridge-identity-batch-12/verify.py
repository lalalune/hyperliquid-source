"""Rebuild the finished withdrawal map field with all three wrapper bodies withheld."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PREVIOUS = HERE.parent / "RE-011-node115-bridge-identity-batch-11"
spec = importlib.util.spec_from_file_location("trackers", PREVIOUS / "verify.py")
trackers = importlib.util.module_from_spec(spec)
spec.loader.exec_module(trackers)
from byte_progress import compare, digest, require
from elf_index import sections
from fde_extents import eh_frame_records

KEY = b"finished_withdrawal_to_time"
FLAGS = trackers.fields.FLAGS


def compile_field(tmp):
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
    name = ".text.finished"
    idx, = [i for i, s in enumerate(secs) if s["name"] == name]
    body = tables[name]
    require(len(body) == 298 and any(info & 15 == 2 and sec == idx and pos == 0
            and size == len(body) for _, info, _, sec, pos, size in symbols), "symbol extent")
    rows = []
    for off, info, add in struct.iter_unpack("<QQq", tables[".rela" + name]):
        _, _, _, section, pos, _ = symbols[info >> 32]
        dest = secs[section]["name"]
        if dest.startswith(".rodata.") and tables[dest] == KEY:
            role = "literal"
        elif "3key17h" in dest:
            role = "string"
        elif "5value17h" in dest:
            role = "pairs"
        else:
            raise ValueError(dest)
        require(pos == 0 and add == -4, "symbol or addend")
        rows.append(dict(offset=off, width=4, kind=info & 0xffffffff, addend=add, role=role))
    require([(r["offset"], r["kind"], r["role"]) for r in rows] ==
            [(33, 2, "literal"), (55, 4, "string"), (282, 4, "pairs")], "RELA layout")
    return body, rows


def predict(text, base, rodata, robase, bounds):
    def call(site):
        return base + trackers.relative(text, site-base+1) if text[site-base] == 0xe8 else None

    wrappers = []
    for parent, first, dvs in trackers.PARENTS:
        site = first + 56
        start = call(site)
        require(site + 5 <= bounds[parent] and bounds[start] == start + 298
                and text[site-base-13:site-base-6] == bytes.fromhex("498d96a0010000"),
                "owner +0x1a0 field call")
        wrappers.append((parent, site, start, dvs))
        text[start-base:start-base+298] = bytes(298)
    require(len(set(w[2] for w in wrappers)) == 3, "missing copy")
    predictions = []
    for parent, site, start, dvs in wrappers:
        pool = base + trackers.relative(text, dvs-base+3)
        prefix = b"dvslfdwithdrawal_signatureswithdrawal_finalized_votes"
        pos = pool - robase
        require(rodata[pos:pos+len(prefix)+len(KEY)] == prefix + KEY, "literal group")
        string, array = call(parent+0x89), call(parent+0x64)
        require(string in bounds and array in bounds, "parent writers")
        candidates = []
        for entry, end in bounds.items():
            size = end - entry
            if size not in (1445, 1629) or not base <= entry < end <= base + len(text):
                continue
            large = size == 1629
            if not any(call(entry+i) == array for i in ((0x9f,) if large else (0xa8, 0xa9))):
                continue
            children = [call(entry+i) for i in ((0x218, 0x2f9, 0x3ed) if large
                                                else (0x208, 0x2d1, 0x3c2))]
            if all(x in bounds and bounds[x]-x == n for x, n in zip(children, [553, 298, 298])):
                candidates.append((entry, children))
        (pairs, children), = candidates
        predictions.append(dict(parent=parent, site=site, start=start, end=bounds[start],
                                array=array, children=children, pairs_end=bounds[pairs],
                                bindings=dict(literal=pool+len(prefix), string=string, pairs=pairs)))
    return predictions


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    sha = digest(image)
    require(sha == trackers.fields.SHA, "wrong target")
    bounds = {f["start"]: f["end"] for f in eh_frame_records(image)[1]}
    secs = {s["name"]: s for s in sections(image)}

    def section(name):
        s = secs[name]
        return image[s["offset"]:s["offset"]+s["size"]], s["address"]

    text, base = section(".text")
    records = predict(bytearray(text), base, *section(".rodata"), bounds)
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        body, rows = compile_field(Path(tmp))
    linked = bytearray()
    for rec in records:
        start, bindings = rec["start"], rec["bindings"]
        placed = trackers.place(body, rows, start, bindings)
        target = text[start-base:rec["end"]-base]
        raw, result = compare(body, target, rows), compare(placed, target, [])
        require(raw["relocation_qualified"] and result["raw_equal"], f"mismatch at {start:#x}")
        for role in bindings:
            shifted = {**bindings, role: bindings[role]+1}
            require(trackers.place(body, rows, start, shifted) != target, "shift undetected")
        flips = [0x1b, 0x26, 0x44, 0x4d, 0x97, 0xc3, 0xe2]
        for offset in flips:
            bad = bytearray(body)
            bad[offset] ^= 1
            require(not compare(bad, target, rows)["relocation_qualified"], "missed mutation")
        rec.update(placed_offset=len(linked), placed_sha256=digest(placed), object_comparison=raw,
                   comparison=result, shifts_rejected=3, flips_rejected=flips)
        linked.extend(placed)
    report = dict(sha256=sha, flags=FLAGS, rustc=subprocess.check_output(
        ["rustc", "+1.95.0", "--version"], text=True).strip(), source_sha256=digest(body),
        relocations=rows, functions=records)
    for path, data in [(HERE / "object.bin", body), (HERE / "placed.bin", linked),
                       (HERE / "records.json", (json.dumps(report, indent=2, sort_keys=True) + "\n").encode())]:
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, path.name + " drift")
    print(sha, "3/3 raw equal, 894 bytes, 9 shifts and 21 code mutations rejected")


if __name__ == "__main__":
    main()

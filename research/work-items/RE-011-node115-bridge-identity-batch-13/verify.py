"""Rebuild the pruned block number field with both specialized bodies withheld."""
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

KEY = b"last_pruned_deposit_block_number"
FLAGS = trackers.fields.FLAGS


def compile_field(tmp):
    vendor = ROOT / "src/node-runtime/vendor"
    subprocess.run(["cargo", "+1.95.0", "--config", 'source.crates-io.replace-with="vendored"',
                    "--config", f'source.vendored.directory="{vendor}"', "rustc", "--release",
                    "--offline", "--locked", "--manifest-path", HERE / "Cargo.toml",
                    "--target-dir", tmp, "--lib", "--", "--emit=obj", *FLAGS[3:]],
                   cwd=ROOT, check=True)
    obj, = (tmp / "release/deps").glob("bridge_pruned_field-*.o")
    data = obj.read_bytes()
    secs = sections(data)
    tables = {s["name"]: data[s["offset"]:s["offset"] + s["size"]] for s in secs}
    symbols = list(struct.iter_unpack("<IBBHQQ", tables[".symtab"]))
    name, = [name for name in tables if name.startswith(".text.") and "6pruned17h" in name]
    idx, = [i for i, s in enumerate(secs) if s["name"] == name]
    body = tables[name]
    require(len(body) == 145 and any(info & 15 == 2 and sec == idx and pos == 0
            and size == len(body) for _, info, _, sec, pos, size in symbols), "symbol extent")
    rows = []
    for off, info, add in struct.iter_unpack("<QQq", tables[".rela" + name]):
        _, _, _, section, pos, _ = symbols[info >> 32]
        dest = secs[section]["name"]
        if dest.startswith(".rodata.") and tables[dest] == KEY:
            role = "literal"
        elif "3key17h" in dest:
            role = "string"
        elif "4uint17h" in dest:
            role = "integer"
        else:
            raise ValueError(dest)
        require(pos == 0 and add == -4, "symbol or addend")
        rows.append(dict(offset=off, width=4, kind=info & 0xffffffff, addend=add, role=role))
    require([(r["offset"], r["kind"], r["role"]) for r in rows] ==
            [(33, 2, "literal"), (55, 4, "string"), (80, 4, "integer")], "RELA layout")
    return body, rows


def predict(text, base, rodata, robase, bounds):
    def call(site):
        return base + trackers.relative(text, site-base+1) if text[site-base] == 0xe8 else None

    wrappers = []
    for parent, first, _ in trackers.PARENTS[1:]:
        site = first + 0xb4
        start = call(site)
        require(site + 5 <= bounds[parent] and bounds[start] == start + 145
                and text[site-base-13:site-base-6] == bytes.fromhex("498b96d0010000"),
                "owner +0x1d0 scalar")
        wrappers.append((parent, site, start))
        text[start-base:start-base+145] = bytes(145)
    require(len({w[2] for w in wrappers}) == 2, "missing copy")

    # The first parent passes the same name explicitly to a general field writer.
    lea = 0x291e993 - base
    require(text[lea-7:lea+3] == bytes.fromhex("4d8b86d0010000488d15")
            and text[lea+10:lea+15] == bytes.fromhex("b920000000"), "general field")
    literal = base + trackers.relative(text, lea+3)
    require(rodata[literal-robase:literal-robase+len(KEY)] == KEY, "pruned key")
    predictions = []
    for parent, site, start in wrappers:
        sibling_site = site - 28
        balance = call(sibling_site)
        require(bounds[balance] == balance + 133 and
                text[sibling_site-base-25:sibling_site-base-15] ==
                bytes.fromhex("4d8b86c8010000488d15"), "balance field")
        name = base + trackers.relative(text, sibling_site-base-15)
        require(rodata[name-robase:name-robase+3] == b"bal", "balance key")
        string, integer = call(balance+0x2d), call(balance+0x43)
        require(string == call(parent+0x89) and string in bounds and integer in bounds,
                "sibling writers")
        predictions.append(dict(parent=parent, site=site, start=start, end=bounds[start],
                                balance=balance, sibling_site=sibling_site, literal_site=base+lea,
                                bindings=dict(literal=literal, string=string, integer=integer)))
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
        flips = [0x1b, 0x29, 0x44, 0x5c, 0x62, 0x70, 0x84]
        for offset in flips:
            bad = bytearray(body)
            bad[offset] ^= 1
            require(not compare(bad, target, rows)["relocation_qualified"], "missed mutation")
        rec.update(placed_offset=len(linked), placed_sha256=digest(placed), object_comparison=raw,
                   comparison=result, shifts_rejected=3, flips_rejected=flips)
        linked.extend(placed)
    report = dict(sha256=sha, flags=FLAGS[3:], rustc=subprocess.check_output(
        ["rustc", "+1.95.0", "--version"], text=True).strip(), source_sha256=digest(body),
        relocations=rows, functions=records)
    for path, data in [(HERE / "object.bin", body), (HERE / "placed.bin", linked),
                       (HERE / "records.json", (json.dumps(report, indent=2, sort_keys=True) + "\n").encode())]:
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, path.name + " drift")
    print(sha, "2/2 raw equal, 290 bytes, 6 shifts and 14 code mutations rejected")


if __name__ == "__main__":
    main()

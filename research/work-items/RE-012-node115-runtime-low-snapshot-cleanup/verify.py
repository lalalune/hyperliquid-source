"""RE-012 #3927. Compare runtime snapshot cleanup and both levels of its callees."""
import argparse
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
storage = runpy.run_path(str(HERE.parent / "RE-009-i3910-a-snapshot-vectors/verify.py"))
Image, rel32, sha = storage["Image"], storage["rel32"], storage["sha"]
from byte_progress import compare, require
from fde_extents import eh_frame_records

BATCHES = {0x2ABF7D0: 0x2A94460, 0x2CA35B0: 0x2C82F30}
ENTRY, RECORD = 0x230BBB0, 0x230AF10
TARGETS = {"Batch": list(BATCHES), "Entry": [ENTRY], "Record": [RECORD]}
FREE, PANIC, RESUME = "_rjem_sdallocx", "panic_in_cleanup", "_Unwind_Resume"
BINDINGS = {**storage["BINDINGS"], "Entry": (ENTRY, ENTRY), "Record": (RECORD, RECORD)}
# Offset of first displacement byte, opcode and required symbol.
FIELDS = {
    "Batch": [(47, "488b2d", FREE), (75, "e8", "Record"), (164, "ff25", FREE),
              (208, "e8", "Entry"), (236, "ff15", FREE), (244, "e8", RESUME),
              (250, "ff15", PANIC)],
    "Entry": [(15, "0f80", "Record"), (21, "0f83", "Record"),
              (47, "ff15", FREE), (56, "e9", "Record")],
    "Record": [(30, "ff15", FREE), (51, "ff15", FREE), (97, "e8", "Record"),
               (129, "ff15", FREE), (164, "ff25", FREE), (209, "e8", "Record"),
               (240, "e8", RESUME), (258, "ff15", FREE), (279, "ff15", FREE),
               (287, "e8", RESUME), (293, "ff15", PANIC)],
}
SIZES = {"Batch": 254, "Entry": 60, "Record": 297}
COMMAND = ["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
           "--manifest-path", str((HERE / "Cargo.toml").relative_to(ROOT)),
           "--", "-Clink-arg=-Wl,--emit-relocs"]


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        env = dict(os.environ, CARGO_HOME=tmp + "/home", CARGO_TARGET_DIR=tmp + "/build")
        subprocess.run(COMMAND, cwd=ROOT, env=env, check=True)
        return Image(Path(tmp) / "build/release/runtime-cleanup")


def frame(image, pc, key):
    f = image.frames[pc]
    require(f["end"] == pc + SIZES[key], "wrong FDE extent")
    n = int.from_bytes(image.read(".eh_frame", f["fde"], 4), "little") + 4
    raw = image.read(".eh_frame", f["fde"], n)
    aug = 0 if key == "Entry" else 4
    require(raw[16] == aug and bool(f["lsda"]) == bool(aug), "augmentation")
    lsda = b""
    if aug:
        length = 28 if key == "Batch" else 24
        lsda = image.read(".gcc_except_table", f["lsda"], length)
        require(lsda[:3] == bytes([255, 155, length - 3]), "LSDA format")
    return dict(**f, raw=raw.hex(), cfi=raw[17+aug:].rstrip(b"\0").hex(), lsda_bytes=lsda.hex())


def destinations(image, body, pc, key, refs, target=False):
    require(len(refs) == len(FIELDS[key]), "field count")
    for ref, (off, op, name) in zip(refs, FIELDS[key]):
        opcode = bytes.fromhex(op)
        kind = 9 if name in (FREE, PANIC) else 4
        require((ref["offset"], ref["kind"], ref["addend"], ref["name"]) ==
                (off, kind, -4, name), "unexpected RELA")
        require(body[off-len(opcode):off] == opcode, "instruction class")
        addr = rel32(body, pc, off)
        dest = addr if name in TARGETS else image.resolve(addr, name)
        if target:
            require((addr, dest) == BINDINGS[name], "node destination")
        else:
            require(dest == (RESUME if name == RESUME else ref["symbol_va"]), "linked destination")
        prefix = "target" if target else "compiled"
        ref[prefix + "_address"] = addr
        ref[prefix + "_destination"] = dest


def symbols(image):
    found = {}
    for i in range(image.sections[".symtab"]["size"] // 24):
        name, va, size, kind = image.symbol(i)
        if kind != 2 or "drop_in_place" not in name or "runtime_cleanup.." not in name:
            continue
        key, = [k for k in TARGETS if ".." + k + "$GT$" in name]
        require(key not in found and size == SIZES[key], "ambiguous symbol or wrong size")
        found[key] = (name, va)
    require(found.keys() == TARGETS.keys(), "missing glue")
    return found


def references(image, syms, pc, size):
    refs = []
    aliases = {name: key for key, (name, _) in syms.items()}
    for site, info, add in image.relas(".rela.text"):
        if pc <= site < pc + size:
            raw, value, _, _ = image.symbol(info >> 32)
            name = PANIC if raw.endswith("16panic_in_cleanup") else aliases.get(raw, raw)
            refs.append(dict(offset=site-pc, kind=info & 0xffffffff, addend=add,
                             name=name, symbol=raw, symbol_va=value))
            if name in syms:
                require(syms[name][1] == value, "wrong local symbol")
    return sorted(refs, key=lambda r: r["offset"])


def check(left, right, row):
    key = row["key"]
    require(len(left) == len(right) == SIZES[key], "extent")
    refs = row["relocations"]
    require(len(refs) == len(FIELDS[key]), "count")
    for r, (off, op, name) in zip(refs, FIELDS[key]):
        kind = 9 if name in (FREE, PANIC) else 4
        require((r["offset"], r["kind"], r["name"], r["addend"]) ==
                (off, kind, name, -4), "field")
        require(rel32(left, row["compiled_va"], off) == r["compiled_address"], "compiled operand")
        require(rel32(right, row["start"], off) == BINDINGS[name][0], "node operand")
    result = compare(left, right, refs)
    require(result["relocation_qualified"], "code difference")
    return result


def controls(left, right, row):
    for side in range(2):
        for i in range(len(left)):
            pair = [bytearray(left), bytearray(right)]
            pair[side][i] ^= 1
            try:
                check(*pair, row)
            except ValueError:
                continue
            raise ValueError(f"mutation accepted at {side}/{i}")
    return 2 * len(left)


def audit(image, node):
    syms = symbols(image)
    excerpts = bytearray()
    records = []
    for key, targets in TARGETS.items():
        name, va = syms[key]
        size = SIZES[key]
        left = image.read(".text", va, size)
        src = frame(image, va, key)
        for pc in targets:
            right = node.read(".text", pc, size)
            dst = frame(node, pc, key)
            require(all(src[k] == dst[k] for k in ("cfi", "lsda_bytes")), "unwind mismatch")
            refs = references(image, syms, va, size)
            destinations(image, left, va, key, refs)
            destinations(node, right, pc, key, refs, target=True)
            row = dict(key=key, start=pc, end=pc+size, symbol=name, compiled_va=va,
                       source_offset=len(excerpts), source_body_sha256=sha(left),
                       target_body_sha256=sha(right), raw_target=right.hex(),
                       compiled_frame=src, target_frame=dst, relocations=refs)
            if key == "Batch":
                parent = BATCHES[pc]
                require(node.frames[parent]["end"] == parent + 313, "parent FDE")
                code = node.read(".text", parent, 313)
                for off, dest in [(0x5b, RECORD), (0xd7, pc), (0x100, ENTRY)]:
                    require(code[off-1] == 0xe8 and rel32(code, parent, off) == dest, "parent call")
                row.update(caller=parent, caller_sha256=sha(code))
            row["comparison"] = check(left, right, row)
            row["mutations_rejected"] = controls(left, right, row)
            records.append(row)
        excerpts.extend(left)
    for im, field in [(image, "compiled_va"), (node, "start")]:
        addresses = {r[field] for r in records}
        frames = [f for f in eh_frame_records(im.data)[1] if f["start"] in addresses]
        require(len(frames) == len(addresses), "duplicate FDE")
    return records, bytes(excerpts)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--record", action="store_true")
    args = parser.parse_args()
    version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    require(version == "rustc 1.95.0 (59807616e 2026-04-14)", "compiler")
    (ROOT / "work").mkdir(exist_ok=True)
    first, second = build(), build()
    require(first.data == second.data, "two-build disagreement")
    node = Image(ROOT / "artifacts/node/115/hl-node", target=True)
    records, raw = audit(first, node)
    inputs = [HERE / p for p in ("probe.rs", "Cargo.toml", "Cargo.lock")]
    inputs.append(ROOT / "src/node115-db/src/snapshot.rs")
    report = dict(target_sha256=storage["SHA"], compiler=version, command=COMMAND,
                  inputs={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in inputs},
                  records=records)
    for name, data in [("records.json", json.dumps(report, indent=2)), ("compiled.hex", raw.hex())]:
        path = HERE / name
        if args.record:
            path.write_text(data + "\n")
        require(path.read_text() == data + "\n", "drift in " + name)
    print(HERE.name, storage["SHA"])
    print(version, "two identical ELFs", sha(first.data))
    for row in records:
        c = row["comparison"]
        print(hex(row["start"]), row["key"], c["bytes"], "bytes,", c["raw_equal_bytes"],
              "raw equal,", c["equal_non_relocation_bytes"], "equal outside relocations,",
              len(row["relocations"]), "bindings,", row["mutations_rejected"], "mutations rejected")


if __name__ == "__main__":
    main()

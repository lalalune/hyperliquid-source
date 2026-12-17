"""Static RE-004 #3913 bucket comparison. No captured or rebuilt ELF is run."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
CRATE = ROOT / "src/node115-fees/bucket-codec"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, require
from elf_index import sections
from fde_extents import fde_extents

# Reuse just the ELF readers from the earlier owned-writer packet.
ELF = runpy.run_path(str(HERE.parent / "RE-004-node115-fee-owned-vec-rmp-2/verify.py"))
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
OWNED, BORROWED = 0x549A720, 0x549B060
LENGTH = {OWNED: 1254, BORROWED: 677}
KEYS = dict(zip("VUCrFT", (0x929BF8, 0x929BF9, 0x929550, 0x928F85, 0x929BF5, 0x929BF7)))
MAP, ARRAY, UINT = "write_map_len", "write_array_len", "write_uint"
GROW, STR = "do_reserve_and_handle", "write_str"
CALLS = {
    OWNED: {MAP: 0x57CDFD0, ARRAY: 0x57CEE80, UINT: 0x57CFD20, GROW: 0x5963A10},
    BORROWED: {MAP: 0x57CE100, ARRAY: 0x57CEBA0, STR: 0x57CF860, UINT: 0x57D00B0},
}
ORDER = {
    OWNED: [MAP, ARRAY] + [UINT] * 6 + [GROW] * 12,
    BORROWED: [MAP, ARRAY] + [s for key in KEYS for s in (key, STR, UINT)],
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def extract(out):
    objects = sorted((out / "release/deps").glob(
        "node115_fee_bucket-*.node115_fee_bucket.*-cgu.*.rcgu.o"))
    # Cargo's library input can be LLVM bitcode. Only use final ELF objects.
    objects = [p for p in objects if p.read_bytes().startswith(b"\x7fELF")]
    funcs = [f for p in objects for f in ELF["functions"](p.read_bytes(), "UserFeeBucket")]
    require(sorted(len(f["body"]) for f in funcs) == sorted(LENGTH.values()), "writer extents")
    sizes = ELF["symbol_sizes"](objects, {r["symbol"] for f in funcs for r in f["relocations"]})
    results = []
    for va, length in LENGTH.items():
        f, = [f for f in funcs if len(f["body"]) == length]
        rows = []
        for r in f["relocations"]:
            row = {k: r[k] for k in ("offset", "kind", "addend")}
            if r["kind"] == 4:
                name = r["symbol"]
                label, = [label for label in CALLS[va] if label in name]
                row.update(label=label, symbol=name, compiled_size=sizes[name])
            else:
                require(r["kind"] == 2 and len(r["symbol_bytes"]) == 1, "unexpected data")
                row.update(label=r["symbol_bytes"].decode("ascii"))
            rows.append(dict(row, width=4))
        results.append((f["body"], rows))
    return results


def rebuild():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        out = Path(tmp)
        env = dict(os.environ, CARGO_HOME=str(out / "empty"), CARGO_TARGET_DIR=str(out),
                   RUSTFLAGS="-C save-temps")
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--offline", "-j6"],
                       cwd=CRATE, env=env, check=True, stdout=sys.stderr)
        return extract(out)


def validate(va, body, target, rows, read):
    require(len(body) == LENGTH[va], "source extent")
    require([r["label"] for r in rows] == ORDER[va], "wrong reference order")
    bound = []
    symbols = {}
    for r in rows:
        off, label = r["offset"], r["label"]
        require(r["width"] == 4 and r["addend"] == -4 and body[off:off+4] == bytes(4),
                "not an untouched rel32 field")
        dest = va + off + 4 + struct.unpack_from("<i", target, off)[0]
        if label in CALLS[va]:
            require(r["kind"] == 4 and body[off-1] == 0xe8, "expected PLT32 call")
            require(label in r["symbol"] and symbols.setdefault(label, r["symbol"]) == r["symbol"],
                    "inconsistent source callee")
            require(dest == CALLS[va][label], "wrong helper copy")
        else:
            require(r["kind"] == 2 and body[off-3:off] == b"\x48\x8d\x35", "expected PC32 lea")
            require(dest == KEYS[label] and read(dest, 1) == label.encode(), "wrong key")
        bound.append(dict(r, destination=dest))
    result = compare(body, target, rows)
    require(result["relocation_qualified"], "non-relocation difference")
    return result, bound


def report(image, compiled):
    require(sha(image) == SHA, "not node #115")
    read = ELF["image_reader"](image)
    _, frames, _ = fde_extents(image)
    ends = {f["start"]: f["end"] for f in frames if f["section"] == ".text"}
    ro, = [s for s in sections(image) if s["name"] == ".rodata"]
    require(all(ro["address"] <= a < ro["address"] + ro["size"] for a in KEYS.values()), "keys")
    records = []
    for va, (body, rows) in zip(LENGTH, compiled, strict=True):
        require(ends[va] == va + LENGTH[va], "target FDE")
        target = read(va, LENGTH[va])
        result, bound = validate(va, body, target, rows, read)
        helpers = {}
        for label, addr in CALLS[va].items():
            size, = {r["compiled_size"] for r in rows if r["label"] == label}
            n = ends[addr] - addr
            helpers[label] = dict(start=addr, target_size=n, compiled_size=size,
                                  target_sha256=sha(read(addr, n)), credited=False)
        # Search only the assigned upper slice for same-shaped copies.
        twins = [hex(a) for a, end in ends.items() if a >= 0x5490000 and a != va
                 and end - a == len(body) and compare(body, read(a, len(body)), rows)["relocation_qualified"]]
        require(not twins, "unreviewed upper twins " + str(twins))
        for i in range(len(body)):
            changed = bytearray(target)
            changed[i] ^= 1
            try:
                validate(va, body, changed, rows, read)
            except ValueError:
                continue
            raise ValueError(f"undetected corruption at +{i}")
        print(hex(va), "raw", result["raw_equal_bytes"], "/", len(body),
              "non-relocation differences", len(result["non_relocation_difference_offsets"]),
              "bound fields", len(rows), "one-bit controls", len(body), "upper twins", twins)
        for label, h in helpers.items():
            print("  uncredited", label, hex(h["start"]), "build/target", h["compiled_size"], h["target_size"])
        records.append(dict(start=va, end=ends[va], new_window=va == OWNED,
                            source_offset=0 if va == OWNED else LENGTH[OWNED],
                            target_body_sha256=sha(target), source_body_sha256=sha(body),
                            relocations=bound, helpers=helpers, comparison=result))
    return dict(target_sha256=SHA, records=records, sources={
        name: sha((CRATE / name).read_bytes()) for name in
        ("Cargo.toml", "Cargo.lock", "src/lib.rs", "src/main.rs")})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", action="store_true", help="reproduce twice with empty Cargo homes")
    args = parser.parse_args()
    print(HERE.name, "#115", SHA)
    old = json.loads((HERE / "records.json").read_text())
    bodies = (HERE / "source.hex").read_text().splitlines()
    compiled = [(bytes.fromhex(body), [{k: v for k, v in r.items() if k != "destination"}
                 for r in record["relocations"]])
                for body, record in zip(bodies, old["records"], strict=True)]
    if args.build:
        (ROOT / "work").mkdir(exist_ok=True)
        for _ in range(2):
            require(rebuild() == compiled, "live object or relocation drift")
        print("two independent offline builds reproduce both unmodified bodies and all references")
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(report(image, compiled) == old, "evidence drift")


if __name__ == "__main__":
    main()

"""Reproduce the 64-byte execution-state row comparator called at 0x4dff456."""
import argparse
import glob
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
prior = runpy.run_path(str(HERE.with_name("RE-008-node115-consensus-high-proposer-order") / "verify.py"))
Image, output, digest, require = (prior[k] for k in ("Image", "output", "digest", "require"))
NODE, SHA = prior["NODE"], prior["SHA"]
START, LENGTH = 0x53D7BF0, 260
CALLER, CALLER_END, SITE = 0x4DFE6D0, 0x4DFF979, 0x4DFF456
FIELDS = {44: "map_cmp", 245: "set_cmp"}
TARGET_DEST = {"map_cmp": 0x4E034F0, "set_cmp": 0x51C88A0}
REGISTERED = {"map_cmp": ("node115-i3914-l1map-cmp-4e034f0", 410), "set_cmp": ("node115-rsc-51c88a0", 1427)}
BIN = "execution_row64_max"


def symbol_role(name):
    if "5L1Map" in name and "3S32" in name and "3Ord3cmp" in name:
        return "map_cmp"
    if "4IterAhj14_" in name and "9SetValZST" in name and "6cmp_by" in name:
        return "set_cmp"
    return None


def registered_callees():
    found = {}
    for path in sorted(glob.glob(str(ROOT / "research/byte-windows/*.json"))):
        for w in json.loads(Path(path).read_text())["windows"]:
            for role, (wid, size) in REGISTERED.items():
                if w["id"] == wid:
                    require(w["start"] == TARGET_DEST[role] and w["end"] - w["start"] == size, "callee window extent")
                    found[role] = dict(id=wid, label=w["label"][:160], start=w["start"], end=w["end"])
    require(sorted(found) == sorted(REGISTERED), "callee windows registered")
    return found


def destinations(body, base):
    dest = {}
    for off, name in FIELDS.items():
        require(body[off-1:off] == b"\xe8", "direct call opcode")
        dest[name] = base + off + 4 + struct.unpack_from("<i", body, off)[0]
    return dest


def compare(row, src, dst):
    require(len(src) == len(dst) == LENGTH, "body length")
    require([r["offset"] for r in row["relocations"]] == list(FIELDS), "field census")
    for r in row["relocations"]:
        require((r["width"], r["kind"], r["type"], r["name"]) == (4, 4, "R_X86_64_PLT32", FIELDS[r["offset"]]),
                "relocation metadata")
    require(destinations(src, row["source_va"]) == row["source_dest"], "source destination")
    require(destinations(dst, START) == row["target_dest"] == TARGET_DEST, "target destination")
    mask = {off + i for off in FIELDS for i in range(4)}
    diff = [i for i, (a, b) in enumerate(zip(src, dst)) if a != b]
    require(set(diff) <= mask, "unmasked mismatch")
    return dict(raw_difference_offsets=diff, equal_non_relocation_bytes=LENGTH - len(mask),
                non_relocation_bytes=LENGTH - len(mask), raw_equal_bytes=LENGTH - len(diff))


def controls(row, src, dst):
    for side in range(2):
        pair = [bytearray(src), bytearray(dst)]
        for i in range(LENGTH):
            pair[side][i] ^= 1
            try:
                compare(row, bytes(pair[0]), bytes(pair[1]))
            except ValueError:
                pair[side][i] ^= 1
                continue
            raise ValueError(f"mutation survived at {i}")
    return 2*LENGTH


def caller(body):
    off = SITE - CALLER
    require(body[off:off+1] == b"\xe8" and SITE + 5 + struct.unpack_from("<i", body, off+1)[0] == START, "caller")
    require(body[off+5:off+15] == bytes.fromhex("84c04d0f4ee54983c540"), "last max and 64-byte stride")


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        env = dict(__import__("os").environ, CARGO_HOME=tmp + "/home", CARGO_TARGET_DIR=tmp + "/target",
                   RUSTFLAGS="-C symbol-mangling-version=v0")
        subprocess.run(["cargo", "+1.95.0", "rustc", "--bin", BIN, "--release",
                        "--offline", "--locked", "--", "-C", "link-arg=-Wl,--emit-relocs"],
                       cwd=HERE / "harness", env=env, check=True)
        elf = Image(Path(tmp) / "target/release" / BIN)
        [(va, size, symbol)] = [s for s in elf.symbols if s[2].endswith("14compare_rows64")]
        require(size == LENGTH, "symbol size")
        body = elf.body(va, va + LENGTH)
        dest = destinations(body, va)
        by_addr = {}
        for a, n, name in elf.symbols:
            by_addr.setdefault(a, []).append(name)
        roles = {}
        for name, a in dest.items():
            hits = [symbol_role(s) for s in by_addr.get(a, [])]
            require(hits == [name], "source callee symbol role")
            roles[name] = by_addr[a][0]
        relocs = []
        for line in elf.rels.splitlines():
            if not re.match(r"^[0-9a-f]{16}\s", line):
                continue
            parts = line.split()
            off = int(parts[0], 16) - va
            if not 0 <= off < LENGTH:
                continue
            require(off in FIELDS and parts[2] == "R_X86_64_PLT32", "unexpected relocation")
            addend = int(parts[6], 16) * (1 if parts[5] == "+" else -1)
            require(int(parts[3], 16) + addend + 4 == dest[FIELDS[off]], "relocation resolves to callee")
            relocs.append(dict(offset=off, width=4, kind=4, type=parts[2], name=FIELDS[off],
                               symbol=parts[4], addend=addend, callee_symbol=roles[FIELDS[off]]))
        row = dict(start=START, end=START+LENGTH, source_offset=0, source_va=va, source_symbol=symbol,
                   source_body_sha256=digest(body), source_dest=dest, relocations=relocs)
        return row, body


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    version = output("rustc", "+1.95.0", "-V").strip()
    require(version == "rustc 1.95.0 (59807616e 2026-04-14)", "compiler")
    require("registry+" not in (HERE / "harness/Cargo.lock").read_text(), "registry dependency")
    print(HERE.name, SHA, version)
    (ROOT / "work").mkdir(exist_ok=True)
    row, src = build()
    again = build()
    require((row, src) == again, "independent builds differ")
    print("two fresh offline builds agree")
    node = Image(NODE)
    caller(node.body(CALLER, CALLER_END))
    print("caller", hex(CALLER), "site", hex(SITE), "selects later row on <=, stride 0x40")
    callees = registered_callees()
    dst = node.body(START, START + LENGTH)
    row.update(target_dest=destinations(dst, START), target_hex=dst.hex(), target_body_sha256=digest(dst),
               target_callee_windows=callees)
    row["comparison"] = compare(row, src, dst)
    row["mutations_rejected"] = controls(row, src, dst)
    print(hex(START), hex(row["source_va"]), row["comparison"], "rejected", row["mutations_rejected"])
    for label in ("source_dest", "target_dest"):
        print(label, {k: hex(v) for k, v in row[label].items()})
    for r in row["relocations"]:
        print("field", r["offset"], r["kind"], r["type"], r["name"], r["callee_symbol"][:90])
    for k, v in callees.items():
        print("target callee", k, hex(v["start"]), v["id"])
    packet = dict(target_sha256=SHA, compiler=version, caller=CALLER, call_site=SITE, records=[row])
    for name, data in [("records.json", (json.dumps(packet, indent=2, sort_keys=True) + "\n").encode()), ("bodies.bin", src)]:
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        require(data == path.read_bytes(), name)
    print("records.json and bodies.bin reproduce")


if __name__ == "__main__":
    main()

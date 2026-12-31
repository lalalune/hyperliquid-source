"""Reproduce the 32-byte execution-state row comparator and its set iterator."""
import argparse
import json
import os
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
START, CHILD = 0x53D7B00, 0x51C88A0
CALLER, SITE = 0x4DFE6D0, 0x4DFF3C6
UNWRAP = "_RNvNtCsgEmfK2I1SDS_4core6option13unwrap_failed"
PATH = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs"
LOCATIONS = {"next": (534, 47), "front": (161, 36)}
# Relative displacement offsets from each FDE start.
FIELDS = {START: {218: "iterator"},
          CHILD: {118: "memcmp", 0x556: "next", 0x55c: "unwrap",
                  0x565: "next", 0x56b: "unwrap", 0x574: "front",
                  0x57a: "unwrap", 0x581: "next", 0x587: "unwrap"}}
LENGTH = {START: 230, CHILD: 1427}
KINDS = {4: ("PLT32", b"\xe8"), 9: ("GOTPCREL", b"\xff\x15"), 2: ("PC32", b"\x48\x8d\x3d")}


def kind(name):
    return 4 if name == "iterator" else 2 if name in LOCATIONS else 9


def data_at(elf, section, addr, size):
    match = re.search(rf"\]\s+\.{re.escape(section)}\s+PROGBITS\s+(\w+)\s+(\w+)\s+(\w+)",
                      output("readelf", "-WS", elf.path))
    base, off, length = [int(x, 16) for x in match.groups()]
    require(base <= addr <= base + length - size, "section bounds")
    return elf.data[addr-base+off:addr-base+off+size]


def check_location(name, record, path):
    require(struct.unpack("<QII", record[8:]) == (len(PATH), *LOCATIONS[name])
            and path == PATH, "wrong Rust panic location")


def resolve(elf, addresses, bodies, panic):
    relative = {int(a, 16): int(b, 16) for a, b in re.findall(
        r"^(\w+)\s+\w+\s+R_X86_64_RELATIVE\s+(\w+)$", output("readelf", "-Wr", elf.path), re.M)}
    dest = dict(iterator=addresses[CHILD], memcmp=elf.slot, unwrap_function=panic)
    for start, fields in FIELDS.items():
        for off, name in fields.items():
            address = addresses[start] + off + 4 + struct.unpack_from("<i", bodies[start], off)[0]
            require(dest.setdefault(name, address) == address, "inconsistent destination")
    require(relative.get(dest["unwrap"]) == panic, "panic GOT writer")
    require(elf.got[0] <= dest["unwrap"] <= elf.got[0] + elf.got[2] - 8, "panic GOT bounds")
    for name in LOCATIONS:
        record = data_at(elf, "data.rel.ro", dest[name], 24)
        path = data_at(elf, "rodata", relative[dest[name]], len(PATH))
        check_location(name, record, path)
    return dest


def static_fields(elf, start, va, child_symbol, dest):
    result = []
    for line in elf.rels.splitlines():
        if not re.match(r"^[0-9a-f]{16}\s", line):
            continue
        addr, info, label, value, symbol, sign, add = line.split()
        off = int(addr, 16) - va
        if not 0 <= off < LENGTH[start]:
            continue
        name = FIELDS[start][off]
        code = int(info, 16) & 0xffffffff
        require(code == kind(name) and label == "R_X86_64_" + KINDS[code][0]
                and sign + add == "-4", "ELF relocation kind or addend")
        if name in LOCATIONS:
            require(symbol.startswith("anon.") and int(value, 16) == dest[name], "location symbol")
        else:
            expected = {"iterator": (child_symbol, dest["iterator"]),
                        "memcmp": ("memcmp", 0), "unwrap": (UNWRAP, dest["unwrap_function"])}
            require((symbol, int(value, 16)) == expected[name], "wrong relocation symbol")
        result.append(dict(offset=off, width=4, kind=code, symbol=symbol, addend=-4, name=name))
    return result


def compare(row, src, dst):
    start = row["start"]
    require(len(src) == len(dst) == LENGTH[start], "body length")
    require([r["offset"] for r in row["relocations"]] == list(FIELDS[start]), "field census")
    mask = set()
    for r in row["relocations"]:
        off = r["offset"]
        name = FIELDS[start][off]
        require((r["width"], r["kind"], r["name"], r["addend"]) == (4, kind(name), name, -4),
                "relocation metadata")
        op = KINDS[kind(name)][1]
        for base, body, side in ((row["source_va"], src, "source"), (start, dst, "target")):
            require(body[off-len(op):off] == op, "instruction kind")
            address = base + off + 4 + struct.unpack_from("<i", body, off)[0]
            require(address == row[side + "_dest"][name], "call or location destination")
        mask.update(range(off, off+4))
    diff = [i for i, (a, b) in enumerate(zip(src, dst)) if a != b]
    require(set(diff) <= mask, "unmasked mismatch")
    return dict(raw_difference_offsets=diff, equal_non_relocation_bytes=len(src)-len(mask),
                raw_equal_bytes=len(src)-len(diff))


_SYSROOT = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()
_COMMIT = re.search(r"commit-hash: (\S+)", subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True))[1]
# With rust-src installed rustc names inlined std code by its local path; map it back to the /rustc/<commit> name of #115.
REMAP = f"--remap-path-prefix={_SYSROOT}/lib/rustlib/src/rust=/rustc/{_COMMIT}"

def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        env = dict(os.environ, CARGO_HOME=tmp + "/home", CARGO_TARGET_DIR=tmp + "/target",
                   RUSTFLAGS="-C symbol-mangling-version=v0 " + REMAP)
        subprocess.run(["cargo", "+1.95.0", "rustc", "--bin", "execution_set_max", "--release",
                        "--offline", "--locked", "--", "-C", "link-arg=-Wl,--emit-relocs"],
                       cwd=HERE / "harness", env=env, check=True)
        elf = Image(Path(tmp) / "target/release/execution_set_max")
        [(parent, _, ps)] = [s for s in elf.symbols if s[2].endswith("12compare_rows")]
        [(child, _, cs)] = [s for s in elf.symbols if "4IterAhj14_" in s[2] and
                            "9SetValZST" in s[2] and "6cmp_by" in s[2]]
        [(panic, _, _)] = [s for s in elf.symbols if s[2] == UNWRAP]
        addresses = {START: parent, CHILD: child}
        bodies = {k: elf.body(v, v+LENGTH[k]) for k, v in addresses.items()}
        dest = resolve(elf, addresses, bodies, panic)
        rows = []
        for start, symbol in ((START, ps), (CHILD, cs)):
            va = addresses[start]
            require((va, LENGTH[start], symbol) in elf.symbols, "symbol extent")
            rows.append(dict(start=start, end=start+LENGTH[start], source_offset=0,
                             source_va=va, source_symbol=symbol, source_dest=dest,
                             source_body_sha256=digest(bodies[start]),
                             relocations=static_fields(elf, start, va, cs, dest)))
        return rows, bodies


def controls(row, src, dst):
    for side in range(2):
        pair = [bytearray(src), bytearray(dst)]
        for i in range(len(src)):
            pair[side][i] ^= 1
            try:
                compare(row, *pair)
            except ValueError:
                pair[side][i] ^= 1
                continue
            raise ValueError(f"mutation survived at {i}")
    return 2*len(src)


def caller(body):
    off = SITE-CALLER
    require(body[off:off+1] == b"\xe8" and
            SITE + 5 + struct.unpack_from("<i", body, off+1)[0] == START, "caller")
    require(body[off+5:off+15] == bytes.fromhex("84c04d0f4ee54983c520"), "last max and stride")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    version = output("rustc", "+1.95.0", "-V").strip()
    require(version == "rustc 1.95.0 (59807616e 2026-04-14)", "compiler")
    require("registry+" not in (HERE / "harness/Cargo.lock").read_text(), "registry dependency")
    print(HERE.name, SHA, version, output("readelf", "--version").splitlines()[0])
    (ROOT / "work").mkdir(exist_ok=True)
    rows, src = build()
    require((rows, src) == build(), "independent builds differ")
    print("two fresh offline builds agree")
    node = Image(NODE)
    caller(node.body(CALLER, 0x4DFF979))
    dst = {k: node.body(k, k+LENGTH[k]) for k in FIELDS}
    anchors = HERE.with_name("RE-002-node115-sysroot-call-link") / "linked-comparison.json"
    anchor = json.loads(anchors.read_text())
    require(anchor["target_sha256"] == SHA and anchor["anchors"][UNWRAP]["va"] == 0x1680C10,
            "sysroot unwrap_failed")
    target = resolve(node, {k: k for k in FIELDS}, dst, 0x1680C10)
    for row in rows:
        k = row["start"]
        row.update(target_dest=target, target_hex=dst[k].hex(), target_body_sha256=digest(dst[k]))
        row["comparison"] = compare(row, src[k], dst[k])
        row["mutations_rejected"] = controls(row, src[k], dst[k])
        print(hex(k), hex(row["source_va"]), row["comparison"], "rejected", row["mutations_rejected"])
    for label in ("source_dest", "target_dest"):
        print(label, {k: hex(v) for k, v in rows[0][label].items()})
    packet = dict(target_sha256=SHA, compiler=version, caller=CALLER, call_site=SITE,
                  records=rows[:1], iterator_witness=rows[1])
    for name, data in [("records.json", (json.dumps(packet, indent=2, sort_keys=True) + "\n").encode()),
                       ("bodies.bin", src[START]), ("iterator.bin", src[CHILD])]:
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        require(data == path.read_bytes(), name)


if __name__ == "__main__":
    main()

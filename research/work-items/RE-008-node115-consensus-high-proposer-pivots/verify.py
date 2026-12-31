"""Static #115 proposer sort call paths and four independently rebuilt helpers."""
import argparse
import hashlib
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
PREVIOUS = ROOT / "research/work-items/RE-008-node115-consensus-high-proposer-order/verify.py"
if hashlib.sha256(PREVIOUS.read_bytes()).hexdigest() != "e26de6366005ea2b75ae7347eb52ae163ce74216df58d42ba7d0948543c52703":
    raise ValueError("unreviewed ELF reader")
prior = runpy.run_path(str(PREVIOUS))
Image, output, require, digest = (prior[k] for k in ("Image", "output", "require", "digest"))
NODE, SHA = prior["NODE"], prior["SHA"]
# Count/key and time/optional-key, respectively. Offsets point at disp32.
HELPERS = {
    0x4E675F0: ("median3_rec", 271, [144, 198, 231]),
    0x4E69260: ("median3_rec", 406, [205, 283, 345]),
    0x53DF410: ("sort4_stable", 444, [46, 99, 187, 239, 314]),
    0x53DF9F0: ("sort4_stable", 895, [107, 217, 478, 581, 765]),
}
# Edges are verified against actual instructions and RELATIVE writers.
PATHS = [
    (0x4F3D890, 0x4F756F0, 0x4E93770, 0x4E675F0, 0x54011A0, 0x53DF410),
    (0x4F411B0, 0x4F4FCE0, 0x4EA62A0, 0x4E675F0, 0x54011A0, 0x53DF410),
    (0x4F415F0, 0x4F5FAE0, 0x4E7E930, 0x4E69260, 0x54223A0, 0x53DF9F0),
]


def paths(node):
    rels = {int(slot, 16): int(dst, 16) for slot, dst in re.findall(
        r"^(\w+)\s+\w+\s+R_X86_64_RELATIVE\s+(\w+)$", output("readelf", "-Wr", NODE), re.M)}
    bounds = {int(a, 16): int(b, 16) for a, b in node.fdes}
    wanted = set()
    for entry, drift, quick, pivot, small, four in PATHS:
        wanted.update([(0x595CB30, entry), (entry, drift), (drift, quick),
                       (quick, pivot), (quick, small), (small, four)])
    evidence = []
    for base in sorted({a for a, _ in wanted}):
        body = node.body(base, bounds[base])
        asm = output("objdump", "-d", "--no-show-raw-insn", f"--start-address={base}",
                     f"--stop-address={bounds[base]}", NODE)
        for site in re.findall(r"^\s*([0-9a-f]+):\s+call\s", asm, re.M):
            va = int(site, 16)
            off = va - base
            slot = None
            if body[off] == 0xe8:
                target = va + 5 + struct.unpack_from("<i", body, off + 1)[0]
            elif body[off:off+2] == b"\xff\x15":
                slot = va + 6 + struct.unpack_from("<i", body, off + 2)[0]
                target = rels.get(slot)
            else:
                continue
            if (base, target) in wanted:
                evidence.append(dict(caller=base, end=bounds[base], site=va, slot=slot, target=target))
    require({(e["caller"], e["target"]) for e in evidence} == wanted, "missing proposer edge")
    return evidence


def expected_fields(start):
    return [dict(offset=i, width=4, kind=9, symbol="memcmp", addend=-4)
            for i in HELPERS[start][2]]


def check_body(start, body, va, got, relocs):
    helper, length, offsets = HELPERS[start]
    require(len(body) == length and relocs == expected_fields(start), "extent or relocation")
    for off in offsets:
        require(body[off-2:off] == b"\xff\x15", "not a GOT call")
        require(va + off + 4 + struct.unpack_from("<i", body, off)[0] == got, "memcmp slot")
    if helper == "median3_rec":
        for off in (58, 80, 106):
            require(body[off] == 0xe8 and off + 5 + struct.unpack_from("<i", body, off+1)[0] == 0,
                    "recursive call escaped helper")


def compare(row, src, dst):
    start = row["start"]
    check_body(start, src, row["source_va"], row["source_got"], row["relocations"])
    check_body(start, dst, start, 0x64DFB50, row["relocations"])
    mask = {i for off in HELPERS[start][2] for i in range(off, off+4)}
    diff = [i for i, (a, b) in enumerate(zip(src, dst)) if a != b]
    require(set(diff) <= mask, "non-relocation difference")
    return dict(raw_difference_offsets=diff, equal_non_relocation_bytes=len(src)-len(mask),
                raw_equal_bytes=len(src)-len(diff))


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        env = dict(os.environ, CARGO_HOME=tmp + "/home", CARGO_TARGET_DIR=tmp + "/target")
        subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
                        "--", "-C", "link-arg=-Wl,--emit-relocs"], cwd=HERE / "harness",
                       env=env, check=True)
        elf = Image(Path(tmp) / "target/release/proposer_pivots")
        rows, bodies = [], b""
        for start, (name, length, _) in HELPERS.items():
            [(va, _, symbol)] = [s for s in elf.symbols if s[1] == length
                                  and f"{len(name)}{name}17h" in s[2] and "4core5slice4sort" in s[2]]
            src = elf.body(va, va+length)
            fields = []
            for line in elf.rels.splitlines():
                if not re.match(r"^[0-9a-f]{16}\s", line):
                    continue
                addr, info, *rest = line.split()
                off = int(addr, 16) - va
                if 0 <= off < length:
                    require(rest == ["R_X86_64_GOTPCREL", "0000000000000000", "memcmp", "-", "4"],
                            "unexpected .rela.text entry")
                    fields.append(dict(offset=off, width=4, kind=int(info, 16) & 0xffffffff,
                                       symbol="memcmp", addend=-4))
            check_body(start, src, va, elf.slot, fields)
            rows.append(dict(start=start, end=start+length, source_offset=len(bodies),
                             source_body_sha256=digest(src), source_va=va, source_symbol=symbol,
                             source_got=elf.slot, relocations=fields))
            bodies += src
        return rows, bodies


def replay(packet, bodies):
    node = Image(NODE)
    require(packet["target_sha256"] == SHA and packet["edges"] == paths(node), "proposer paths")
    require([r["start"] for r in packet["records"]] == list(HELPERS), "helper census")
    cursor = 0
    for row in packet["records"]:
        start = row["start"]
        dst = node.body(start, row["end"])
        src = bodies[cursor:cursor + len(dst)]
        require(cursor == row["source_offset"] and digest(src) == row["source_body_sha256"]
                and digest(dst) == row["target_body_sha256"] and dst.hex() == row["target_hex"],
                "source or target mismatch")
        cursor += len(dst)
        require(compare(row, src, dst) == row["comparison"], "metrics")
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
        print(hex(start), row["comparison"], "mutations rejected", 2*len(src))
    require(cursor == len(bodies), "trailing bytes")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    version = output("rustc", "+1.95.0", "-V").strip()
    require(version == "rustc 1.95.0 (59807616e 2026-04-14)", "compiler version")
    require("registry+" not in (HERE / "harness/Cargo.lock").read_text(), "registry dependency")
    print(HERE.name, SHA, version, output("readelf", "--version").splitlines()[0])
    (ROOT / "work").mkdir(exist_ok=True)
    records, bodies = build()
    require((records, bodies) == build(), "independent builds differ")
    print("two fresh offline builds", len(bodies), digest(bodies))
    node = Image(NODE)
    packet = dict(target_sha256=SHA, compiler=version, edges=paths(node), records=records)
    for row in records:
        dst = node.body(row["start"], row["end"])
        pos = row["source_offset"]
        row.update(target_hex=dst.hex(), target_body_sha256=digest(dst),
                   comparison=compare(row, bodies[pos:pos + len(dst)], dst))
        print(row["source_symbol"], hex(row["source_va"]), "memcmp@GLIBC_2.2.5 GOT",
              hex(row["source_got"]), "->", hex(node.slot), row["relocations"])
    replay(packet, bodies)
    for name, data in [("records.json", (json.dumps(packet, indent=2, sort_keys=True) + "\n").encode()),
                       ("bodies.bin", bodies)]:
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        require(data == path.read_bytes(), name)


if __name__ == "__main__":
    main()

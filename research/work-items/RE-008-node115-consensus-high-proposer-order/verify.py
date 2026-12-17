"""Rebuild two proposer sort specializations and verify both ELF call paths."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CALLER = (0x595CB30, 0x595E5B8)
# Target .eh_frame ranges, callers and rip-relative instruction encodings.
SORTS = {
    0x53DDC30: (0x53DDDE8, "order_events", "insert_tail", [0x595E1B9],
                {110: b"\xff\x15", 223: b"\x48\x8b\x2d"}),
    0x53EAEC0: (0x53EB03D, "rank_fallback", "insertion_sort_shift_left",
                [0x595DF32, 0x595E191], {171: b"\xff\x15", 304: b"\xff\x15"}),
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def output(*cmd):
    return subprocess.check_output(cmd, text=True, env=dict(os.environ, LC_ALL="C"))


def calls(path, start, end):
    asm = output("objdump", "-d", "--no-show-raw-insn", f"--start-address={start}",
                 f"--stop-address={end}", path)
    return {int(a, 16): int(b, 16) for a, b in
            re.findall(r"^\s*([0-9a-f]+):\s+call\s+([0-9a-f]+)\b", asm, re.M)}


class Image:
    def __init__(self, path):
        self.path = path
        self.data = path.read_bytes()
        if path == NODE:
            require(digest(self.data) == SHA, "wrong capture")
        sections = output("readelf", "-WS", path)
        self.text, self.got = [
            tuple(int(x, 16) for x in re.search(
                rf"\]\s+\.{name}\s+PROGBITS\s+(\w+)\s+(\w+)\s+(\w+)", sections).groups())
            for name in ("text", "got")
        ]
        self.fdes = set(re.findall(r"FDE cie=\w+ pc=(\w+)\.\.(\w+)", output("readelf", "-Wwf", path)))
        rels = output("readelf", "-Wr", path)
        slots = re.findall(r"^(\w+)\s+\w+\s+R_X86_64_GLOB_DAT\s+0+\s+"
                           r"memcmp@GLIBC_2\.2\.5 \+ 0$", rels, re.M)
        require(len(slots) == 1, "unique versioned memcmp slot")
        self.slot = int(slots[0], 16)
        require(self.got[0] <= self.slot <= self.got[0] + self.got[2] - 8, "GOT bounds")
        if path == NODE:
            require(self.slot == 0x64DFB50, "node memcmp")
            return
        self.rels = rels.split("Relocation section '.rela.text'", 1)[1].split("\n\n")[0]
        self.symbols = [(int(v, 16), int(size), name) for v, size, name in re.findall(
            r"^\s*\d+: (\w+)\s+(\d+) FUNC\s+\w+\s+\w+\s+\d+ (\S+)$",
            output("readelf", "-Ws", path), re.M)]

    def body(self, start, end):
        require((f"{start:016x}", f"{end:016x}") in self.fdes, "FDE extent")
        addr, offset, length = self.text
        require(addr <= start < end <= addr + length, "outside .text")
        return self.data[start - addr + offset:end - addr + offset]

    def compiled(self, wrapper, helper):
        [(base, size, _)] = [s for s in self.symbols if f"proposer_order{len(wrapper)}{wrapper}17h" in s[2]]
        edges = calls(self.path, base, base + size)
        [(va, length, symbol)] = [s for s in self.symbols if s[0] in edges.values()
                                  and f"smallsort{len(helper)}{helper}17h" in s[2]]
        relocs = []
        for line in self.rels.splitlines():
            if not re.match(r"^[0-9a-f]{16}\s", line):
                continue
            addr, info, *rest = line.split()
            off = int(addr, 16) - va
            if 0 <= off < length:
                require(rest == ["R_X86_64_GOTPCREL", "0000000000000000", "memcmp", "-", "4"],
                        "unexpected text relocation")
                relocs.append(dict(offset=off, width=4, kind=int(info, 16) & 0xffffffff,
                                   symbol="memcmp", addend=-4))
        return va, symbol, self.body(va, va + length), relocs


def validate_body(row, body, side):
    start = row["start"]
    end, _, _, _, fields = SORTS[start]
    require(len(body) == end - start, "body length")
    require([r["offset"] for r in row["relocations"]] == list(fields), "field census")
    for reloc in row["relocations"]:
        offset = reloc["offset"]
        require(reloc == dict(offset=offset, width=4, kind=9, symbol="memcmp", addend=-4),
                "not memcmp GOTPCREL -4")
        opcode = fields[offset]
        require(body[offset-len(opcode):offset] == opcode, "wrong RIP-relative opcode")
        dest = row[side + "_va"] + offset + 4 + struct.unpack_from("<i", body, offset)[0]
        require(dest == row[side + "_got"], "wrong memcmp destination")


def compare(row, src, dst):
    validate_body(row, src, "source")
    validate_body(row, dst, "target")
    fields = {i for off in SORTS[row["start"]][-1] for i in range(off, off + 4)}
    diffs = [i for i, (a, b) in enumerate(zip(src, dst)) if a != b]
    require(set(diffs) <= fields, "non-relocation difference")
    return dict(raw_difference_offsets=diffs, equal_non_relocation_bytes=len(src)-len(fields),
                raw_equal_bytes=len(src)-len(diffs))


def replay(records, bodies):
    node = Image(NODE)
    node.body(*CALLER)
    edges = calls(NODE, *CALLER)
    require([r["start"] for r in records] == list(SORTS), "wrong windows")
    cursor = 0
    for row in records:
        start = row["start"]
        end, _, _, sites, _ = SORTS[start]
        require(row["end"] == end and row["target_va"] == start and row["target_got"] == node.slot,
                "target coordinates")
        require([i for i, dst in edges.items() if dst == start] == sites == row["caller_sites"],
                "proposer edges")
        dst = node.body(start, end)
        src = bodies[cursor:cursor + len(dst)]
        require(cursor == row["source_offset"] and digest(src) == row["source_body_sha256"]
                and digest(dst) == row["target_body_sha256"] and dst.hex() == row["target_hex"],
                "excerpts")
        cursor += len(dst)
        require(compare(row, src, dst) == row["comparison"], "metrics")
        for i in range(len(src)):
            for change_src in (True, False):
                data = bytearray(src if change_src else dst)
                data[i] ^= 1
                try:
                    compare(row, data, dst) if change_src else compare(row, src, data)
                except ValueError:
                    continue
                raise ValueError(f"mutation survived at {i}")
        print(hex(start), row["comparison"], "mutations rejected", 2 * len(src))
    require(cursor == len(bodies), "trailing source data")


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        env = dict(os.environ, CARGO_HOME=tmp + "/home", CARGO_TARGET_DIR=tmp + "/target")
        subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
                        "--", "-C", "link-arg=-Wl,--emit-relocs"], cwd=HERE / "harness",
                       env=env, check=True, stdout=subprocess.DEVNULL)
        elf = Image(Path(tmp) / "target/release/proposer_order")
        rows, bodies = [], b""
        for start, (end, wrapper, helper, sites, _) in SORTS.items():
            va, symbol, src, relocs = elf.compiled(wrapper, helper)
            row = dict(start=start, end=end, target_va=start, target_got=0x64DFB50,
                       caller_sites=sites, source_va=va, source_got=elf.slot, source_symbol=symbol,
                       source_offset=len(bodies), source_body_sha256=digest(src), relocations=relocs)
            validate_body(row, src, "source")
            rows.append(row)
            bodies += src
        return rows, bodies


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    version = output("rustc", "+1.95.0", "-V").strip()
    require(version == "rustc 1.95.0 (59807616e 2026-04-14)", "compiler")
    require("registry+" not in (HERE / "harness/Cargo.lock").read_text(), "unvendored dependency")
    print(HERE.name, SHA, version, output("readelf", "--version").splitlines()[0])
    (ROOT / "work").mkdir(exist_ok=True)
    records, bodies = build()
    require((records, bodies) == build(), "independent builds differ")
    print("two fresh offline builds", len(bodies), digest(bodies))
    node = Image(NODE)
    for row in records:
        dst = node.body(row["start"], row["end"])
        pos = row["source_offset"]
        row.update(target_hex=dst.hex(), target_body_sha256=digest(dst),
                   comparison=compare(row, bodies[pos:pos + len(dst)], dst))
        print(row["source_symbol"], hex(row["source_va"]), "memcmp@GLIBC_2.2.5 GOT",
              hex(row["source_got"]), "->", hex(node.slot), row["relocations"])
    replay(records, bodies)
    packet = dict(target_sha256=SHA, compiler=version, records=records)
    for name, data in [("records.json", (json.dumps(packet, indent=2) + "\n").encode()),
                       ("bodies.bin", bodies)]:
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        require(data == path.read_bytes(), name)


if __name__ == "__main__":
    main()

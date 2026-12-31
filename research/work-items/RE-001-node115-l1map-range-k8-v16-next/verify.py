"""Rebuild <L1Map Range<K8, V16> as Iterator>::next and compare it with node 115 0x4e18c50."""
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
TARGETS = (0x4E18C50,)
LENGTH = 430
NAVIGATE = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs"
UNWRAP = "_RNvNtCsgEmfK2I1SDS_4core6option13unwrap_failed"
NODE_UNWRAP = 0x1680C10
FIELDS = {403: (2, b"\x48\x8d\x3d", ("location", 79, 47)), 409: (9, b"\xff\x15", ("unwrap",)),
          418: (2, b"\x48\x8d\x3d", ("location", 78, 53)), 424: (9, b"\xff\x15", ("unwrap",))}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def output(*cmd):
    return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout


class Elf:
    def __init__(self, path):
        self.path = Path(path)
        self.data = self.path.read_bytes()
        self.sections = {m[0]: tuple(int(x, 16) for x in m[1:]) for m in re.findall(
            r"\]\s+(\.\S+)\s+\S+\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)", output("readelf", "-WS", str(path)))}
        self.fdes = set(re.findall(r"FDE cie=\w+ pc=(\w+)\.\.(\w+)", output("readelf", "-Wwf", str(path))))
        self.rels = output("readelf", "-Wr", str(path))
        self.relative = {int(a, 16): int(b, 16) for a, b in re.findall(
            r"^(\w+)\s+\w+\s+R_X86_64_RELATIVE\s+(\w+)$", self.rels, re.M)}
        self.symbols = [(int(v, 16), int(size), name) for v, size, name in re.findall(
            r"^\s*\d+: (\w+)\s+(\d+) FUNC\s+\w+\s+\w+\s+\d+ (\S+)$", output("readelf", "-Ws", str(path)), re.M)]

    def read(self, addr, size):
        for name in (".text", ".data.rel.ro", ".rodata", ".got"):
            base, off, length = self.sections[name]
            if base <= addr and addr + size <= base + length:
                return self.data[addr - base + off:addr - base + off + size]
        raise ValueError("address outside known sections")

    def body(self, start, length):
        require((f"{start:016x}", f"{start + length:016x}") in self.fdes, "FDE extent")
        return self.read(start, length)

    def location(self, addr, exact=True):
        record = self.read(addr, 24)
        length, line, col = struct.unpack("<QII", record[8:])
        path = self.read(self.relative[addr], length)
        if exact:
            require(path == NAVIGATE, "panic location file")
        else:
            suffix = NAVIGATE[NAVIGATE.index(b"/library/"):]
            require(path.endswith(suffix), "panic location file suffix")
        return line, col


def destinations(body, base):
    dest = {}
    for off, (_, op, _) in FIELDS.items():
        require(body[off - len(op):off] == op, "instruction kind")
        dest[off] = base + off + 4 + struct.unpack_from("<i", body, off)[0]
    return dest


def roles(elf, dest, unwrap_va):
    for off, (kind, _, role) in FIELDS.items():
        if role[0] == "location":
            require(elf.location(dest[off]) == role[1:], "panic line and column")
        else:
            require(elf.relative.get(dest[off]) == unwrap_va, "unwrap_failed GOT slot")


def compare(row, src, dst):
    require(len(src) == len(dst) == LENGTH, "body length")
    require([r["offset"] for r in row["relocations"]] == list(FIELDS), "field census")
    for r in row["relocations"]:
        require((r["width"], r["kind"], r["addend"]) == (4, FIELDS[r["offset"]][0], -4), "relocation metadata")
    require(destinations(src, row["source_va"]) == {int(k): v for k, v in row["source_dest"].items()}, "source destination")
    require(destinations(dst, row["start"]) == {int(k): v for k, v in row["target_dest"].items()}, "target destination")
    mask = {off + i for off in FIELDS for i in range(4)}
    diff = [i for i, (a, b) in enumerate(zip(src, dst)) if a != b]
    require(set(diff) <= mask, "unmasked mismatch")
    return dict(raw_difference_offsets=diff, non_relocation_bytes=LENGTH - len(mask),
                equal_non_relocation_bytes=LENGTH - len(mask), raw_equal_bytes=LENGTH - len(diff))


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
    return 2 * LENGTH


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        env = dict(os.environ, CARGO_HOME=tmp + "/home", CARGO_TARGET_DIR=tmp + "/target")
        subprocess.run(["cargo", "+1.95.0", "rustc", "--bin", "map-probe", "--release", "--offline", "--locked",
                        "--", "-C", "link-arg=-Wl,--emit-relocs"], cwd=HERE / "crate", env=env, check=True)
        elf = Elf(Path(tmp) / "target/release/map-probe")
        [(entry, esize, _)] = [s for s in elf.symbols if "12k8range_next17h" in s[2]]
        jump = elf.read(entry, esize)
        require(esize == 5 and jump[0] == 0xE9, "k8range_next is a tail jump")
        va = entry + 5 + struct.unpack_from("<i", jump, 1)[0]
        [(_, size, symbol)] = [s for s in elf.symbols if s[0] == va and "mymap..Range$LT$" in s[2] and "4next17h" in s[2]]
        require(size == LENGTH, "symbol size")
        body = elf.body(va, LENGTH)
        dest = destinations(body, va)
        relocs = []
        for line in re.split(r"Relocation section \S*\.rela\.text\S*", elf.rels, maxsplit=1)[1].split("\n\n")[0].splitlines():
            if not re.match(r"^[0-9a-f]{16}\s", line):
                continue
            addr, info, kind_name, value, name, sign, add = line.split()
            off = int(addr, 16) - va
            if not 0 <= off < LENGTH:
                continue
            kind, _, role = FIELDS[off]
            require(int(info, 16) & 0xFFFFFFFF == kind and sign + add == "-4", "relocation kind or addend")
            if role[0] == "location":
                require(name.startswith("anon.") and int(value, 16) == dest[off], "location symbol")
                require(elf.location(dest[off], exact=False) == role[1:], "source panic location")
            else:
                require(name == UNWRAP, "unwrap symbol")
            relocs.append(dict(offset=off, width=4, kind=kind, type=kind_name, addend=-4, symbol=name,
                               role="/".join(map(str, role))))
        require(len(relocs) == len(FIELDS), "relocation census")
        return dict(source_va=va, source_symbol=symbol, source_dest={str(k): v for k, v in dest.items()},
                    source_body_sha256=digest(body), relocations=relocs), body


EXPECTED_OFFLINE_LOG_EXACT = ['target artifacts/node/115/hl-node sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', '$ rustc +1.95.0 -V', 'rustc 1.95.0 (59807616e 2026-04-14)', '[exit 0]', '', '$ git rev-parse origin/main; python3 tools/byte_window_overlaps.py (worktree with this packet registered; empty output = no overlap)', '9ca63c36f21ff95c4c37b38539b2e61667c353b2', '[exit 0]', '', '$ python3 -B research/work-items/RE-001-node115-l1map-range-k8-v16-next/verify.py (cargo noise filtered)', 'RE-001-node115-l1map-range-k8-v16-next a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 rustc 1.95.0 (59807616e 2026-04-14)', 'two fresh offline builds agree; source 0x3a940 _ZN104_$LT$l1map_range_k8_v16..mymap..Range$LT$K$C$V$GT$$u20$as$u20$core..iter..traits..iterator..Iterator$GT$4next17h188c6edf3bfd40f3E', "0x4e18c50 {'raw_difference_offsets': [403, 404, 405, 406, 409, 410, 411, 412, 418, 419, 420, 421, 424, 425, 426, 427], 'non_relocation_bytes': 414, 'equal_non_relocation_bytes': 414, 'raw_equal_bytes': 414} rejected 860", "  target fields {403: '0x64a3760', 409: '0x64df830', 418: '0x64a3748', 424: '0x64df830'}", 'field 403 R_X86_64_PC32 location/79/47 anon.9df270fd378963bc9405bd26b12d1803.5.llvm.845913507335816', 'field 409 R_X86_64_GOTPCREL unwrap _RNvNtCsgEmfK2I1SDS_4core6option13unwrap_failed', 'field 418 R_X86_64_PC32 location/78/53 anon.9df270fd378963bc9405bd26b12d1803.4.llvm.845913507335816', 'field 424 R_X86_64_GOTPCREL unwrap _RNvNtCsgEmfK2I1SDS_4core6option13unwrap_failed', 'records.json and bodies.bin reproduce', '[exit 0]', '', '$ python3 -B -m unittest -v tests/test_l1map_range_k8_v16_next_115.py', 'test_copy_and_all_mutations (tests.test_l1map_range_k8_v16_next_115.L1MapRangeK8V16Next.test_copy_and_all_mutations) ... ok', 'test_target_panic_locations_are_exact (tests.test_l1map_range_k8_v16_next_115.L1MapRangeK8V16Next.test_target_panic_locations_are_exact) ... ok', 'test_wrong_kind_or_destination (tests.test_l1map_range_k8_v16_next_115.L1MapRangeK8V16Next.test_wrong_kind_or_destination) ... ok', '', '----------------------------------------------------------------------', 'Ran 3 tests in 7.729s', '', 'OK', '[exit 0]']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    version = output("rustc", "+1.95.0", "-V").strip()
    require(version == "rustc 1.95.0 (59807616e 2026-04-14)", "compiler")
    require("registry+" not in (HERE / "crate/Cargo.lock").read_text(), "registry dependency")
    node = Elf(NODE)
    require(digest(node.data) == SHA, "wrong capture")
    anchor = json.loads((ROOT / "research/work-items/RE-002-node115-sysroot-call-link/linked-comparison.json").read_text())
    require(anchor["target_sha256"] == SHA and anchor["anchors"][UNWRAP]["va"] == NODE_UNWRAP, "sysroot unwrap_failed anchor")
    print(HERE.name, SHA, version)
    (ROOT / "work").mkdir(exist_ok=True)
    common, src = build()
    require((common, src) == build(), "independent builds differ")
    print("two fresh offline builds agree; source", hex(common["source_va"]), common["source_symbol"])
    rows = []
    for start in TARGETS:
        dst = node.body(start, LENGTH)
        dest = destinations(dst, start)
        roles(node, dest, NODE_UNWRAP)
        row = dict(start=start, end=start + LENGTH, source_offset=0, **common,
                   target_dest={str(k): v for k, v in dest.items()}, target_hex=dst.hex(), target_body_sha256=digest(dst))
        row["comparison"] = compare(row, src, dst)
        row["mutations_rejected"] = controls(row, src, dst)
        print(hex(start), row["comparison"], "rejected", row["mutations_rejected"])
        print("  target fields", {k: hex(v) for k, v in dest.items()})
        rows.append(row)
    for r in common["relocations"]:
        print("field", r["offset"], r["type"], r["role"], r["symbol"][:60])
    packet = dict(target_sha256=SHA, compiler=version, records=rows)
    for name, data in [("records.json", (json.dumps(packet, indent=2) + "\n").encode()), ("bodies.bin", src)]:
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        require(data == path.read_bytes(), name)
    print("records.json and bodies.bin reproduce")


if __name__ == "__main__":
    main()

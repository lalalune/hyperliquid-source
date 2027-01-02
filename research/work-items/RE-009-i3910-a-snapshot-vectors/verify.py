"""RE-009 #3910. Compare independent linked Rust drop glue without placing operands."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records, sections
from byte_progress import compare

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD = ROOT / "research/byte-windows/storage-a-snapshot-vectors.json"
RECORD = 0x230AF10
# Direct call, identical GOT slot and resolved destination, or PLT import.
BINDINGS = {
    "record": (RECORD, RECORD),
    "_rjem_sdallocx": (0x64DF4A0, 0x635DE30),
    "panic_in_cleanup": (0x64DF4C0, 0x1680CAB),
    "_Unwind_Resume": (0x63F0A50, "_Unwind_Resume"),
}


def check(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def rel32(data, base, offset):
    return base + offset + 4 + struct.unpack_from("<i", data, offset)[0]


class Image:
    def __init__(self, path, target=False):
        self.data = path.read_bytes()
        if target:
            check(sha(self.data) == SHA, "wrong target")
        self.sections = {s["name"]: s for s in sections(self.data)}
        self.frames = {f["start"]: f for f in eh_frame_records(self.data)[1]}
        self.got = {a: value for a, info, value in self.relas(".rela.dyn") if info == 8}
        self.imports = {a: self.symbol(info >> 32, True)[0]
                        for a, info, _ in self.relas(".rela.plt") if info & 0xffffffff == 7}

    def read(self, section, addr, size):
        s = self.sections[section]
        delta = addr - s["address"]
        check(0 <= delta <= s["size"] - size, section)
        pos = s["offset"] + delta
        return self.data[pos:pos + size]

    def relas(self, section):
        s = self.sections[section]
        return struct.iter_unpack("<QQq", self.read(section, s["address"], s["size"]))

    def symbol(self, index, dynamic=False):
        table, strings = (".dynsym", ".dynstr") if dynamic else (".symtab", ".strtab")
        off = self.sections[table]["offset"] + index * 24
        name, info, _, _, va, size = struct.unpack_from("<IBBHQQ", self.data, off)
        pos = self.sections[strings]["offset"] + name
        return self.data[pos:self.data.index(0, pos)].decode(), va, size, info & 15

    def metadata(self, start, size):
        frame = self.frames[start]
        check(frame["end"] == start + size, "FDE extent")
        # zPLR, 4-byte LSDA pointer after a one-byte augmentation length.
        head = self.read(".eh_frame", frame["fde"], 21)
        check(head[16] == 4, "unexpected FDE augmentation")
        length = int.from_bytes(head[:4], "little") + 4
        cfi = self.read(".eh_frame", frame["fde"] + 21, length - 21)
        prefix = self.read(".gcc_except_table", frame["lsda"], 3)
        check(prefix == b"\xff\x9b\x15", "unexpected LSDA encoding")
        lsda = self.read(".gcc_except_table", frame["lsda"], 3 + prefix[2])
        return dict(cfi=cfi.rstrip(b"\0").hex(), lsda=lsda.hex())

    def resolve(self, addr, name):
        if name == "record":
            return addr
        if name == "_Unwind_Resume":
            stub = self.read(".plt", addr, 6)
            check(stub[:2] == b"\xff\x25", "PLT opcode")
            return self.imports[rel32(stub, addr, 2)]
        return self.got[addr]


def extract(binary):
    image = Image(binary)
    symbols = {}
    for i in range(image.sections[".symtab"]["size"] // 24):
        name, va, size, kind = image.symbol(i)
        if kind != 2 or "drop_in_place" not in name or "snapshot_vectors..snapshot.." not in name:
            continue
        key = "record" if "..Record$GT$" in name else "200" if "3_usize" in name else "208"
        check(key not in symbols, "ambiguous drop glue")
        symbols[key] = (name, va, size)
    check(set(symbols) == {"200", "208", "record"}, "missing symbols")
    excerpts = bytearray()
    builds = {}
    for key, (symbol, va, size) in sorted(symbols.items()):
        body = image.read(".text", va, size)
        relocs = []
        for site, info, addend in image.relas(".rela.text"):
            if not va <= site < va + size:
                continue
            raw, value, _, _ = image.symbol(info >> 32)
            name = ("record" if raw == symbols["record"][0] else
                    "panic_in_cleanup" if raw.endswith("16panic_in_cleanup") else raw)
            kind = info & 0xffffffff
            check(name in BINDINGS and addend == -4, raw)
            check(kind == (4 if name in ("record", "_Unwind_Resume") else 9), "kind")
            offset = site - va
            addr = rel32(body, va, offset)
            dest = image.resolve(addr, name)
            check(dest == (name if name == "_Unwind_Resume" else value), "linked destination")
            relocs.append(dict(offset=offset, type=kind, addend=addend, name=name,
                               source_address=addr, source_destination=dest))
        check(len(relocs) == (11 if key == "record" else 6), "relocation count")
        builds[key] = dict(symbol=symbol, source_va=va, length=size, source_offset=len(excerpts),
                           source_body_sha256=sha(body), relocations=relocs,
                           metadata=image.metadata(va, size))
        excerpts.extend(body)
    return builds, bytes(excerpts)


def qualify(target, start, body, source, build):
    check(sha(source) == build["source_body_sha256"], "source hash")
    result = compare(source, body, build["relocations"])
    check(result["relocation_qualified"], "unmasked difference")
    for r in build["relocations"]:
        addr = rel32(body, start, r["offset"])
        name = r["name"]
        check((addr, target.resolve(addr, name)) == BINDINGS[name], "wrong destination")
    check(target.metadata(start, len(body)) == build["metadata"], "unwind mismatch")
    return result


def census(builds, excerpts):
    target = Image(ROOT / "artifacts/node/115/hl-node", target=True)
    records = []
    for key, build in builds.items():
        size, off = build["length"], build["source_offset"]
        source = excerpts[off:off + size]
        for start, frame in sorted(target.frames.items()):
            if frame["end"] > 0x4000000 or frame["end"] - start != size:
                continue
            if key == "record" and start != RECORD:
                continue
            body = target.read(".text", start, size)
            if not compare(source, body, build["relocations"])["relocation_qualified"]:
                continue
            # A different destination on any structural candidate fails the census.
            result = qualify(target, start, body, source, build)
            records.append(dict(key=key, **frame, source_offset=off,
                                source_body_sha256=sha(source), target_body_sha256=sha(body),
                                comparison=result))
    check(sum(r["key"] == "record" for r in records) == 1, "record drop")
    check(len(records) == 15, "unexpected candidate count")
    return sorted(records, key=lambda r: r["start"])


def shard(records):
    windows = []
    packet = str(HERE.relative_to(ROOT))
    path = packet + "/records.json"
    for r in records:
        if r["key"] == "record":
            continue
        start = r["start"]
        windows.append(dict(
            id=f"node115-storage-a-snapshot-vectors-{start:x}", component="storage",
            dependency="rust-core", target="node115", start=start, end=r["end"],
            label=f"Snapshot Vec entry drop, {r['key']}-byte stride ({start:#x})",
            source_kind="Rust 1.95.0 core drop glue for node115-db snapshot ownership projection",
            boundary_basis="Complete #115 FDE and linked STT_FUNC, six .rela.text destinations bound, matching CFI instructions and LSDA",
            target_body_sha256=r["target_body_sha256"], evidence=path,
            source=dict(path=packet + "/rebuilt.hex", encoding="hex", offset=r["source_offset"],
                        length=r["end"] - start, body_sha256=r["source_body_sha256"]),
            relocations=dict(path=path, pointer=["builds", r["key"], "relocations"])))
    return dict(schema_version=1, windows=windows)


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    output = HERE / "records.json"
    source = HERE / "rebuilt.hex"
    if args.rebuild:
        build_dir = ROOT / "work/storage-a/snapshot-vectors"
        subprocess.run(["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
                        "--target-dir", build_dir, "--manifest-path", HERE / "Cargo.toml",
                        "--", "-C", "link-arg=-Wl,--emit-relocs"], cwd=ROOT, check=True)
        builds, excerpts = extract(build_dir / "release/snapshot-vectors")
    else:
        check(not args.write, "requires --rebuild")
        builds = json.loads(output.read_text())["builds"]
        excerpts = bytes.fromhex(source.read_text())
    records = census(builds, excerpts)
    report = dict(target_sha256=SHA, bindings=BINDINGS, builds=builds, records=records,
                  inputs={p.name: sha(p.read_bytes()) for p in
                          [HERE / "Cargo.toml", HERE / "Cargo.lock", HERE / "probe.rs",
                           ROOT / "src/node115-db/src/snapshot.rs"]})
    encoded = json.dumps(report, indent=2) + "\n"
    if args.write:
        check(not SHARD.exists(), "shard exists")
        source.write_text(excerpts.hex() + "\n")
        output.write_text(encoded)
        SHARD.write_text(json.dumps(shard(records), indent=2) + "\n")
    else:
        check(output.read_text() == encoded and bytes.fromhex(source.read_text()) == excerpts,
              "comparison drift")
        check(json.loads(SHARD.read_text()) == shard(records), "shard drift")
    rows = [r["comparison"] for r in records if r["key"] != "record"]
    print(HERE.name, SHA)
    print(len(rows), "vector FDEs,", sum(r["bytes"] for r in rows), "bytes,",
          sum(r["raw_equal_bytes"] for r in rows), "raw equal,",
          sum(r["equal_non_relocation_bytes"] for r in rows), "outside relocations")
    print("Record helper independently verified, excluded from new windows")


if __name__ == "__main__":
    main()

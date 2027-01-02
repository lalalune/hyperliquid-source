"""RE-009 storage lower root and child drops. Never execute either image."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = HERE.parent / "RE-009-i3910-a-snapshot-vectors/verify.py"
spec = importlib.util.spec_from_file_location("snapshot_vectors", BASE)
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
check = v.check
SHARD = ROOT / "research/byte-windows/storage-a-root-release.json"
NODE = 0x26B16D0
CHILD = 0x23128D0
WRITER = 0x23378B0
EDGES = dict(v.BINDINGS, child=(CHILD, CHILD), writer=(WRITER, WRITER))
del EDGES["record"]
# Ordered external references of the buffered writer. This helper is not credited.
WRITER_FIELDS = [
    (0x37, 0x64DF510, 0x160B3A0, "Blake3Hasher6update"),
    (0x96, 0x64DF568, "memmove", "memmove"),
    (0xC5, 0x64DF568, "memmove", "memmove"),
    (0xD0, 0x642D4A8, None, "WriteZero"),
    (0xDF, 0x2308F50, 0x2308F50, "drop_in_place$LT$std..io..error..Error"),
    (0xFA, 0x64C34D0, None, "bufwriter.rs"),
    (0x109, 0x64DF570, 0x16817E0, "slice_index_fail"),
    (0x112, 0x64C3960, None, "index.rs"),
    (0x11D, 0x64DF570, 0x16817E0, "slice_index_fail"),
    (0x124, 0x64C3960, None, "index.rs"),
    (0x132, 0x64DF570, 0x16817E0, "slice_index_fail"),
    (0x14A, 0x64DF578, 0x5CAA040, "BufGuard"),
    (0x152, 0x63F0A50, "_Unwind_Resume", "_Unwind_Resume"),
    (0x158, 0x64DF4C0, 0x1680CAB, "panic_in_cleanup"),
]


def metadata(img, start, size):
    f = img.frames[start]
    check(f["end"] == start + size, "FDE size")
    header = img.read(".eh_frame", f["fde"], 21)
    n = int.from_bytes(header[:4], "little") + 4
    check(header[16] == 4, "augmentation")
    cfi = img.read(".eh_frame", f["fde"] + 21, n - 21).rstrip(b"\0")
    prefix = img.read(".gcc_except_table", f["lsda"], 3)
    check(prefix[:2] == b"\xff\x9b" and prefix[2] < 128, "LSDA")
    table = img.read(".gcc_except_table", f["lsda"], 3 + prefix[2])
    return dict(cfi=cfi.hex(), lsda=table.hex())


def literal(img, addr):
    length, line, col = struct.unpack("<QII", img.read(".data.rel.ro", addr + 8, 16))
    return [img.read(".rodata", img.got[addr], length).decode(), line, col]


def destination(img, addr, name):
    if name == "memmove":
        info, = [info for slot, info, _ in img.relas(".rela.dyn") if slot == addr]
        check(info & 0xffffffff == 6, "GLOB_DAT")
        return img.symbol(info >> 32, True)[0]
    if name.startswith("drop_in_place") or name in ("child", "writer"):
        return addr
    return img.resolve(addr, name)


def fields(img, va, size):
    for site, info, addend in img.relas(".rela.text"):
        if va <= site < va + size:
            check(addend == -4, "addend")
            symbol, value, _, _ = img.symbol(info >> 32)
            yield site - va, info & 0xffffffff, symbol, value


def writer_links(target, src, va, size):
    check(size == 350 and target.frames[WRITER]["end"] == WRITER + 348, "writer extent")
    tb = target.read(".text", WRITER, 348)
    sb = src.read(".text", va, size)
    links = []
    for (offset, kind, symbol, value), (toff, expected, dest, name) in zip(
            fields(src, va, size), WRITER_FIELDS, strict=True):
        addr = v.rel32(sb, va, offset)
        check(v.rel32(tb, WRITER, toff) == expected, "writer reference")
        if dest is None:
            check(kind == 2 and value == addr, "data reference")
            match = literal(src, addr)
            check(match == literal(target, expected), "writer literal")
        else:
            check(name in symbol and kind in (4, 9), symbol)
            match = destination(src, addr, name)
            check(match == (dest if isinstance(dest, str) else value), "writer source")
            check(destination(target, expected, name) == dest, "writer target")
        links.append(dict(role=name, source_offset=offset, source_address=addr,
                          source_value=match, target_offset=toff, target_address=expected,
                          target_value=dest if dest is not None else match))
    return dict(source_va=va, target_va=WRITER, source_size=size, target_size=len(tb),
                source_sha256=v.sha(sb), target_sha256=v.sha(tb), links=links,
                source_hex=sb.hex(), credited=False)


def verify_row(target, row, source, body):
    check(v.sha(source) == row["source_body_sha256"], "source hash")
    start = row["start"]
    result = v.compare(source, body, row["relocations"])
    check(result["relocation_qualified"], "unmasked difference")
    for field in row["relocations"]:
        offset, name = field["offset"], field["name"]
        check(v.rel32(source, row["source_va"], offset) == field["source_address"], "source")
        addr = v.rel32(body, start, offset)
        check((addr, destination(target, addr, name)) == EDGES[name], "destination")
    check(metadata(target, start, len(body)) == row["metadata"], "unwind")
    return result


def build(target):
    out = ROOT / "work/storage-a/snapshot-vectors"
    subprocess.run(["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
                    "--manifest-path", HERE / "Cargo.toml", "--target-dir", out,
                    "--", "-C", "link-arg=-Wl,--emit-relocs"], cwd=ROOT, check=True)
    src = v.Image(out / "release/snapshot-root")
    syms = [src.symbol(i) for i in range(src.sections[".symtab"]["size"] // 24)]
    writer, = [s for s in syms if "bufwriter..BufWriter$LT$W$GT$" in s[0] and s[3] == 2]
    node, child = sorted((s for s in syms if "drop_in_place" in s[0] and
                          "SnapshotRoot" in s[0] and s[3] == 2), key=lambda s: s[2])
    check("option..Option" in child[0] and "option..Option" not in node[0], "node kinds")
    report = dict(target_sha256=v.SHA, bindings=EDGES, records=[],
                  writer=writer_links(target, src, writer[1], writer[2]))
    excerpts = bytearray()
    for start, (symbol, va, n, _) in [(NODE, node), (CHILD, child)]:
        source = src.read(".text", va, n)
        body = target.read(".text", start, n)
        relocs = []
        for off, kind, label, value in fields(src, va, n):
            name = ("child" if label == child[0] else "writer" if label == writer[0]
                    else "panic_in_cleanup" if label.endswith("16panic_in_cleanup") else label)
            check(name in EDGES and kind == (9 if name in ("_rjem_sdallocx", "panic_in_cleanup")
                                              else 4), label)
            addr = v.rel32(source, va, off)
            resolved = destination(src, addr, name)
            check(resolved == (name if name == "_Unwind_Resume" else value), "source binding")
            relocs.append(dict(offset=off, type=kind, addend=-4, name=name,
                               source_address=addr, source_destination=resolved))
        check(len(relocs) == 9, "relocation count")
        row = dict(symbol=symbol, source_va=va, source_offset=len(excerpts),
                   source_body_sha256=v.sha(source), target_body_sha256=v.sha(body),
                   start=start, end=start + n, relocations=relocs,
                   metadata=metadata(src, va, n))
        row["comparison"] = verify_row(target, row, source, body)
        report["records"].append(row)
        excerpts.extend(source)
    return json.loads(json.dumps(report)), bytes(excerpts)


def shard(rows):
    path = str(HERE.relative_to(ROOT))
    windows = []
    for i, row in enumerate(rows):
        start = row["start"]
        role = "optional child" if start == CHILD else "root"
        windows.append(dict(
            id=f"node115-storage-a-root-release-{start:x}", component="storage",
            dependency="rust-core", target="node115", start=start, end=row["end"],
            label=f"Storage hash tree {role} drop ({start:#x})",
            source_kind="Rust core drop glue for SnapshotRoot with buffered BLAKE3 leaves",
            boundary_basis="Full #115 FDE and Rust 1.95 STT_FUNC, nine bound calls, equal CFI instructions and LSDA. BufWriter callee differs in extent and is excluded.",
            evidence=path + "/records.json", target_body_sha256=row["target_body_sha256"],
            source=dict(path=path + "/rebuilt.hex", encoding="hex", offset=row["source_offset"],
                        length=row["end"] - start, body_sha256=row["source_body_sha256"]),
            relocations=dict(path=path + "/records.json", pointer=["records", i, "relocations"])))
    return dict(schema_version=1, windows=windows)


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    target = v.Image(ROOT / "artifacts/node/115/hl-node", target=True)
    report, excerpts = build(target)
    report["inputs"] = {p.name: v.sha(p.read_bytes()) for p in [
        HERE / "Cargo.toml", HERE / "Cargo.lock", HERE / "probe.rs", BASE,
        ROOT / "src/node115-db/src/snapshot_root.rs", ROOT / "src/node115-abci-blake3/src/lib.rs"]}
    rows = report["records"]
    files = {HERE / "records.json": json.dumps(report, indent=2) + "\n",
             HERE / "rebuilt.hex": excerpts.hex() + "\n",
             SHARD: json.dumps(shard(rows), indent=2) + "\n"}
    if args.write:
        check(not SHARD.exists(), "shard exists")
        for path, data in files.items():
            path.write_text(data)
    else:
        for path, data in files.items():
            check(path.read_text() == data, str(path))
    print(HERE.name, v.SHA)
    for row in rows:
        print(hex(row["start"]), row["comparison"])
    print("BufWriter 350 vs 348, 14 references checked, no helper credit")


if __name__ == "__main__":
    main()

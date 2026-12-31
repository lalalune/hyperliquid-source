"""Static #115 scalar visitors and buffered BLAKE3 slow path."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = HERE.parent / "RE-009-i3910-a-root-release/verify_root.py"
spec = importlib.util.spec_from_file_location("root_release", BASE)
q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(q)
v, check = q.v, q.check
SHARD = ROOT / "research/byte-windows/storage-a-root-scalars.json"
DISPATCH = HERE.parent / "RE-009-i3910-a-root-dispatch/records.json"
ERROR = "drop_in_place$LT$std..io..error..Error"
COLD = "write_all_cold"
MESSAGE = b"\x0chash error: \xc0\x01\n\0"
EDGES = dict(v.BINDINGS,
             write_all_cold=(0x64DF4A8, 0x141ADB0),
             Display3fmt=(0x64DF4B0, 0x5CA84B0),
             format=(0x44A79D, None),
             __eprint=(0x64DF4B8, 0x5C9B900),
             error_drop=(0x141AB00, 0x141AB00),
             Blake3Hasher6update=(0x64DF510, 0x160B3A0),
             memmove=(0x64DF568, "memmove"),
             memcpy=(0x64DF508, "memcpy"),
             WriteZero=(0x63F3C20, None),
             bufwriter=(0x64C34D0, None),
             index=(0x64C3960, None),
             slice_index_fail=(0x64DF570, 0x16817E0),
             BufGuard=(0x64DF578, 0x5CAA040))
VISITOR = [COLD, "Display3fmt", "format", "__eprint", "error_drop", "error_drop",
           "_Unwind_Resume", "panic_in_cleanup"]
SLOW = ["Blake3Hasher6update", "memmove", "WriteZero", "memmove", "memcpy",
        "Blake3Hasher6update", "bufwriter", "slice_index_fail", "index", "slice_index_fail",
        "index", "slice_index_fail", "BufGuard", "_Unwind_Resume", "panic_in_cleanup"]
CASES = [(0x1419900, "visitors6double", VISITOR), (0x14199B0, "visitors4word", VISITOR),
         (0x1419D40, "visitors4byte", VISITOR), (0x141ADB0, COLD, SLOW),
         (0x141AB00, ERROR, ["_rjem_sdallocx"] * 4 + ["_Unwind_Resume"])]


def resolve(img, address, name):
    if name == "format":
        value = img.read(".rodata", address, len(MESSAGE))
        check(value == MESSAGE, "diagnostic")
        return value.hex()
    if name == "WriteZero":
        length, kind = struct.unpack("<QQ", img.read(".data.rel.ro", address + 8, 16))
        check((length, kind) == (33, 23), "WriteZero record")
        text = img.read(".rodata", img.got[address], length)
        check(text == b"failed to write the buffered data", "WriteZero message")
        return [text.decode(), kind]
    if name in ("bufwriter", "index"):
        return q.literal(img, address)
    if name == "error_drop":
        return address
    if name == "memcpy":
        return q.destination(img, address, "memmove")
    return q.destination(img, address, name)


def verify(target, row, source, body):
    start = row["start"]
    check(target.frames[start]["end"] == row["end"] == start + len(body), "extent")
    check(v.sha(source) == row["source_body_sha256"], "compiled bytes")
    result = v.compare(source, body, row["relocations"])
    check(result["relocation_qualified"], "difference outside relocations")
    roles = next(seq for va, _, seq in CASES if start == va)
    for field, role in zip(row["relocations"], roles, strict=True):
        off = field["offset"]
        check(role == field["name"] and
              v.rel32(source, row["source_va"], off) == field["source_address"], "Rust operand")
        address = v.rel32(body, start, off)
        expected, dest = EDGES[role]
        check(address == expected == field["target_address"], "target operand")
        value = resolve(target, address, role)
        check(value == field["target_value"] and
              value == (field["source_value"] if dest is None else dest), "binding")
    if row["credited"]:
        check(q.metadata(target, start, len(body)) == row["metadata"], "CFI/LSDA")
    return result


def build(target):
    out = ROOT / "work/storage-a/snapshot-vectors"
    subprocess.run(["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
                    "--bin", "snapshot-scalars", "--manifest-path", HERE / "Cargo.toml",
                    "--target-dir", out, "--", "-C", "link-arg=-Wl,--emit-relocs"],
                   cwd=ROOT, check=True)
    src = v.Image(out / "release/snapshot-scalars")
    symbols = [src.symbol(i) for i in range(src.sections[".symtab"]["size"] // 24)]

    def function(label):
        result, = [s for s in symbols if label in s[0] and s[3] == 2]
        return result

    report = dict(target_sha256=v.SHA, records=[])
    excerpts = bytearray()
    inputs = json.loads(DISPATCH.read_bytes())["rows"]
    for start, label, roles in CASES:
        symbol, va, size, _ = function(label)
        check(src.frames[va]["end"] == va + size, "Rust extent")
        source = src.read(".text", va, size)
        body = target.read(".text", start, size)
        relocs = []
        fields = [r for r in src.relas(".rela.text") if va <= r[0] < va + size]
        for (site, info, addend), role in zip(fields, roles, strict=True):
            offset, kind = site - va, info & 0xffffffff
            name, value, _, _ = src.symbol(info >> 32)
            address = v.rel32(source, va, offset)
            expected, dest = EDGES[role]
            actual = resolve(src, address, role)
            if dest is None or role == "error_drop":
                check(kind == (4 if role == "error_drop" else 2) and
                      address == value + addend + 4, "section relocation")
                if role == "error_drop":
                    check(address == function(ERROR)[1], "error destructor")
            else:
                check(kind == (4 if role == "_Unwind_Resume" else 9) and addend == -4, role)
                check(role in name and actual == (dest if isinstance(dest, str) else value), name)
                if role == "Display3fmt":
                    check("io5error" in name, "io::Error Display")
                if role == COLD:
                    check(actual == function(COLD)[1], "writer")
            relocs.append(dict(offset=offset, type=kind, addend=addend, name=role,
                               symbol=name, source_address=address, source_value=actual,
                               target_address=expected, target_value=resolve(target, expected, role)))
        slots = [r["slot"] for r in inputs if r["visitor"] == start]
        for r in inputs:
            if r["slot"] in slots:
                check(target.got[r["table"] + 24] == start, "descriptor")
        row = dict(symbol=symbol, source_va=va, source_offset=len(excerpts),
                   source_body_sha256=v.sha(source), target_body_sha256=v.sha(body),
                   start=start, end=start + size, slots=slots, relocations=relocs,
                   credited=label != ERROR)
        if row["credited"]:
            row["metadata"] = q.metadata(src, va, size)
            excerpts.extend(source)
        else:
            row["source_hex"] = source.hex()
            del row["source_offset"]
        row["comparison"] = verify(target, row, source, body)
        report["records"].append(row)
    check([r["slots"] for r in report["records"]] ==
          [[12, 25], [17, 24, 55], [23, 38, 46, 50], [], []], "slot coverage")
    return report, bytes(excerpts)


def shard(rows):
    path = str(HERE.relative_to(ROOT))
    windows = []
    labels = ["binary64", "qword", "byte", "BufWriter::write_all_cold"]
    for i, row in enumerate(rows):
        if not row["credited"]:
            continue
        start = row["start"]
        item = dict(
            id=f"node115-storage-a-root-scalars-{start:x}", component="storage",
            target="node115", start=start, end=row["end"],
            label=f"Storage snapshot root {labels[i]} ({start:#x})",
            source_kind="Independent Rust storage root visitor with std BufWriter",
            boundary_basis="Complete #115 FDE, Rust 1.95 STT_FUNC/FDE, CFI and LSDA. All link fields resolved including error data and cleanup.",
            evidence=path + "/records.json", target_body_sha256=row["target_body_sha256"],
            source=dict(path=path + "/rebuilt.hex", encoding="hex", offset=row["source_offset"],
                        length=row["end"] - start, body_sha256=row["source_body_sha256"]),
            relocations=dict(path=path + "/records.json", pointer=["records", i, "relocations"]))
        if start == 0x141ADB0:
            item["dependency"] = "rust-std"
        windows.append(item)
    return dict(schema_version=1, windows=windows)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    target = v.Image(ROOT / "artifacts/node/115/hl-node", target=True)
    report, excerpts = build(target)
    report["inputs"] = {str(p.relative_to(ROOT)): v.sha(p.read_bytes()) for p in [
        HERE / "Cargo.toml", HERE / "Cargo.lock", HERE / "probe.rs", HERE / "lib.rs",
        BASE, q.BASE, DISPATCH, ROOT / "src/node115-db/src/root_scalars.rs",
        ROOT / "src/node115-db/src/snapshot_root.rs", ROOT / "src/node115-db/src/root_dispatch.rs",
        ROOT / "src/node115-abci-blake3/src/lib.rs"]}
    rows = report["records"]
    archive = HERE / "records.json"
    hexfile = HERE / "rebuilt.hex"
    if args.write:
        check(not SHARD.exists(), "shard exists")
        archive.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        hexfile.write_text(excerpts.hex() + "\n")
        SHARD.write_text(json.dumps(shard(rows), indent=2, sort_keys=True) + "\n")
    else:
        saved = json.loads(archive.read_bytes())
        raw = bytes.fromhex(hexfile.read_text())
        pins = json.loads((ROOT / "research/byte-windows.json").read_bytes())["evidence_sha256"]
        for path in (archive, hexfile):
            check(v.sha(path.read_bytes()) == pins[str(path.relative_to(ROOT))], "archive pin")
        check(saved["target_sha256"] == v.SHA and report["inputs"] == saved["inputs"], "inputs")
        check(shard(saved["records"]) == json.loads(SHARD.read_bytes()), "shard")
        # Cargo path dependencies can change source addresses and symbol hashes.
        # Both sets of operands must resolve and pass comparison independently.
        for old, new in zip(saved["records"], rows, strict=True):
            for key in ("start", "end", "slots", "credited", "target_body_sha256"):
                check(old[key] == new[key], key)
            size = old["end"] - old["start"]
            native = target.read(".text", old["start"], size)
            check(v.sha(native) == old["target_body_sha256"], "target bytes")
            if old["credited"]:
                pos = old["source_offset"]
                source = raw[pos:pos + size]
            else:
                source = bytes.fromhex(old["source_hex"])
            check(verify(target, old, source, native) == old["comparison"], "archive")
            for x, y in zip(old["relocations"], new["relocations"], strict=True):
                for key in ("name", "offset", "type", "target_address", "target_value"):
                    check(x[key] == y[key], key)
        print("archived and fresh Rust excerpts identical:", raw == excerpts)
    print(HERE.name, v.SHA)
    for row in rows:
        print(hex(row["start"]), "credited", row["credited"], row["comparison"])


if __name__ == "__main__":
    main()

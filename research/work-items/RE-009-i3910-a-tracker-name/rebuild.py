"""Static slot-32 comparisons. No code from either ELF is executed."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = HERE.parent / "RE-009-i3910-a-root-scalars/verify_scalars.py"
spec = importlib.util.spec_from_file_location("scalars", BASE)
s = importlib.util.module_from_spec(spec)
spec.loader.exec_module(s)
v, check = s.v, s.check
SHARD = ROOT / "research/byte-windows/storage-a-tracker-name.json"
WRITER = 0x141A8C0
VISIT = 0x141B610
CREATE, MARK = 0x14CEAA0, 0x14CEAC0
ERROR = 0x141AB00
COLD = 0x141ADB0
ROLES = {
    VISIT: ["write_name"],
    WRITER: ["memcpy"] + s.VISITOR[:5] * 2 + [
        "error_drop", "panic_in_cleanup", "error_drop", "_Unwind_Resume", "panic_in_cleanup"],
    CREATE: [], MARK: [],
    ERROR: s.CASES[-1][2], COLD: s.SLOW, 0x2932150: ["_rjem_sdallocx"],
}
LABELS = {VISIT: "name visit", WRITER: "name length and bytes",
          CREATE: "empty branch constructor", MARK: "empty branch visit"}
EDGES = dict(s.EDGES, write_name=(WRITER, WRITER))
LOCAL = {"write_name": WRITER, "error_drop": ERROR}


def descriptor(image, address):
    size, align = struct.unpack("<QQ", image.read(".data.rel.ro", address + 8, 16))
    drop = image.got.get(address, 0)
    if not drop:
        check(image.read(".data.rel.ro", address, 8) == bytes(8), "null destructor")
    return [drop, size, align, image.got[address + 24], image.got[address + 32]]


def trace(target):
    slot = json.loads(s.DISPATCH.read_bytes())["rows"][32]
    check(slot["table"] == 0x644B6B8 and slot["state_offsets"] == [0x3D40], "slot 32")
    tables = {}
    for address, expected in [
        (slot["table"], [0x2C904B0, 56, 8, 0x26684D0, 0x2668470]),
        (0x643DF10, [0x2932150, 24, 8, VISIT, 0x141B600]),
        (0x643DF88, [0, 0, 1, MARK, CREATE]),
        (0x643DFB0, [0x2931060, 32, 8, 0x2D534D0, 0x2D4FBC0]),
    ]:
        check(descriptor(target, address) == expected, "descriptor")
        tables[hex(address)] = expected
    for site, table in [(0x26684DC, 0x643DF10), (0x26684F1, 0x643DF88), (0x2668506, 0x643DFB0)]:
        ins = target.read(".text", site, 7)
        check(ins[:3] == b"\x48\x8d\x0d" and v.rel32(ins, site, 3) == table, "table reference")
    thunk = target.read(".text", 0x141B600, 6)
    check(thunk[:2] == b"\xff\x25" and v.rel32(thunk, 0x141B600, 2) == 0x64DF4F8
          and target.got[0x64DF4F8] == 0x141A020, "name constructor")
    return tables


def metadata(img, va, size):
    frame = img.frames[va]
    check(frame["end"] == va + size, "FDE extent")
    if frame["lsda"] is not None:
        prefix = img.read(".gcc_except_table", frame["lsda"], 4)
        if prefix[:2] == b"\xff\x9b":
            return s.q.metadata(img, va, size)
        # io::Error cleanup has no type table and a short call-site length.
        check(prefix[:3] == b"\xff\xff\x01" and prefix[3] < 128, "cleanup LSDA")
        table = img.read(".gcc_except_table", frame["lsda"], 4 + prefix[3])
        head = img.read(".eh_frame", frame["fde"], 21)
        n = int.from_bytes(head[:4], "little") + 4
        check(head[16] == 4, "cleanup augmentation")
        cfi = img.read(".eh_frame", frame["fde"] + 21, n - 21).rstrip(b"\0")
        return dict(cfi=cfi.hex(), lsda=table.hex())
    head = img.read(".eh_frame", frame["fde"], 17)
    check(head[16] == 0, "FDE augmentation")
    n = int.from_bytes(head[:4], "little") + 4
    return dict(cfi=img.read(".eh_frame", frame["fde"] + 17, n - 17).rstrip(b"\0").hex())


def verify(target, row, src, body):
    va = row["start"]
    check(v.sha(src) == row["source_body_sha256"], "source hash")
    check(row["end"] == va + len(body), "end")
    comparison = v.compare(src, body, row["relocations"])
    check(comparison["relocation_qualified"], f"unmasked differences {va:#x}")
    for field, role in zip(row["relocations"], ROLES[va], strict=True):
        off = field["offset"]
        check(field["name"] == role and field["source_address"] ==
              v.rel32(src, row["source_va"], off), "compiled operand")
        address, dest = EDGES[role]
        check(v.rel32(body, va, off) == field["target_address"] == address, "target operand")
        value = address if role in LOCAL else s.resolve(target, address, role)
        check(value == field["target_value"] and value ==
              (field["source_value"] if dest is None else dest), "pointee or data")
    check(metadata(target, va, len(body)) == row["metadata"], f"CFI or LSDA {va:#x}")
    return comparison


def build(target):
    out = ROOT / "work/storage-a/snapshot-vectors"
    subprocess.run(["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
                    "--manifest-path", HERE / "Cargo.toml", "--target-dir", out,
                    "--bin", "tracker-name", "--", "-C", "link-arg=-Wl,--emit-relocs"],
                   cwd=ROOT, check=True)
    src = v.Image(out / "release/tracker-name")
    syms = [src.symbol(i) for i in range(src.sections[".symtab"]["size"] // 24)]

    def find(*parts, at=None):
        hit, = [x for x in syms if x[3] == 2 and all(p in x[0] for p in parts)
                and (at is None or x[1] == at)]
        return hit

    symbols = {VISIT: find("TrackerName", "5visit"), WRITER: find("10write_name"),
               CREATE: find("Marker", "6create"), MARK: find("Marker", "5visit"),
               0x2932150: find("drop_in_place", "TrackerName"), COLD: find(s.COLD)}
    ctor = find("TrackerName", "6create")
    tables = {}
    for key, visit, layout in [
        ("name", VISIT, [symbols[0x2932150][1], 24, 8, symbols[VISIT][1], ctor[1]]),
        ("marker", MARK, [0, 0, 1, symbols[MARK][1], symbols[CREATE][1]]),
    ]:
        base, = [a - 24 for a, d in src.got.items() if d == symbols[visit][1]]
        check(descriptor(src, base) == layout, "Rust table")
        tables[key] = dict(address=base, entries=layout)
    report = dict(target_sha256=v.SHA, target_tables=trace(target), source_tables=tables,
                  excluded_constructor=dict(source_size=ctor[2], target_thunk_size=6,
                    target_body_size=target.frames[0x141A020]["end"] - 0x141A020), records=[])
    raw = bytearray()
    for start, roles in ROLES.items():
        name, va, size, _ = symbols[start]
        code = src.read(".text", va, size)
        body = target.read(".text", start, size)
        fields = [r for r in src.relas(".rela.text") if va <= r[0] < va + size]
        relocs = []
        for (site, info, addend), role in zip(fields, roles, strict=True):
            offset, kind = site - va, info & 0xffffffff
            symbol, value, _, _ = src.symbol(info >> 32)
            address = v.rel32(code, va, offset)
            expected, dest = EDGES[role]
            if role in LOCAL:
                check(kind == 4 and address == value + addend + 4, "direct call")
                if role == "error_drop" and ERROR not in symbols:
                    symbols[ERROR] = find(s.ERROR, at=address)
                check(address == symbols[LOCAL[role]][1], "callee identity")
                actual = address
            else:
                actual = s.resolve(src, address, role)
                if dest is None:
                    check(kind == 2 and address == value + addend + 4, "data reference")
                else:
                    check(kind == (4 if role == "_Unwind_Resume" else 9) and addend == -4, role)
                    check(role in symbol and actual == (dest if isinstance(dest, str) else value), symbol)
                    if role == "Display3fmt":
                        check("io5error" in symbol, "Display")
                    if role == s.COLD:
                        check(actual == symbols[COLD][1], "writer")
            relocs.append(dict(offset=offset, type=kind, addend=addend, name=role,
                symbol=symbol, source_address=address, source_value=actual,
                target_address=expected, target_value=dest if dest is not None else actual))
        row = dict(start=start, end=start + size, symbol=name, source_va=va,
                   source_body_sha256=v.sha(code), target_body_sha256=v.sha(body),
                   source_offset=len(raw), metadata=metadata(src, va, size),
                   relocations=relocs, credited=start in LABELS)
        row["comparison"] = verify(target, row, code, body)
        report["records"].append(row)
        raw.extend(code)
    return report, bytes(raw)


def shard(report):
    path = str(HERE.relative_to(ROOT))
    windows = []
    for i, row in enumerate(report["records"]):
        start = row["start"]
        if start not in LABELS:
            continue
        item = dict(id=f"node115-storage-a-tracker-name-{start:x}", component="storage",
            target="node115", start=start, end=row["end"],
            label=f"Snapshot tracker {LABELS[start]} ({start:#x})",
            source_kind="Independent Rust RootInput and buffered writer",
            boundary_basis="Complete #115 FDE, Rust STT_FUNC/FDE and CFI. Linked references and LSDA checked where present.",
            evidence=path + "/records.json", target_body_sha256=row["target_body_sha256"],
            source=dict(path=path + "/rebuilt.hex", encoding="hex", offset=row["source_offset"],
                        length=row["end"] - start, body_sha256=row["source_body_sha256"]))
        if row["relocations"]:
            item["relocations"] = dict(path=path + "/records.json", pointer=["records", i, "relocations"])
        windows.append(item)
    return dict(schema_version=1, windows=windows)


def inputs():
    files = [HERE / name for name in ("probe.rs", "lib.rs", "Cargo.toml", "Cargo.lock")]
    files += [BASE, BASE.with_name("lib.rs"), s.q.BASE, s.BASE, s.DISPATCH,
              ROOT / "src/node115-abci-blake3/src/lib.rs"]
    files += [ROOT / "src/node115-db/src" / name
              for name in ("tracker_name.rs", "snapshot_root.rs", "root_dispatch.rs")]
    return {str(p.relative_to(ROOT)): v.sha(p.read_bytes()) for p in files}


def replay(target, report, raw):
    check(report["inputs"] == inputs() and report["target_sha256"] == v.SHA, "pins")
    check(report["target_tables"] == trace(target), "tables")
    rows = report["records"]
    check([x["start"] for x in rows] == list(ROLES), "body inventory")
    symbols = {x["start"]: x["source_va"] for x in rows}
    pos = 0
    for row in rows:
        va = row["start"]
        size = row["end"] - va
        check(row["source_offset"] == pos and row["credited"] == (va in LABELS), "scope")
        body = target.read(".text", va, size)
        check(v.sha(body) == row["target_body_sha256"], "body digest")
        for field in row["relocations"]:
            role = field["name"]
            if role in LOCAL or role == s.COLD:
                link = COLD if role == s.COLD else LOCAL[role]
                check(field["source_value"] == symbols[link], "source destination")
        check(verify(target, row, raw[pos:pos + size], body) == row["comparison"], "comparison")
        pos += size
    check(pos == len(raw), "excerpt length")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    target = v.Image(ROOT / "artifacts/node/115/hl-node", target=True)
    report, raw = build(target)
    report["inputs"] = inputs()
    replay(target, report, raw)
    archive, blob = HERE / "records.json", HERE / "rebuilt.hex"
    if args.write:
        check(not SHARD.exists(), "shard exists")
        subprocess.run(["python3", "tools/byte_window_overlaps.py"], cwd=ROOT, check=True)
        for file, value in [(archive, report), (SHARD, shard(report))]:
            file.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
        blob.write_text(raw.hex() + "\n", encoding="utf-8")
    else:
        saved = json.loads(archive.read_bytes())
        excerpts = bytes.fromhex(blob.read_text(encoding="utf-8"))
        replay(target, saved, excerpts)
        check(shard(saved) == json.loads(SHARD.read_bytes()), "shard")
        for old, new in zip(saved["records"], report["records"], strict=True):
            for x, y in zip(old["relocations"], new["relocations"], strict=True):
                for key in ("offset", "name", "type", "target_address", "target_value"):
                    check(x[key] == y[key], key)
        print("archived and live linked excerpts identical", raw == excerpts)
    print(HERE.name, v.SHA)
    for row in report["records"]:
        print(hex(row["start"]), "credited", row["credited"], row["comparison"])
    print("uncredited name constructor", report["excluded_constructor"])


if __name__ == "__main__":
    main()

"""RE-009 slot 32 release with both storage representations, static only."""
import argparse
import importlib.util
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = HERE.parent / "RE-009-i3910-a-tracker-name/rebuild.py"
spec = importlib.util.spec_from_file_location("tracker_fields", BASE)
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)
v, check = r.v, r.check
SHARD = ROOT / "research/byte-windows/storage-a-tracker-owner.json"
OWNER, MAP, TREE, RING = 0x2C904B0, 0x2931060, 0x2472A10, 0x24FC440
FREE, RESUME, PANIC = "_rjem_sdallocx", "_Unwind_Resume", "panic_in_cleanup"
COMMON = ["BTreeMap", "VecDeque", FREE, FREE, RESUME]
ROLES = {OWNER: [FREE] + COMMON, MAP: COMMON,
         TREE: ["dying_next", "tree_row", "dying_next", "DropGuard", RESUME, PANIC],
         RING: ["ring_row"] * 3 + [PANIC, "ring_row", "Dropper", RESUME, PANIC, PANIC]}
DIRECT = {"BTreeMap": TREE, "VecDeque": RING, "dying_next": 0x2449200,
          "tree_row": 0x2431960, "ring_row": 0x24AFEA0,
          "DropGuard": 0x24365B0, "Dropper": 0x24B36B0}
SYMBOLS = {"tree_row": "drop_in_place$LT$tracker_owner..Row$GT$",
           "ring_row": "drop_in_place$LT$$LP$$LP$$RP$$C$tracker_owner..Row"}


def pins():
    paths = [HERE / name for name in ("Cargo.toml", "Cargo.lock", "probe.rs")]
    paths.extend(ROOT / "src/node115-db/src" / (name + ".rs") for name in
                 ("tracker", "tracker_name", "root_dispatch", "snapshot_root"))
    paths.extend([ROOT / "src/node115-base/src/l1_map.rs", BASE, r.s.BASE, r.s.q.BASE, r.BASE])
    return {str(p.relative_to(ROOT)): v.sha(p.read_bytes()) for p in paths}


def verify(img, row, compiled, native):
    start = row["start"]
    check(row["end"] == start + len(native), "extent")
    check(v.sha(compiled) == row["source_body_sha256"], "compiled digest")
    result = v.compare(compiled, native, row["relocations"])
    check(result["relocation_qualified"], "body")
    for field, role in zip(row["relocations"], ROLES[start], strict=True):
        offset = field["offset"]
        check(field["name"] == role and field["addend"] == -4, "role")
        source = v.rel32(compiled, row["source_va"], offset)
        check(source == field["source_address"], "Rust operand")
        address = v.rel32(native, start, offset)
        check(address == field["target_address"], "target operand")
        if role in DIRECT:
            check(address == DIRECT[role] and source == field["source_destination"], "direct")
            check(address in img.frames, "callee entry")
            dest = address
        else:
            slot, expected = v.BINDINGS[role]
            check(address == slot, "slot")
            dest = img.resolve(slot, role)
            check(dest == expected, "import or GOT")
        check(dest == field["target_destination"], "destination")
    check(r.metadata(img, start, len(native)) == row["metadata"], "CFI/LSDA")
    return result


def build(img):
    out = ROOT / "work/storage-a/snapshot-vectors"
    subprocess.run(["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
                    "--manifest-path", HERE / "Cargo.toml", "--target-dir", out,
                    "--bin", "tracker-owner", "--", "-C", "link-arg=-Wl,--emit-relocs"],
                   cwd=ROOT, check=True)
    src = v.Image(out / "release/tracker-owner")
    symbols = [src.symbol(i) for i in range(src.sections[".symtab"]["size"] // 24)]

    def find(label):
        sym, = [a for a in symbols if a[3] == 2 and label in a[0]]
        return sym[1]

    addresses = {OWNER: find("drop_in_place$LT$tracker_owner..tracker..Tracker"),
                 MAP: find("drop_in_place$LT$node115_base..l1_map..L1Map$LT$$LP$$RP$$C$tracker_owner..Row")}
    report = dict(target_sha256=v.SHA, inputs=pins(), descriptors=r.trace(img), records=[])
    raw = bytearray()
    for start, roles in ROLES.items():
        va = addresses[start]
        name, _, size, _ = next(x for x in symbols if x[1] == va and x[3] == 2)
        code = src.read(".text", va, size)
        body = img.read(".text", start, size)
        fields = []
        for (off, kind, symbol, value), role in zip(r.s.q.fields(src, va, size), roles, strict=True):
            address = v.rel32(code, va, off)
            native = v.rel32(body, start, off)
            check(SYMBOLS.get(role, role) in symbol, symbol)
            check(kind == (9 if role in (FREE, PANIC) else 4), "relocation type")
            if role in DIRECT:
                check(address == value and value in src.frames, "source FDE")
                check(addresses.setdefault(DIRECT[role], value) == value, "aliased call")
                source_dest, target_dest = address, native
            else:
                source_dest = src.resolve(address, role)
                check(source_dest == (role if role == RESUME else value), "Rust binding")
                target_dest = img.resolve(native, role)
            fields.append(dict(offset=off, type=kind, addend=-4, name=role, symbol=symbol,
                               source_address=address, source_destination=source_dest,
                               target_address=native, target_destination=target_dest))
        row = dict(start=start, end=start + size, symbol=name, source_va=va,
                   source_body_sha256=v.sha(code), target_body_sha256=v.sha(body),
                   source_offset=len(raw), metadata=r.metadata(src, va, size),
                   relocations=fields, credited=start == OWNER)
        row["comparison"] = verify(img, row, code, body)
        report["records"].append(row)
        raw.extend(code)
    report["uncredited_descendants"] = {
        role: dict(source_length=src.frames[addresses[a]]["end"] - addresses[a],
                   target_length=img.frames[a]["end"] - a)
        for role, a in DIRECT.items() if a not in ROLES}
    return report, bytes(raw)


def replay(img, report, raw):
    check(report["target_sha256"] == v.SHA and report["inputs"] == pins(), "inputs")
    check(r.trace(img) == report["descriptors"], "tracker descriptor")
    rows = report["records"]
    check([x["start"] for x in rows] == list(ROLES), "inventory")
    bindings = {x["start"]: x["source_va"] for x in rows}
    pos = 0
    for row in rows:
        start = row["start"]
        size = row["end"] - start
        check(pos == row["source_offset"] and row["credited"] == (start == OWNER), "scope")
        native = img.read(".text", start, size)
        check(v.sha(native) == row["target_body_sha256"], "target hash")
        for field in row["relocations"]:
            if field["name"] in DIRECT:
                addr = DIRECT[field["name"]]
                dst = field["source_destination"]
                check(bindings.setdefault(addr, dst) == dst, "Rust callee")
        check(verify(img, row, raw[pos:pos+size], native) == row["comparison"], "archive")
        pos += size
    check(pos == len(raw) and len(set(bindings.values())) == len(bindings), "distinct callees")


def shard(report):
    row = report["records"][0]
    path = str(HERE.relative_to(ROOT))
    window = dict(id="node115-storage-a-tracker-owner-2c904b0", target="node115",
                  component="storage", dependency="rust-core", start=OWNER, end=row["end"],
                  label="Storage slot 32 tracker release (0x2c904b0)",
                  source_kind="Rust core drop glue for owned tracker with L1Map records",
                  boundary_basis="Complete #115 FDE, Rust STT_FUNC/FDE and CFI/LSDA. Six resolved references with both map paths recompiled.",
                  evidence=path + "/records.json", target_body_sha256=row["target_body_sha256"],
                  source=dict(path=path + "/rebuilt.hex", encoding="hex", offset=0,
                              length=row["end"] - OWNER, body_sha256=row["source_body_sha256"]),
                  relocations=dict(path=path + "/records.json", pointer=["records", 0, "relocations"]))
    return dict(schema_version=1, windows=[window])


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    img = v.Image(ROOT / "artifacts/node/115/hl-node", target=True)
    report, raw = build(img)
    replay(img, report, raw)
    archive, blob = HERE / "records.json", HERE / "rebuilt.hex"
    if args.write:
        check(not SHARD.exists(), "shard exists")
        subprocess.run(["python3", "tools/byte_window_overlaps.py"], cwd=ROOT, check=True)
        for file, value in [(archive, report), (SHARD, shard(report))]:
            file.write_text(json.dumps(value, indent=2) + "\n")
        blob.write_text(raw.hex() + "\n")
    else:
        saved = json.loads(archive.read_bytes())
        excerpts = bytes.fromhex(blob.read_text())
        replay(img, saved, excerpts)
        check(shard(saved) == json.loads(SHARD.read_bytes()), "shard")
        print("archived and live linked excerpts identical", raw == excerpts)
    print(HERE.name, v.SHA)
    for row in report["records"]:
        print(hex(row["start"]), "credited", row["credited"], row["comparison"])
    print("uncredited", report["uncredited_descendants"])


if __name__ == "__main__":
    main()

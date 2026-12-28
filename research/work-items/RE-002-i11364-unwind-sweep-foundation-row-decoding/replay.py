"""RE-001 #3906 / RE-002 #11364. Node #115 MessagePack map rows."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import struct


MANIFEST_EXTERNAL = frozenset(set())


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    from hashlib import sha256
    here = Path(__file__).resolve().parent
    entries = manifest_entries((here / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(here).as_posix() for p in here.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((here / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

HERE = Path(__file__).resolve().parent
TEXT = HERE.with_name("RE-001-node115-alt-hinted-string-rows-5981140")
visitors = runpy.run_path(str(HERE.with_name("RE-002-i11364-unwind-sweep-foundation-map-visitors") / "replay.py"))
lib = runpy.run_path(str(HERE.with_name("RE-002-i11364-unwind-sweep-foundation-smallmap") / "replay.py"))
shared, uc, require = (lib[k] for k in ("shared", "uc", "require"))
U64, U32 = 0x5981140, 0x5987BC0
SIZES = {U64: 814, U32: 838}
CALLERS = {U64: 0x4977610, U32: 0x48F4F00}
SITES = {
    U64: [(197, 19, 795, 0), (252, 39, 755, 0), (328, 9, 753, 0), (337, 477, 0, 0)],
    U32: [(197, 19, 817, 0), (252, 39, 775, 0), (329, 11, 773, 0), (340, 498, 0, 0)],
}
SOURCE = json.loads((TEXT / "records.json").read_bytes())
MODELS = {int(m["address"], 16): m for m in SOURCE["models"]}


def extract(root, units):
    found = {a: [] for a in SIZES}
    for path in sorted((root / str(units)).glob("*.rcgu.o")):
        data = path.read_bytes()
        if b"9visit_map" not in data:
            continue
        obj = uc.Object(data)
        for names, sec, off, n in obj.functions():
            for a, model in MODELS.items():
                if any(re.search(model["symbol"], name) for name in names):
                    name, = names
                    found[a].append((obj, sec, off, n, name, [name]))
    rows = []
    for a, items in found.items():
        require(len(items) == 1, "unique text reader")
        row = lib["record"](a, str(units), items)
        row["packet"] = HERE.name
        rows.append(row)
    return rows


def rebuild(root, image):
    # All eight visitor objects must reproduce the original probe's raw bodies,
    # relocation spans, addends, literal bytes and frames. Only names may change.
    prior = json.loads((visitors["HERE"] / "records.json").read_bytes())
    current = dict(target_sha256=uc.SHA256)
    for mode in ("direct", "staged"):
        rows = visitors["extract"](root / mode)
        for row, original in zip(rows, prior[mode], strict=True):
            require("4maps" in row["names"][6] and "16from_unique_rows" in row["names"][6],
                    "base constructor")
            require(json.loads(json.dumps(row)) == dict(original, names=row["names"]), "base reader bytes")
        current[mode] = rows
    placed, report, _ = visitors["compare"](current, image)
    require(placed == (visitors["HERE"] / "placed.bin").read_bytes() and
            report == json.loads((visitors["HERE"] / "differences.json").read_bytes()), "visitor comparison")
    return dict(target_sha256=uc.SHA256, rows=extract(root, 8), control=extract(root, 16),
                constructors={k: [r["names"][6] for r in current[k]] for k in ("direct", "staged")})


def place(row, image, units):
    a = row["start"]
    model, n = MODELS[a], SIZES[a]
    require(row["packet"] == HERE.name and row["model"] == str(units)
            and re.search(model["symbol"], row["symbol"]), "text reader identity")
    raw = bytearray.fromhex(row["body"])
    code = image.body(a, n)
    require(len(raw) == n == image.frame(a)["range"] and
            sha256(raw).hexdigest() == model["body_sha256"] and
            sha256(code).hexdigest() == model["target_body_sha256"], "body digests")
    pc = CALLERS[a] + 0x135
    require(image.frame(CALLERS[a])["range"] == 2073 and
            image.body(pc, 5) == b"\xe8" + struct.pack("<i", a-pc-5), "caller")
    refs = lib["references"](lib["decoder"](), code, a)
    require(list(refs) == [p for p, _ in row["relocations"]], "operand positions")
    roles = ("_rjem_malloc", "anon.", "6String", "deserialize_newtype_struct", "8grow_one",
             "16from_unique_rows", "_rjem_sdallocx", "_rjem_sdallocx", "_rjem_sdallocx", "anon.",
             "6custom", "12handle_error", "_rjem_sdallocx", "13drop_in_place", "_Unwind_Resume",
             "13drop_in_place", "_Unwind_Resume")
    width = "y" if a == U64 else "m"
    require("9___Visitor"+width+"EE" in row["names"][3] and
            "_"+width+"EE16from_unique_rows" in row["names"][5] and
            all("_"+width+"EEEE" in row["names"][i] for i in (13, 15)), "integer type")
    fields = zip(row["relocations"], row["addends"], row["names"], roles, model["fields"], strict=True)
    for (p, kind), add, sym, role, field in fields:
        require((p, kind, add) == (field["offset"], field["kind"], -4) and field["addend"] == add
                and role in sym and raw[p:p+4] == bytes(4), "operand binding")
        dest = int(field.get("slot", field["target"]), 16)
        require(refs[p] == dest, "destination")
        if kind == 9:
            require(image.slots.get(dest) == field["target"], "GOT target")
        elif kind == 4:
            require(dest == visitors["resume"](image) if role == "_Unwind_Resume" else dest in image.fdes,
                    "direct call")
        else:
            literal = bytes.fromhex(field["data"])
            at = image._offset(".rodata", dest)
            require(kind == 2 and image.data[at:at+len(literal)] == literal, "literal")
        struct.pack_into("<i", raw, p, dest-(a+p+4))
    require(raw == code, "placed text reader")
    require(image.frame(a)["sites"] == SITES[a], "cleanup sites")
    frame = shared["decode"](row["frame"])
    require(row["fde_bytes"] == 16 + len(frame["cfa"]), "source FDE length")
    target = image.frame(a)
    if a == U64 and units == 16:
        require(uc.differences(frame, target) == ["cfa"] and frame["cfa"] == target["cfa"]+bytes(4),
                "CFA control")
    else:
        require(not uc.differences(frame, target), "frame differs")
    require(shared["ledger"].frame_digest(frame) == row["record"], "record digest")
    return bytes(raw)


def compare(doc, image):
    require(doc["target_sha256"] == SOURCE["target_sha256"] == uc.SHA256, "target")
    for group, units in (("rows", 8), ("control", 16)):
        require([r["start"] for r in doc[group]] == list(SIZES), "reader set")
        for row in doc[group]:
            place(row, image, units)
    return shared["check"](doc["rows"], image, SIZES)


def main():
    check_manifest()
    parser = argparse.ArgumentParser()
    parser.add_argument("--objects", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(not args.write or args.objects, "write requires fresh objects")
    image = uc.load_target()
    path = HERE / "records.json"
    doc = rebuild(args.objects, image) if args.objects else json.loads(path.read_bytes())
    ledger = compare(doc, image)
    for file, data in ((path, json.dumps(doc, indent=2)+"\n"), (HERE / "results.tsv", ledger)):
        if args.write:
            file.write_text(data)
        require(file.read_text() == data, file.name)
    print("Linux x86-64 #115", uc.SHA256)
    if args.objects:
        print("Base reader matches all eight probe bodies and frames. Staged Vault still differs at four offsets.")
    print("Text readers 0x5981140 and 0x5987bc0, 1652 bytes, 34 placements, both frames exact.")
    print("16-unit control at 0x5981140 has four extra CFA padding bytes.")


if __name__ == "__main__":
    main()

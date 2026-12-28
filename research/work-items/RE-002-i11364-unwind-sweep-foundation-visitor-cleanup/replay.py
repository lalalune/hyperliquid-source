"""RE-002 #11364 / RE-001 #3906. Protected calls in #115 MessagePack row visitors."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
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
lib = runpy.run_path(str(HERE.with_name("RE-002-i11364-unwind-sweep-foundation-smallmap") / "replay.py"))
shared, uc, require = (lib[k] for k in ("shared", "uc", "require"))
resume = runpy.run_path(str(HERE.with_name("RE-002-i11364-unwind-sweep-foundation-map-visitors") / "replay.py"))["resume"]
MODELS = {
    "target": "RE-001-node115-l1map-rmp-visitors-validator-state",
    "hinted": "RE-001-node115-l1map-hinted-rows",
    "evm": "RE-001-node115-l1map-rmp-visitors-evm",
    "evm4": "RE-001-i3912-l1map-rmp-evm-cgu4",
}
# Length, build, caller, type marker, landing offsets for decoding and growth.
PLAN = {
    0x5969CC0: (1218, "target", 0x4AFFE20, "14ValidatorState", 1191, 1167),
    0x596A310: (935, "evm", 0x4B94970, "10FixedBytes", 897, 897),
    0x597CEC0: (853, "hinted", 0x496F2B0, "11Unvalidated", 815, 815),
    0x59804D0: (750, "hinted", 0x48D96F0, "13ColdHardVoter", 708, 708),
    0x59807C0: (1102, "evm4", 0x48B6D00, "7UserUsd", 1075, 982),
    0x5983B50: (979, "evm", 0x4B84760, "17TransactionSigned", 952, 931),
    0x5998880: (737, "evm4", 0x4B94970, "10FixedBytes", 699, 699),
    0x59ABE70: (719, "evm", 0x4B84760, "17TransactionSigned", 692, 671),
}
SIZES = {a: row[0] for a, row in PLAN.items()}
SEQ = {0x5998880, 0x59ABE70}
DATA = {0x92548A: b"CValidator", 0x9254DD: b"ColdHardVoter", 0x45A0EC: b"User",
        0x91B781: b"Unvalidated", 0x9385EC: b"duplicate key"}
SLOTS = {0x64DF480: "_rjem_malloc", 0x64DF498: "12handle_error",
         0x64DF4A0: "_rjem_sdallocx", 0x64DF4C0: "16panic_in_cleanup"}


def matches(a, name):
    return all(token in name for token in ("5L1Map", "4Rows", PLAN[a][3], "13ReadRefReader",
                                           "9visit_seq" if a in SEQ else "9visit_map"))


def rebuild(root):
    found = {a: [] for a in PLAN}
    for mode in MODELS:
        for path in sorted((root / mode).rglob("alt*bin-*.rcgu.o")):
            buf = path.read_bytes()
            if b"9visit_" not in buf:
                continue
            obj = uc.Object(buf)
            for names, sec, start, size in obj.functions():
                for a, (n, model, *_) in PLAN.items():
                    if model == mode and n == size and any(matches(a, name) for name in names):
                        name, = names
                        found[a].append((obj, sec, start, n, name, [name]))
    rows = []
    for a, items in found.items():
        require(len(items) == 1, f"expected one compiler instance for {a:#x}")
        rows.append(dict(lib["record"](a, PLAN[a][1], items), packet=HERE.name))
    return dict(target_sha256=uc.SHA256, rows=rows)


def bindings():
    doc = json.loads((HERE.with_name("RE-001-node115-agy-foundation-relocation-fields") / "records.json").read_bytes())
    require(doc["target"]["sha256"] == uc.SHA256, "placement digest")
    return {r["start"]: r for r in doc["records"] if r["start"] in PLAN}


def cleanup(a, code, calls):
    # Growth owns one decoded row outside the Vec. After that row's
    # destructor the short branch skips the decode pad's exception save.
    decode, grow = PLAN[a][-2:]
    if decode == grow:
        require(all(action == 0 and pad == decode for _, _, _, pad, action in calls), "simple pad")
        return
    require(code[grow:grow+3] == code[decode:decode+3] == bytes.fromhex("4889c3"), "exception save")
    drops = {off: dest for off, role, dest, _, action in calls if role == "13drop_in_place" and action and off > grow}
    first, last = min(drops), max(drops)
    require(grow < first < decode < last and drops[first] != drops[last], "row and vector drops")
    branch = first + 5
    require(code[branch] == 0xeb and branch + 2 + struct.unpack_from("<b", code, branch+1)[0] == decode+3,
            "join vector cleanup")


def place(row, old, image, unwind):
    a = row["start"]
    n, mode, caller, _, decode_pad, grow_pad = PLAN[a]
    require(row["packet"] == HERE.name and row["model"] == mode and matches(a, row["symbol"]),
            "visitor identity")
    src = json.loads((HERE.with_name(MODELS[mode]) / "census.json").read_bytes())
    require(src["target_sha256"] == uc.SHA256, "source digest")
    original, = [r for r in src["windows"] if r["start"] == a]
    raw = bytearray.fromhex(row["body"])
    target = image.body(a, n)
    require(n == len(raw) == image.frame(a)["range"] and row["fde_bytes"] == 84, "body or FDE length")
    require(sha256(raw).hexdigest() == original["body_sha256"] == old["source_body_sha256"] and
            sha256(target).hexdigest() == old["target_body_sha256"] == original["target_body_sha256"], "body digest")
    pc = caller + (0x1E3 if a in SEQ else 0x135)
    require(image.frame(caller)["range"] == 2073 and image.body(pc, 5) == b"\xe8"+struct.pack("<i", a-pc-5),
            "caller dispatch")
    refs = lib["references"](lib["decoder"](), target, a)
    require(list(refs) == [i for i, _ in row["relocations"]], "operand offsets")
    protected = []
    for (i, kind), name, add, field in zip(row["relocations"], row["names"], row["addends"], old["fields"], strict=True):
        dest = int(field["destination"], 16)
        require((i, kind, add) == (field["offset"], field["kind"], field["addend"]) and
                add == -4 and refs[i] == dest and raw[i:i+4] == bytes(4), "relocation")
        struct.pack_into("<i", raw, i, dest-(a+i+4))
        if kind == 2:
            text = DATA[dest]
            pos = image._offset(".rodata", dest)
            require("anon." in name and image.data[pos:pos+len(text)] == text, "literal")
            continue
        if kind == 9:
            role = SLOTS.get(dest, "8grow_one")
            require(role in name and image.slots.get(dest) == field["got_target"], "indirect callee")
            dest = int(field["got_target"], 16)
            start = i-2
        else:
            require(kind == 4 and (dest == unwind if name == "_Unwind_Resume" else dest in image.fdes),
                    "direct callee")
            role, = [s for s in ("9any_inner", "deserialize_newtype_struct", "16from_unique_rows",
                                 "4drop", "13drop_in_place", "6custom", "_Unwind_Resume") if s in name]
            start = i-1
        for base, length, pad, action in image.frame(a)["sites"]:
            if pad and base <= start < base+length:
                require(i+4 <= base+length, "partial protected instruction")
                if role == "8grow_one":
                    require(pad == grow_pad, "growth pad")
                elif role in ("9any_inner", "deserialize_newtype_struct"):
                    require(pad == decode_pad, "decode pad")
                if action:
                    require(action == 1 and role == "13drop_in_place" and
                            refs.get(pad+2) == 0x64DF4C0, "nested cleanup")
                protected.append([start, role, hex(dest), pad, action])
    require(bytes(raw) == target, "placed code")
    require({r[3] for r in protected} == {p for _, _, p, _ in image.frame(a)["sites"] if p}, "unbound pad")
    cleanup(a, target, protected)
    return protected


def compare(doc, image):
    require(doc["target_sha256"] == uc.SHA256, "digest")
    old, unwind = bindings(), resume(image)
    edges = {hex(r["start"]): place(r, old[r["start"]], image, unwind) for r in doc["rows"]}
    return shared["check"](doc["rows"], image, SIZES), edges


def main():
    check_manifest()
    parser = argparse.ArgumentParser()
    parser.add_argument("--objects", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(not args.write or args.objects, "write requires fresh objects")
    path = HERE / "records.json"
    doc = rebuild(args.objects) if args.objects else json.loads(path.read_bytes())
    ledger, edges = compare(doc, uc.load_target())
    for file, data in ((path, json.dumps(doc, indent=2)+"\n"), (HERE / "results.tsv", ledger),
                       (HERE / "protected.json", json.dumps(edges, indent=2)+"\n")):
        if args.write:
            file.write_text(data)
        require(file.read_text() == data, file.name)
    print("Linux x86-64 #115", uc.SHA256)
    print("Fresh objects" if args.objects else "Saved records", len(edges), "visitors,", sum(SIZES.values()),
          "bytes,", sum(len(r["relocations"]) for r in doc["rows"]), "placements, all frames exact")
    print(sum(map(len, edges.values())), "protected calls,", sum(r[4] for e in edges.values() for r in e),
          "nested cleanup calls")


if __name__ == "__main__":
    main()

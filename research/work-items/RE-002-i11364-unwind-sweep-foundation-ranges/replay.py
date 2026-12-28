"""RE-001 #3906 / RE-002 #11364. Compare the #115 ordered map ranges and splits."""
import argparse
from collections import Counter
import csv
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent

MANIFEST_EXTERNAL = frozenset()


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
    entries = manifest_entries((HERE / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(HERE).as_posix() for p in HERE.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((HERE / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

shared = runpy.run_path(str(HERE.with_name("RE-002-i11364-unwind-sweep-foundation-readers") / "replay.py"))
uc, require = shared["uc"], shared["require"]
resume = runpy.run_path(str(HERE.with_name("RE-002-i11364-unwind-sweep-foundation-map-visitors") / "replay.py"))["resume"]
OBJECTS = {
    "address": "address/down.down.*.o",
    "history": "history/probe.probe.*.o",
    "history-v0": "history-v0/probe.probe.*.o",
    "outlined": "outlined/split.split.*.o",
    "search": "search/split.split.*.o",
    "keep": "keep/*.final.o",
    "paired": "paired/*.final.o",
    "tracker4": "tracker4/w7_split.w7_split.*.o",
    "tracker6": "tracker6/w7_split.w7_split.*.o",
    "standalone": "standalone/*.final.o",
    "uint": "uint/release/deps/probe-*.probe.*.rcgu.o",
    "row4": "tracker/row4/objects/*.o",
    "row6": "tracker/row6/objects/*.o",
}
CONTROLS = {"history-v0": "history", "keep": "standalone", "paired": "uint",
            "tracker4": "row4", "tracker6": "row6"}
SLOTS = {
    0x64DF480: (0x6355830, "malloc"),
    0x64DF498: (0x141E264, "handle_error"),
    0x64DF4C0: (0x1680CAB, "panic_in_cleanup"),
    0x64DF508: (None, "memcpy"),
    0x64DF570: (0x16817E0, "slice_index_fail"),
    0x64DF6B8: (0x1680E80, "panic_fmt"),
    0x64DF830: (0x1680C10, "unwrap_failed"),
}
PATHS = {0x644F690: 0x44D3F6, 0x64BB250: 0x44D3F6, 0x6451D08: 0x44F0E9,
         0x649CD88: 0x44F0E9, 0x642FB90: 0x4449E9, 0x64A36B8: 0x4449E9}
MESSAGE = b"`at` out of bounds"


def plan():
    with (HERE/"plan.tsv").open() as source:
        rows = list(csv.DictReader(source, delimiter="\t"))
    result = {}
    for row in rows:
        a = int(row["start"], 16)
        sites = [[int(x, 16) for x in pair.split(":")] for pair in row["caller_and_site"].split(",")]
        dests = [int(x, 16) for x in row["destinations"].split(",")]
        result[a] = (int(row["bytes"]), row["model"], sites, dests)
    require(len(rows) == len(result) == 16 and list(result) == sorted(result), "plan starts")
    with shared["INVENTORY"].open() as source:
        owned = {int(r["start"], 16): int(r["end"], 16) for r in csv.DictReader(source, delimiter="\t")
                 if r["decision"] == "foundation"}
    require(all(owned.get(a) == a+n for a, (n, *_) in result.items()), "inventory extent")
    return result


def constant(objects, obj, sym):
    def resolve(unit, index):
        _, _, section, off, size = unit.syms[index]
        if not section:
            name = unit.symbol(index)
            (unit, section, off, size), = [
                (other, sec, pos, n) for other in objects for j, (_, _, sec, pos, n) in enumerate(other.syms)
                if sec and other.symbol(j) == name]
        raw = unit.section(section)
        return raw[off:off+size] if size else raw[off:], unit.relocations(section).get(off), unit

    data, link, obj = resolve(obj, sym)
    if not link:
        return [data.hex()]
    kind, name, addend = link
    require((kind, addend) == (1, 0), "location pointer")
    path, nested, _ = resolve(obj, name)
    require(nested is None, "source path")
    return [data.hex(), path.hex()]


def extract(objects, model, a, n, image):
    matches = []
    target = image.body(a, n)
    for obj in objects:
        for names, sec, off, size in obj.functions():
            if size != n:
                continue
            code, spans = obj.body(sec, off, size)
            if not uc.same_code(code, spans, target):
                continue
            symbol, = names
            fields = [(pos-off, k, j, add) for pos, (k, j, add) in sorted(obj.relocations(sec).items())
                      if off <= pos < off+n]
            require(tuple((i, 4) for i, *_ in fields) == spans, "ELF field widths")
            frame = obj.frame(sec, off)
            section, begin, end, *_ = obj._sites[sec, off]
            extent = len(obj.section(section))
            matches.append(dict(start=a, packet=HERE.name, model=model, symbol=symbol, body=code.hex(),
                                relocations=[[i, k] for i, k, _, _ in fields],
                                names=[obj.symbol(j) for _, _, j, _ in fields],
                                addends=[add for _, _, _, add in fields],
                                data=[constant(objects, obj, j) for _, k, j, _ in fields if k == 2],
                                fde=[begin, end, extent],
                                frame={k: frame[k].hex() if isinstance(frame[k], bytes) else frame[k]
                                       for k in uc.FIELDS}, record=shared["ledger"].frame_digest(frame)))
    require(len(matches) == 1, f"{model} {a:#x}: expected one full object match, got {len(matches)}")
    return matches[0]


def rebuild(path, image):
    rows, controls = [], []
    specs = plan()
    for model, pattern in OBJECTS.items():
        objects = [uc.Object(f.read_bytes()) for f in sorted(path.glob(pattern))]
        for a, (n, key, _, _) in specs.items():
            if key == model:
                rows.append(extract(objects, model, a, n, image))
            if CONTROLS.get(key) == model:
                controls.append(extract(objects, model, a, n, image))
    return dict(target_sha256=uc.SHA256, rows=sorted(rows, key=lambda r: r["start"]),
                controls=sorted(controls, key=lambda r: r["start"]))


def check_data(image, dest, value):
    raw = bytes.fromhex(value[0])
    if dest in (0x617363, 0x917351):
        require(len(value) == 1 and raw == MESSAGE, "split message")
        section = ".rodata"
    else:
        require(len(value) == 2 and len(raw) == 24, "location extent")
        path = bytes.fromhex(value[1])
        ptr, length, line, col = struct.unpack("<QQII", raw)
        require(ptr == 0 and len(path) == length+1 and path.endswith(b"\0") and line and col, "location fields")
        address = PATHS[dest]
        require(image.slots.get(dest) == hex(address), "location destination")
        i = image._offset(".rodata", address)
        require(image.data[i:i+len(path)] == path, "linked source path")
        section = ".data.rel.ro"
    i = image._offset(section, dest)
    require(image.data[i:i+len(raw)] == raw, "linked data")


def callers(image, specs, md):
    seen = set()
    for a, (_, _, sites, _) in specs.items():
        require(sites, "missing caller")
        for parent, pc in sites:
            require(pc not in seen and parent <= pc <= parent + image.frame(parent)["range"] - 5, "caller extent")
            seen.add(pc)
            code = image.body(parent, pc+5-parent)
            ins = list(md.disasm_lite(code, parent))
            require(ins and ins[-1] == (pc, 5, "call", hex(a)), "direct caller")
    require(len(seen) == 24, "caller count")


def imports(image):
    require(resume(image) == 0x63F0A50, "resume stub")
    section = image.secs[".rela.dyn"]
    at = section["offset"]
    rels = struct.iter_unpack("<QQq", image.data[at:at+section["size"]])
    (info, add), = [(info, add) for target, info, add in rels if target == 0x64DF508]
    symbols = list(image._symtab(".dynsym", ".dynstr"))
    require((info & 0xffffffff, add, symbols[info >> 32][0]) == (6, 0, "memcpy"), "memcpy import")
    for slot, (address, _) in SLOTS.items():
        if address is not None:
            require(image.slots.get(slot) == hex(address), "GOT resolution")


def place(row, spec, image, md):
    a = row["start"]
    n, model, _, dests = spec
    name = row["symbol"]
    expected = "prefix" if model == "address" else "5range" if model.startswith("history") else "9split_off"
    require(row["packet"] == HERE.name and row["model"] == model and expected in name, "function model")
    raw = bytearray.fromhex(row["body"])
    require(len(raw) == n, "extent")
    ops = list(md.disasm_lite(bytes(raw), 0))
    require(sum(size for _, size, _, _ in ops) == n, "instruction coverage")
    fields = [(pc, size, op) for pc, size, op, text in ops if op == "call" or "[rip" in text]
    direct, values = [], iter(row["data"])
    for (pc, size, op), (i, kind), add, sym, dest in zip(
            fields, row["relocations"], row["addends"], row["names"], dests, strict=True):
        require(i+4 == pc+size and add == -4 and raw[i:i+4] == bytes(4), "field boundary")
        if kind == 2:
            require(op == "lea" and "anon." in sym, "data reference")
            check_data(image, dest, next(values, [""]))
        elif kind == 9:
            require(raw[pc:i] == b"\xff\x15" and SLOTS[dest][1] in sym, "slot call")
        else:
            require(kind == 4 and raw[pc:i] == b"\xe8", "direct call")
            direct.append((sym, dest))
        struct.pack_into("<i", raw, i, dest + add - (a+i))
    require(next(values, None) is None, "extra data")
    if n < 400:
        roles = ["find_leaf_edges_spanning_range"] + ["partition_point"] * (3 if n == 352 else 1)
    else:
        roles = ["split_off", "calc_split_length"]
        if n not in (1582, 1594):
            roles.append("partition_point")
        cleanup = "4drop" if model.startswith(("tracker", "row")) else "dying_next"
        roles += ["from_iter", cleanup] * 2 + ["drop_in_place", "_Unwind_Resume"]
        require(direct[-6:-4] == direct[-4:-2] and direct[-1][1] == 0x63F0A50, "split cleanup")
    for role, (symbol, dest) in zip(roles, direct, strict=True):
        require(role in symbol and (role == "_Unwind_Resume" or dest in image.fdes), "helper binding")
    require(raw == image.body(a, n), "placed code")
    return sha256(raw).hexdigest()


def compare(doc, image):
    require(doc["target_sha256"] == uc.SHA256, "target digest")
    specs = plan()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    callers(image, specs, md)
    imports(image)
    rows = doc["rows"]
    ledger = shared["check"](rows, image, {a: n for a, (n, *_) in specs.items()})
    accepted, summary = {}, {}
    counts = Counter()
    for row in rows:
        a = row["start"]
        digest = place(row, specs[a], image, md)
        accepted[a] = row
        counts.update(k for _, k in row["relocations"])
        begin, end, limit = row["fde"]
        require(0 <= begin < end <= limit and end-begin == 16+len(bytes.fromhex(row["frame"]["cfa"])),
                "compiler FDE extent")
        summary[hex(a)] = dict(placed_sha256=digest, calls=len(specs[a][2]),
                               fields=len(row["relocations"]), last=end == limit)
    require(counts == {2: 38, 4: 109, 9: 93}, "field counts")
    controls = doc["controls"]
    require([r["start"] for r in controls] == [a for a, (_, model, *_) in specs.items() if model in CONTROLS],
            "control inventory")
    for ctrl in controls:
        a = ctrl["start"]
        row = accepted[a]
        require(ctrl["model"] == CONTROLS[row["model"]], "control build")
        n, _, sites, dests = specs[a]
        place(ctrl, (n, ctrl["model"], sites, dests), image, md)
        require(ctrl["body"] == row["body"] and ctrl["relocations"] == row["relocations"], "control code")
        frame = shared["decode"](ctrl["frame"])
        require(shared["ledger"].frame_digest(frame) == ctrl["record"], "control digest")
        require(ctrl["frame"] == dict(row["frame"], cfa=row["frame"]["cfa"]+"00000000"), "control CFA")
        start, end, limit = ctrl["fde"]
        require(end == limit and start >= 0 and end-start == row["fde"][1]-row["fde"][0]+4, "last FDE")
        summary[hex(a)]["control_fde"] = ctrl["fde"]
    return summary, ledger


def main():
    check_manifest()
    parser = argparse.ArgumentParser()
    parser.add_argument("--objects", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(not args.write or args.objects, "writing needs compiler objects")
    image = uc.load_target()
    records = HERE/"records.json"
    doc = rebuild(args.objects, image) if args.objects else json.loads(records.read_bytes())
    summary, ledger = compare(doc, image)
    for path, data in ((records, json.dumps(doc, indent=2)+"\n"),
                       (HERE/"placements.json", json.dumps(summary, indent=2)+"\n"),
                       (HERE/"results.tsv", ledger)):
        if args.write:
            path.write_bytes(data.encode())
        require(path.read_bytes() == data.encode(), path.name)
    print("Linux x86-64 node #115", uc.SHA256)
    print("Recompiled objects" if args.objects else "Saved records", "match this packet.")
    for row in doc["rows"]:
        a = row["start"]
        print(hex(a), row["model"], row["frame"]["range"], "bytes, unwind equal,",
              summary[hex(a)]["fields"], "fields,", summary[hex(a)]["calls"], "caller sites")
    print("16 whole symbols,", sum(r["frame"]["range"] for r in doc["rows"]), "placed bytes,",
          "24 caller sites and 240 fields. Nine controls have four extra CFA bytes.")


if __name__ == "__main__":
    main()

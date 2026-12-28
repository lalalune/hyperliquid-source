"""RE-001 #3906 / RE-002 #11364. Validate the #115 ordered map insertions."""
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

ranges = runpy.run_path(str(HERE.with_name("RE-002-i11364-unwind-sweep-foundation-ranges") / "replay.py"))
uc, require, shared = (ranges[k] for k in ("uc", "require", "shared"))
ORIGINAL = {
    "address": "2dc2a60/address", "record": "2dc2a60/record", "state": "2dc6610",
    "tagged": "2dc7250", "set": "2dc8e90", "words": "vector/first", "bytes": "vector/byte1",
}
SLOTS = {
    0x64DF4A0: (0x635DE30, "sdallocx"),
    0x64DF4C0: (0x1680CAB, "panic_in_cleanup"),
    0x64DF508: (None, "memcpy"),
    0x64DF770: (0x1680BD0, "expect_failed"),
    0x64DFB50: (None, "memcmp"),
}
LOCATIONS = {0x642FAF0, 0x647DC88, 0x649CBF0, 0x649CC08}
MESSAGES = {0x5EE15F, 0x7C624D, 0x9171A2}


def plan():
    with (HERE/"plan.tsv").open() as source:
        rows = list(csv.DictReader(source, delimiter="\t"))
    specs = {}
    for row in rows:
        sites = [[int(x, 16) for x in pair.split(":")] for pair in row["caller_and_site"].split(",")]
        dests = [int(x, 16) for x in row["destinations"].split(",")]
        specs[int(row["start"], 16)] = int(row["bytes"]), row["model"], sites, dests
    require(len(rows) == len(specs) == 18 and list(specs) == sorted(specs), "plan starts")
    with shared["INVENTORY"].open() as source:
        owned = {int(r["start"], 16): int(r["end"], 16) for r in csv.DictReader(source, delimiter="\t")
                 if r["decision"] == "foundation"}
    require(all(owned.get(a) == a+n for a, (n, *_) in specs.items()), "inventory extent")
    return specs


def extract(root, model, a, n, image):
    key = model.removesuffix("-control")
    folder = ORIGINAL.get(key, model) if key != model else model
    if key in ("address", "set"):
        pattern = "nested.*.rcgu.o"
    elif key in ORIGINAL:
        pattern = "probe.probe.*.rcgu.o"
    elif key == "cleanup":
        pattern = "upd.upd.*.rcgu.o"
    else:
        pattern = "driver.rows.*.rcgu.o"
    objects = [uc.Object(p.read_bytes()) for p in sorted((root/folder).glob(pattern))]
    row = ranges["extract"](objects, model, a, n, image)
    row["packet"] = HERE.name
    return row


def rebuild(root, image):
    rows, controls = [], []
    for a, (n, model, _, _) in plan().items():
        rows.append(extract(root, model, a, n, image))
        if model != "cleanup":
            controls.append(extract(root, model+"-control", a, n, image))
    return dict(target_sha256=uc.SHA256, rows=rows, controls=controls)


def data(image, dest, value):
    if dest in MESSAGES:
        raw = b"Out of bounds access"
        require(value == [raw.hex()], "bounds message")
        section = ".rodata"
    else:
        require(dest in LOCATIONS and image.slots.get(dest) == "0x4402cd", "entry location")
        path = b"base/src/l1_map/entry.rs\0"
        pos = image._offset(".rodata", 0x4402CD)
        require(image.data[pos:pos+len(path)] == path, "entry source")
        line, col = (60, 13) if dest == 0x649CBF0 else (64, 17)
        raw = struct.pack("<QQII", 0, len(path)-1, line, col)
        require(value == [raw.hex(), path.hex()], "compiler location")
        section = ".data.rel.ro"
    pos = image._offset(section, dest)
    require(image.data[pos:pos+len(raw)] == raw, "linked data")


def callers(image, specs, md):
    seen = set()
    for a, (_, _, sites, _) in specs.items():
        require(sites, "caller required")
        for parent, pc in sites:
            require(pc not in seen and parent <= pc <= parent+image.frame(parent)["range"]-5, "caller extent")
            seen.add(pc)
            ins = list(md.disasm_lite(image.body(parent, pc+5-parent), parent))
            require(ins and ins[-1] == (pc, 5, "call", hex(a)), "caller destination")
    require(len(seen) == 29, "caller count")


def imports(image):
    require(ranges["resume"](image) == 0x63F0A50, "unwind stub")
    section = image.secs[".rela.dyn"]
    at = section["offset"]
    rels = struct.iter_unpack("<QQq", image.data[at:at+section["size"]])
    syms = list(image._symtab(".dynsym", ".dynstr"))
    external = {target: (info & 0xffffffff, add, syms[info >> 32][0])
                for target, info, add in rels if target in SLOTS and SLOTS[target][0] is None}
    for slot, (address, name) in SLOTS.items():
        if address is None:
            require(external[slot] == (6, 0, name), "dynamic binding")
        else:
            require(image.slots.get(slot) == hex(address), "local binding")


def place(row, spec, image, md):
    a = row["start"]
    n, model, _, dests = spec
    require(row["packet"] == HERE.name and row["model"] == model, "model")
    name = row["symbol"]
    if model == "payload":
        require(name == "add", "inlined insertion")
    else:
        require("L1Map" in name and "6insert" in name, "insertion symbol")
    raw = bytearray.fromhex(row["body"])
    ins = list(md.disasm_lite(bytes(raw), 0))
    require(sum(sz for _, sz, _, _ in ins) == len(raw) == n, "instruction coverage")
    fields = [(pc, size, op) for pc, size, op, text in ins
              if "[rip" in text or (op == "call" and text.startswith("0x"))]
    values = iter(row["data"])
    helpers = []
    for (pc, size, op), (i, kind), add, sym, dest in zip(
            fields, row["relocations"], row["addends"], row["names"], dests, strict=True):
        require(i+4 == pc+size and add == -4 and raw[i:i+4] == bytes(4), "field boundary")
        if kind == 2:
            require(op == "lea" and "anon." in sym, "data reference")
            data(image, dest, next(values, None))
        elif kind == 9:
            require(op in ("mov", "call") and SLOTS[dest][1] in sym, "GOT reference")
        else:
            require(kind == 4 and raw[pc:i] == b"\xe8", "direct call")
            require(dest == 0x63F0A50 if sym == "_Unwind_Resume" else dest in image.fdes, "call target")
            helpers.append(sym)
        struct.pack_into("<i", raw, i, dest+add-(a+i))
    require(next(values, None) is None, "surplus data")
    require("5entry" in helpers[0] if n < 700 else "from_iter" in helpers[0], "map path")
    require("_Unwind_Resume" in helpers and raw == image.body(a, n), "placed code")
    return sha256(raw).hexdigest()


# Compare the actual first-level callees of the two 216-byte-value specializations.
# No callee is registered as a compiler match by this comparison.
PAIRS = {
    0xB0: ("from_iter", 581, 15, {}),
    0x157: ("from_iter", 398, 9, {0x2D: (0x2359320, 0x23740B0), 0xE5: (0x1D2BCD0, 0x1CE1710),
                                 0x16E: (0x64E55D0, 0x64E5230)}),
    0x1A9: ("insert_mut", 290, 9, {0x2B: (0x64E5C28, 0x64E5E70)}),
    0x2F1: ("insert_entry", 413, 13, {}),
}


def references(md, code, a):
    fields = {}
    end = a
    for ins in md.disasm(code, a):
        end = ins.address+ins.size
        if "[rip" in ins.op_str:
            require(ins.disp_size == 4, "RIP field")
            fields[ins.address-a+ins.disp_offset] = end+ins.disp
        elif (ins.group(capstone.CS_GRP_CALL) or ins.group(capstone.CS_GRP_JUMP)) and (
                ins.operands[0].type == capstone.CS_OP_IMM and not a <= ins.operands[0].imm < a+len(code)):
            require(ins.imm_size == 4, "branch field")
            fields[ins.address-a+ins.imm_offset] = ins.operands[0].imm
    require(end == a+len(code), "helper extent")
    return fields


def tagged(image, rows, specs):
    a, b = 0x2DC7250, 0x2DC7690
    require(rows[a] == dict(rows[b], start=a), "shared tagged method")
    diff = {off: (x, y, sym) for (off, _), x, y, sym in zip(
        rows[a]["relocations"], specs[a][3], specs[b][3], rows[a]["names"], strict=True) if x != y}
    require(diff.keys() == PAIRS.keys(), "tagged call offsets")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    result = {}
    for off, (role, size, count, changes) in PAIRS.items():
        x, y, name = diff[off]
        left, right = image.frame(x), image.frame(y)
        require(role in name and left["range"] == size and not uc.differences(left, right), "callee frames")
        first, second = image.body(x, size), image.body(y, size)
        one, two = references(md, first, x), references(md, second, y)
        require(one.keys() == two.keys() and len(one) == count, "callee field layout")
        require({k: (v, two[k]) for k, v in one.items() if v != two[k]} == changes, "callee destinations")
        delta = [i for i in range(size) if first[i] != second[i]]
        require(all(any(k <= i < k+4 for k in one) for i in delta), "callee non-field difference")
        result[hex(off)] = dict(role=role, left=hex(x), right=hex(y), bytes=size, differences=delta,
                                references={hex(k): [hex(v), hex(two[k])] for k, v in one.items()})
    for slot, dest in [(0x64E55D0, 0x4F3EA50), (0x64E5230, 0x4F43C30),
                       (0x64E5C28, 0x57FD480), (0x64E5E70, 0x57FF560)]:
        require(image.slots.get(slot) == hex(dest) and dest in image.fdes, "secondary slot")
    return result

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
    require(counts == {2: 62, 4: 175, 9: 105}, "field counts")
    controls = doc["controls"]
    require([r["start"] for r in controls] == [a for a, (_, model, *_) in specs.items() if model != "cleanup"],
            "control inventory")
    for ctrl in controls:
        a = ctrl["start"]
        row = accepted[a]
        require(ctrl["model"] == row["model"]+"-control", "control build")
        n, _, sites, dests = specs[a]
        place(ctrl, (n, ctrl["model"], sites, dests), image, md)
        require(ctrl["body"] == row["body"] and ctrl["relocations"] == row["relocations"], "control code")
        frame = shared["decode"](ctrl["frame"])
        require(shared["ledger"].frame_digest(frame) == ctrl["record"], "control digest")
        require(ctrl["frame"] == dict(row["frame"], cfa=row["frame"]["cfa"]+"00000000"), "control CFA")
        start, end, limit = ctrl["fde"]
        require(end == limit and start >= 0 and end-start == row["fde"][1]-row["fde"][0]+4, "last FDE")
        summary[hex(a)]["control_fde"] = ctrl["fde"]
    summary["tagged_helpers"] = tagged(image, accepted, specs)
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
              summary[hex(a)]["fields"], "fields,", summary[hex(a)]["calls"], "caller site(s)")
    print("18 whole symbols,", sum(r["frame"]["range"] for r in doc["rows"]), "placed bytes,",
          "29 caller sites and 342 fields. Sixteen controls have four extra CFA bytes.")


if __name__ == "__main__":
    main()

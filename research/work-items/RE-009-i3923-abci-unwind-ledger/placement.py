"""Place ABCI compiler unwind data in gaps left by earlier data registrations."""
import argparse
from bisect import bisect_right
import hashlib
import json
import struct

import ledger
from ledger import HERE, ITEMS, ROOT, bp, require, uc

FRAME = ".eh_frame"
TABLE = ".gcc_except_table"
HEADER = ".eh_frame_hdr"
PACKET = HERE.relative_to(ROOT).as_posix()
SHARD = "research/data-windows/abci-3923-unwind-ledger.json"
BLOB = PACKET + "/unwind.bin"
EVIDENCE = PACKET + "/placements.json"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def load(path):
    return bp.loads_evidence(path.read_bytes())


def occupied():
    spans = []
    for index in ("research/byte-windows.json", "research/data-windows.json"):
        doc = load(ROOT / index)
        for path in [index, *doc["shards"]]:
            if path == SHARD:
                continue
            for row in load(ROOT / path).get("data_windows", []):
                if row["target"] == "node115" and row["section"] in (FRAME, TABLE, HEADER):
                    a = row["address"]
                    spans.append((a, a + row["size"]))
    spans.sort()
    require(all(x[1] <= y[0] for x, y in zip(spans, spans[1:])), "existing data overlap")
    return spans


def gaps(spans, start, length):
    end = start + length
    i = max(0, bisect_right(spans, (start, end)) - 1)
    while i < len(spans) and spans[i][0] < end:
        a, b = spans[i]
        if a > start:
            yield start, a
        start = max(start, b)
        i += 1
    if start < end:
        yield start, end


def compiler(va, pointer):
    """Only use the source side of the verified ledger. A result hash alone cannot supply bytes."""
    if pointer.startswith("copies.tsv#"):
        anchor, = [r for r in ledger.rows(HERE / "copies.tsv") if int(r["start"], 16) == va]
        va, pointer = int(anchor["origin"], 16), anchor["evidence"]
    if "#" not in pointer:
        return None
    name, ref = pointer.split("#", 1)
    if "/" not in name:
        row = load(HERE / name)["records"][int(ref)]
        # ledger.other_frames independently checks the second set visitor at 0x450e950.
        require(row["start"] == va or (va, row["start"], name) == (0x450E950, 0x450EB50, "frames.json"),
                "local frame origin")
        return row["compiled"]
    path = (ITEMS / name).resolve()
    require(path.is_relative_to(ITEMS) and path.suffix == ".json", "compiler packet")
    doc = load(path)
    if ref == "unwind" and name == "RE-009-node115-abci-history-insert-frame/matched.json":
        return dict(raw_fde=doc["unwind"]["fde"]["source"], raw_table=doc["unwind"]["lsda_bytes"])
    index, field = ref.split("/", 1)
    row = doc["records"][int(index)]
    require(row["start"] in (va, hex(va)), "compiler record address")
    if field == "models/unwind":
        bodies = (path.parent / "bodies.bin").read_bytes()
        models = [m["unwind"] for m in doc["models"]
                  if digest(bodies[m["offset"]:m["offset"] + m["length"]]) == row["source_body_sha256"]]
        require(bool(models) and all(m == models[0] for m in models), "ambiguous compiler model")
        return models[0]
    if field == "unwind/source_fde":
        return dict(raw_fde=row["unwind"]["source_fde"], raw_table=row["unwind"]["lsda_hex"])
    if field == "frame/object_fde":
        return dict(raw_fde=row["frame"]["object_fde"], raw_table=row["frame"]["lsda"])
    if field == "unwind_and_location":
        return dict(raw_fde=None, raw_table=row[field]["lsda"])
    require(field in ledger.COMPILER_FIELDS, "compiler evidence field")
    for key in field.split("/"):
        row = row[key]
    return row


def placed_data(va, source, native, verdict):
    """Serialize DWARF32 fields from the compiler, then resolve the three layout references."""
    fde, table = native["fde"], native["lsda_va"]
    if "raw_fde" in source:
        raw = source["raw_fde"]
        obj = bytearray.fromhex(raw) if raw else None
        lsda = bytes.fromhex(source["raw_table"])
    else:
        require(ledger.classify(source, native) == verdict, "compiler verdict")
        require(not source["types"], "unresolved type references")
        cfa = bytes.fromhex(source["cfa"])
        obj = bytearray(struct.pack("<IIII", 12 + len(cfa), 0, 0, source["range"]) + cfa)
        lsda = bytes.fromhex(source["lsda"]) if source["lsda"] is not None else None
    if obj is not None:
        require(struct.unpack_from("<I", obj)[0] + 4 == len(obj) and obj[8:12] == bytes(4)
                and struct.unpack_from("<I", obj, 12)[0] == native["range"], "compiler FDE extent")
        struct.pack_into("<Ii", obj, 4, fde + 4 - native["cie_va"], va - fde - 8)
        if lsda is not None:
            require(obj[16:21] == bytes([4, 0, 0, 0, 0]), "compiler LSDA reference")
            struct.pack_into("<i", obj, 17, table - fde - 17)
    if lsda is not None:
        require(table is not None, "exception table address")
        parsed = uc.parse_lsda(lsda, 0, len(lsda), lambda at, raw: None)
        require(not parsed["types"], "exception type references")
        lsda = parsed["raw"]
    return obj, lsda


def generate(target, records, spans):
    starts = {va: i for i, va in enumerate(sorted(target.fdes))}
    header = target.secs[HEADER]["address"]
    require(target.secs[HEADER]["size"] == 12 + 8 * len(starts), "unexpected search table layout")
    selected = []
    for row in records:
        va = int(row["start"], 16)
        native = target.frame(va)
        fde, table = native["fde"], native["lsda_va"]
        hdr = header + 12 + 8 * starts[va]
        slots = [(FRAME, fde, int(row["fde_bytes"])), (TABLE, table, int(row["lsda_bytes"])), (HEADER, hdr, 8)]
        missing = [(section, addr, n, a, b) for section, addr, n in slots if n
                   for a, b in gaps(spans, addr, n)]
        if not missing:
            continue
        source = compiler(va, row["evidence"])
        if source is None:
            continue
        obj, lsda = placed_data(va, source, native, row["result"])
        for section, addr, size, a, b in missing:
            if section == FRAME:
                require((a, b) == (addr, addr + size) or (a, b) == (addr + 17, addr + 21),
                        "unsupported frame fragment")
            else:
                require((a, b) == (addr, addr + size), "partial header or table")
            if section == TABLE:
                require(lsda is not None and len(lsda) == size, "compiler exception extent")
                data = lsda
            elif obj is None:
                continue
            elif section == HEADER:
                if row["result"] != "equal":
                    continue
                data = struct.pack("<ii", va - header, fde - header)
            elif row["result"] == "equal":
                require(len(obj) == size, "aligned frame extent")
                data = bytes(obj)
            else:
                # Only the independently computed LSDA pointer, never length or instructions.
                if (a, b) != (fde + 17, fde + 21) or table is None:
                    continue
                data = bytes(obj)
            part = data[a - addr:b - addr]
            require(len(part) == b - a, "data slice length")
            offset = target._offset(section, a)
            require(target.data[offset:offset + len(part)] == part, f"placed bytes {va:#x} {section}")
            selected.append((a, b, section, va, row["evidence"], part))
    selected.sort()
    require(all(x[1] <= y[0] for x, y in zip(selected, selected[1:])), "new data overlap")
    return selected


def complete_coverage(target, records, spans, selected):
    """Require the union of previous and new windows to cover each selected interval."""
    combined = sorted([*spans, *((a, b) for a, b, *_ in selected)])
    require(all(x[1] <= y[0] for x, y in zip(combined, combined[1:])), "data overlap")
    starts = {va: i for i, va in enumerate(sorted(target.fdes))}
    header = target.secs[HEADER]["address"]
    totals = {FRAME: [0, 0], TABLE: [0, 0], HEADER: [0, 0]}
    for row in records:
        va = int(row["start"], 16)
        native = target.frame(va)
        n, m = ledger.registry.frame_sizes(native)
        require(n == int(row["fde_bytes"]) and m == int(row["lsda_bytes"]), "ledger extents")
        for section, addr, size in ((FRAME, native["fde"], n), (TABLE, native["lsda_va"], m),
                                    (HEADER, header + 12 + starts[va] * 8, 8)):
            if size:
                require(not list(gaps(combined, addr, size)), f"uncovered {section} for {va:#x}")
                totals[section][0] += 1
                totals[section][1] += size
    return totals


def encode(obj):
    return (json.dumps(obj, indent=2, ensure_ascii=False) + "\n").encode()


def outputs(selected):
    blob, records, windows = bytearray(), [], []
    categories = {
        HEADER: "Binary search table entry with two offsets relative to .eh_frame_hdr",
        FRAME: "Complete compiler FDE with resolved link fields",
        TABLE: "Compiler exception table through its last parsed byte",
    }
    for a, b, section, va, pointer, part in selected:
        size = b - a
        basis = categories[section]
        if section == FRAME and size == 4:
            basis = "Only the four-byte PC-relative exception table pointer at FDE + 17"
        sha = digest(part)
        records.append(dict(start=va, evidence=pointer, section=section, address=a, size=size,
                            source_offset=len(blob), sha256=sha))
        windows.append(dict(id=f"node115-abci-3923-unwind-{a:x}", target="node115", component="abci",
                            section=section, address=a, size=size, label=f"ABCI {section} for {va:#x}",
                            evidence=EVIDENCE, boundary_basis=basis, target_body_sha256=sha,
                            source_kind="Compiler unwind evidence with computed node #115 layout references",
                            source=dict(path=BLOB, encoding="binary", offset=len(blob), length=size,
                                        body_sha256=sha), relocations=None))
        blob.extend(part)
    return {BLOB: bytes(blob), EVIDENCE: encode(dict(target_sha256=uc.SHA256, records=records)),
            SHARD: encode(dict(schema_version=1, windows=[], data_windows=windows))}


def verify(files, index):
    require(index["shards"].count(SHARD) == 1, "unwind shard count")
    for path, data in files.items():
        if path != SHARD:
            require(index["evidence_sha256"].get(path) == digest(data), "unwind pin: " + path)
        require(data == (ROOT / path).read_bytes(), "unwind data changed: " + path)


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--write", action="store_true", help="refresh this packet, data shard and its two evidence pins")
    args = parser.parse_args()
    target = uc.load_target()
    records = ledger.reconcile(target, ledger.scope(), ledger.rows(HERE / "supplement.tsv"))
    require(ledger.render(ledger.FIELDS, records) == (HERE / "ledger.tsv").read_text(), "live ledger differs")
    spans = occupied()
    selected = generate(target, records, spans)
    print("Covered intervals and bytes by section", complete_coverage(target, records, spans, selected))
    files = outputs(selected)
    path = ROOT / "research/data-windows.json"
    index = load(path)
    if args.write:
        for name, data in files.items():
            (ROOT / name).write_bytes(data)
            if name != SHARD:
                index["evidence_sha256"][name] = digest(data)
        if SHARD not in index["shards"]:
            index["shards"].append(SHARD)
        path.write_bytes(encode(index))
    verify(files, index)
    print(len(selected), "windows,", len({r[3] for r in selected}), "functions,", len(files[BLOB]), "bytes")


if __name__ == "__main__":
    main()

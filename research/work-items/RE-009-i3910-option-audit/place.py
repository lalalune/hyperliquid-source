"""Place two Rust wrappers using only off-window observations and ELF layout."""
from functools import lru_cache
import json
from pathlib import Path
import struct

from compiler import check, digest

FAMILY = Path("research/work-items/RE-009-i3910-family-link")
ROOTS = {"checkpoint": (0x1698c00, 0x1698c15, 0x1697060, 331),
         "fold": (0x3d5ed10, 0x3d5edb7, 0x37bee70, 342)}


def changes(a, b):
    check(len(a) == len(b), "size difference")
    return [i for i, (x, y) in enumerate(zip(a, b, strict=True)) if x != y]


def rip(e, field):
    return field + 4 + struct.unpack("<i", e.read(field, 4))[0]


def direct(e, site):
    check(e.read(site, 1) == b"\xe8", "near call")
    return rip(e, site + 1)


def index(e):
    sec = e.file.secs[".eh_frame_hdr"]
    base = sec["address"]
    data = e.read(base, sec["size"])
    check(data[:4] == bytes((1, 27, 3, 59)), "header encoding")
    delta, count = struct.unpack_from("<iI", data, 4)
    check(len(data) == 12 + count * 8, "unwind index size")
    rows = {base + pc: base + fde for pc, fde in struct.iter_unpack("<ii", data[12:])}
    check(len(rows) == count, "multiple index entries")
    return base + 4 + delta, rows, sorted(rows.values())


def locations(e, registry, compiler):
    first, rows, addresses = index(e)
    check(first == e.file.secs[".eh_frame"]["address"], "header pointer")
    out, hidden = {}, []
    for name, (owner, call, expected, size) in ROOTS.items():
        source = compiler[name]
        check(registry.function(owner)[0] == "equal", "caller")
        start = direct(e, call)
        check(start == expected and size == source["size"], "assigned root")
        at = rows[start]
        i = addresses.index(at)
        before, after = addresses[i-1], addresses[i+1]
        check(after-at == len(bytes.fromhex(source["fde"])), "FDE extent")
        cies = set()
        for pc in (before, after):
            check(registry.object(pc)[0] == "equal", "disjoint neighboring FDE")
            cies.add(pc + 4 - struct.unpack("<I", e.read(pc + 4, 4))[0])
        [cie] = cies
        info = dict(start=start, call=call, cie=cie, fde=at, neighbors=[before, after])
        if name == "checkpoint":
            check(cie == first, "header CIE")
        else:
            check(call + 1 == owner + source["caller_edge_offset"], "fold symbol")
            # Adjacent LSDA packing is an assumption. Use the *next* disjoint
            # FDE's table and the 4-byte alignment of the fresh compiler table.
            next_table = after + 17 + struct.unpack("<i", e.read(after+17, 4))[0]
            check(registry.object(next_table)[0] == "equal", "next LSDA")
            n = len(bytes.fromhex(source["lsda"]))
            check(source["lsda_alignment"] == 4 and next_table % 4 == 0, "LSDA alignment")
            table = next_table - ((n+3) & ~3)
            info.update(lsda=table, next_lsda=next_table)
            hidden.append((table, n))
        out[name] = info
        hidden += [(start, size), (at, after-at), (cie, len(bytes.fromhex(source["cie"])))]
    return out, hidden


def placed_function(registry, symbol):
    [target] = [pc for pc, w in registry.code.items()
                if pc not in {v[2] for v in ROOTS.values()} and symbol in w["label"].split()]
    check(registry.function(target)[0] == "equal", "unplaced referent")
    return target


def fold_data(e, registry, source):
    # Three disjoint users of the same Options::default error site.
    users = [(0x4524660, 0x4524963), (0x57c6530, 0x57c6b80), (0x3d5ed10, 0x3d5fe7e)]
    candidates = set()
    for owner, call in users:
        check(registry.function(owner)[0] == "equal", "error-site witness")
        check(e.read(call, 3) == b"\x48\x8d\x3d" and e.read(call+7, 3) == b"\x48\x8d\x15",
              "panic arguments")
        candidates.add((rip(e, call+3), rip(e, call+10)))
    [(panic, location)] = candidates
    check(registry.object(location)[:2] == ("equal", 24), "Location")
    data = source["location"]
    loc = json.loads((FAMILY / "location.json").read_text())
    header = bytes.fromhex(loc["raw"])
    path = bytes.fromhex(loc["filename"])
    check(header == e.read(location, 24) == struct.pack("<QQII", 0, len(path), data["line"],
          data["column"]), "coordinates, length or location object")
    mode, filename = e.dyn[location]
    check(mode == 8 and e.read(filename, len(path)) == path and
          registry.object(filename)[0] == "equal", "vendored file")
    check(path.endswith(b"/src/db_options.rs") and data["file"].endswith("/src/db_options.rs"),
          "file suffix")
    # Independent Rust objects provide the callee. Several instances share
    # those bytes, so select the copy used on both exits of the EVM owner.
    [drop] = {direct(e, call) for call in (0x45248dd, 0x4524a6b)}
    check(registry.function(drop)[:2] == ("equal", 161), "EVM cleanup")
    section = json.loads((FAMILY / "compiler.json").read_text())["sections"]["options"]
    original = bytes.fromhex(section["raw"])
    check(digest(original) == source["drop_sha256"] and
          [r[0] for r in section["fields"]] == source["drop_offsets"], "retained options")
    reloc = {i for j in source["drop_offsets"] for i in range(j, j+4)}
    alternatives = [pc for pc, frame in e.file.fdes.items() if frame["end"]-pc == len(original) and
                    set(changes(original, e.read(pc, len(original)))) <= reloc]
    check(drop in alternatives and len(alternatives) > 1, "cleanup choice")
    return dict(panic_text=panic, location=location, OptionsMustOutliveDB=drop), dict(
        error_users=[hex(p) for _, p in users], remapped_path_sha256=digest(path),
        cleanup_users=["0x45248dd", "0x4524a6b"], cleanup_candidates=list(map(hex, sorted(alternatives))))


def resolve(e, registry, source, start):
    code = bytearray.fromhex(source["code"])
    check(len(code) == source["size"] and digest(code) == source["sha256"], "compiler excerpt")
    literal = bytes.fromhex(source["literal"] if "literal" in source else source["panic"])
    ro = e.file.secs[".rodata"]
    contents = e.read(ro["address"], ro["size"])
    index = contents.index(literal)
    check(contents.find(literal, index + 1) == -1, "non-unique payload")
    addr = ro["address"] + index
    check(registry.object(addr)[:2] == ("equal", len(literal)), "literal extent")
    bindings, notes = {}, {}
    if "panic" in source:
        bindings, notes = fold_data(e, registry, source)
        check(bindings["panic_text"] == addr, "independent panic lookup")

    @lru_cache(maxsize=None)
    def reference(symbol):
        binding = (6, 0, symbol) if symbol in ("free", "strlen", "memcpy") else (
            8, placed_function(registry, symbol))
        [slot] = [p for p, v in e.dyn.items() if v == binding and e.section(p) == ".got"]
        target, mode = e.got(slot)
        check((target, mode) == (binding[-1], binding[0]), "GOT")
        return slot, target

    fields, used = [], set()
    for rel in source["fields"]:
        off, kind, add, symbol = (rel[k] for k in ("offset", "kind", "addend", "symbol"))
        span = set(range(off, off+4))
        check(not used.intersection(span) and code[off:off+4] == bytes(4), "overlapping RELA")
        used |= span
        if kind == 9:
            check(add == -4 and code[off-2:off] == b"\xff\x15", "GOTPCREL call")
            S, target = reference(symbol)
            rule = "unique import" if isinstance(target, str) else "unique placed function and GOT"
        elif kind == 4:
            check(add == -4 and code[off-1] == 0xe8, "PLT32 call")
            if symbol == "_Unwind_Resume":
                [i] = [item[3] for item in e.jumps.values() if item[2] == symbol]
                S = e.file.secs[".plt"]["address"] + (i+1)*16
                check(e.plt(S)[0] == symbol, "unwind import")
                target, rule = symbol, "unique PLT"
            else:
                check(symbol == "OptionsMustOutliveDB", "unexpected direct call")
                S = target = bindings[symbol]
                rule = "two EVM owner cleanup calls"
        elif kind == 2 and symbol in bindings:
            check(add == -4 and symbol in ("location", "panic_text"), "error data")
            S = target = bindings[symbol]
            rule = "three disjoint options failure sites"
        else:
            check(kind == 2 and symbol == "literal:" + digest(literal)
                  and code[off-3:off] == b"\x0f\x10\x05"
                  and 0 <= add + 4 <= len(literal) - 16, "PC32 literal load")
            S, target = addr, addr + add + 4
            rule = "unique complete object in .rodata"
        struct.pack_into("<i", code, off, S + add - (start + off))
        fields.append(dict(**rel, symbol_address=hex(S), target=target if isinstance(target, str)
                           else hex(target), encoded=code[off:off+4].hex(), rule=rule))
    check(len(used) == 48 and len(fields) == 12, "relocation count")
    return bytes(code), fields, notes


def predict(e, registry, compiler):
    # Elf() verifies the imported digest and parses the file before this step.
    # The parser's target unwind records are not inputs to field prediction.
    rows, hidden = locations(e, registry, compiler)
    real = e.file.data
    masked = bytearray(real)
    for p, size in hidden:
        sec = e.file.secs[e.section(p)]
        i = sec["offset"] + p - sec["address"]
        masked[i:i+size] = b"\xcc" * size
    try:
        e.file.data = masked
        check(all(e.read(p, n) == b"\xcc" * n for p, n in hidden), "redaction")
        for name, row in rows.items():
            source = compiler[name]
            code, fields, details = resolve(e, registry, source, row["start"])
            fde, cie = (bytearray.fromhex(source[x]) for x in ("fde", "cie"))
            at = row["fde"]
            check(fde[4:12] == bytes(8), "object field state")
            struct.pack_into("<Ii", fde, 4, at+4-row["cie"], row["start"]-at-8)
            if name == "fold":
                target = placed_function(registry, source["personality"])
                [slot] = [p for p, v in e.dyn.items() if v == (8, target)]
                check(cie[19:23] == bytes(4) and e.section(slot) == ".data", "personality")
                struct.pack_into("<i", cie, 19, slot - row["cie"] - 19)
                struct.pack_into("<i", fde, 17, row["lsda"] - at - 17)
                row.update(lsda_bytes=bytes.fromhex(source["lsda"]), personality_slot=slot,
                           personality=target)
            row.update(code=code, fields=fields, details=details, cie_bytes=bytes(cie), fde_bytes=bytes(fde))
    finally:
        e.file.data = real
    return rows


def compare(e, registry, compiler):
    expected = predict(e, registry, compiler)
    records, reconstructed, cies = {}, {}, []
    for name, row in expected.items():
        source = compiler[name]
        pc, code, fields = row["start"], row["code"], row["fields"]
        end = pc + len(code)
        e.extent(pc, end)
        target = e.read(pc, len(code))
        check(target == code and registry.code[pc]["target_body_sha256"] == digest(code), "placed code")
        check(e.read(end, (-end) % 16) == b"\xcc" * ((-end) % 16), "trailing alignment")
        raw = bytes.fromhex(source["code"])
        prior = registry.code[pc]
        if "RE-009-i3910-option-audit" in prior["source"]["path"]:
            prior = prior["prior_candidate"]
        part = prior["source"]
        old = Path(part["path"]).read_bytes()[part["offset"]:part["offset"] + len(raw)]
        check(digest(old) == part["body_sha256"] and raw == old, "Wave 5 source")
        mismatch = changes(raw, target)
        slots = {i for f in fields for i in range(f["offset"], f["offset"]+4)}
        check(set(mismatch) <= slots and len(mismatch) == (48 if name == "checkpoint" else 47),
              "prior differences")
        check(registry.object(row["fde"])[0] == "equal", "prior FDE")
        unwind, controls = {}, {}
        for key in ("code", "fde", "cie", "lsda"):
            if key != "code" and key not in row:
                continue
            at, body = (pc, code) if key == "code" else (row[key], row[key+"_bytes"])
            ref = e.read(at, len(body))
            check(body == ref, f"{key} placement at {at:#x}")
            if key != "code":
                matched = dict(address=hex(at), size=len(body), sha256=digest(body))
                if key == "cie":
                    matched["shared_by_fdes"] = sum(1 for f in e.file.fdes.values() if f["cie"] == at)
                    cies.append((at, body))
                else:
                    check(registry.object(at)[:2] == ("equal", len(body)), "unwind overlap")
                    matched["registered"] = registry.objects[at]["id"]
                unwind[key] = matched
            for j in range(len(body)):
                bad = bytearray(body)
                bad[j] ^= 1
                check(bad != ref, "changed byte passed")
            controls[key] = len(body)
        unwind["neighbors"] = list(map(hex, row["neighbors"]))
        unwind["fde_fields"] = [4, 8] + ([17] if name == "fold" else [])
        unwind["cie_fields"] = [19] if name == "fold" else []
        for item in ("next_lsda", "personality", "personality_slot"):
            if item in row:
                unwind[item] = hex(row[item])
        if name == "fold":
            check(e.file.frame(pc)["lsda"] == row["lsda_bytes"], "LSDA")
            check(e.file.frame(pc)["personality"] == source["personality"], "personality")
        else:
            check(e.file.fdes[pc]["lsda"] is None, "unexpected LSDA")
        check(e.file.frame(pc)["cfa"] == bytes.fromhex(source["fde"])[16:], "CFA")
        check(e.file.frame(pc)["cie"] == bytes.fromhex(source["cie"]), "CIE")
        reconstructed[pc] = code
        records[name] = dict(start=hex(pc), end=hex(end), caller=hex(row["call"]),
                             original=prior["id"], unplaced_sha256=digest(raw),
                             raw_equal_before=len(raw)-len(mismatch), differing_offsets_before=mismatch,
                             compiler_nonfield_bytes=len(raw)-len(slots), relocations=fields,
                             placed_sha256=digest(code), raw_equal_after=len(code),
                             differing_offsets_after=changes(code, target), masked_bytes_after=0,
                             unwind=unwind, byte_mutations_rejected=controls, **row["details"])
    return records, reconstructed, cies

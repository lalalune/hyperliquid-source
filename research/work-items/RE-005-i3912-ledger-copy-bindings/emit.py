"""Select independently compiled ELF objects by source symbol, driver and size.

This path never opens the node. Keep relocation referents, including negative
controls and both same-shape OutcomeDeployOperation monomorphizations.
"""
import argparse
import json
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

from audit import HERE, ROOT, SHA, digest, require

sys.path.insert(0, str(HERE.parent / "RE-010-alt-action-serializers"))
from rebuild import read_object  # noqa: E402

# start, fragment of a mangled Rust symbol, section length, expected multiplicity.
PICKS = {
    "cases16": [(0x2415210, "..ShortKind$GT$9serialize", 217, 2),
                (0x2EDFCF0, "..TradeSide$GT$9serialize", 217, 2),
                (0x2921010, "..UserNonce$GT$9serialize", 707, 1)],
    "cases3": [(0x44D4580, "..UserNonce$GT$9serialize", 303, 1)],
    "expiry": [(0x59D83A0, "15serialize_field17h", 333, 1)],
    "fmt": [(0x14651B0, "..JsonBodyError", 25, 1), (0x5C3EDF0, "11value_error17h", 25, 1),
            (0x25EACF0, "13time_in_force17h", 47, 1)],
    "single": [("single", "13time_in_force17h", None, 1)],
    "l1": [(0x44B2AC0, "..CValidatorAction$GT$9serialize", 1579, 1),
           (0x5382F60, "..CValidatorAction$GT$9serialize", 976, 1),
           (0x44C4CB0, "..VoteAbciDigestAction$GT$9serialize", 831, 1),
           (0x5A2FE40, "..NodeIp$GT$9serialize", 250, 1)],
    "l3": [(0x44B3E20, "..CValidatorAction$GT$9serialize", 976, 1),
           (0x53AA8D0, "..UnvalidatedReferenceOracleConfigChange$GT$9serialize", 1141, 1)],
    "tagged": [(0x46C9B70, "..CancelByCloidAction$GT$9serialize", 480, 1)],
    "action": [(0x50C7B10, "..OutcomeDeployOperation$GT$9serialize", 3545, 2),
               (0x2914290, "..CreateSubAccountAction$GT$9serialize", 236, 1),
               ("cancel-list", "24serialize_newtype_struct17h", 935, None),
               ("json-u64", "9write_u6417h", None, None)],
}


def load_objects(folder):
    funcs, shared, duplicates = {}, {}, set()
    for path in sorted(folder.glob("*.o")):
        if path.read_bytes()[:4] != b"\x7fELF":
            continue
        symbols, globals_ = read_object(path)
        for key, value in globals_.items():
            if shared.setdefault(key, value) != value:
                duplicates.add(key)
        for sym, body, fields in symbols:
            if not body:
                continue
            if funcs.setdefault(sym, (path.name, body, fields))[1:] != (body, fields):
                duplicates.add(sym)
    return funcs, shared, duplicates


def tif_table(path, sym, fields):
    """Follow PC32 to the compiler's R_X86_64_64 array and then each string."""
    lengths = struct.unpack("<5Q", bytes.fromhex(fields[0][1][1]))
    result = []
    with path.open("rb") as f:
        elf = ELFFile(f)
        syms = elf.get_section_by_name(".symtab")
        rel = elf.get_section_by_name(".rela.text." + sym)
        pc = rel.get_relocation(1)
        require(pc["r_offset"] == fields[1][0]["offset"] and pc["r_addend"] == -4, sym)
        table_sym = syms.get_symbol(pc["r_info_sym"])
        table = elf.get_section(table_sym["st_shndx"])
        refs = elf.get_section_by_name(".rela" + table.name)
        require(table.data_size == 40 and refs.num_relocations() == 5, table.name)
        for i, r in enumerate(refs.iter_relocations()):
            require(r["r_info_type"] == 1 and r["r_offset"] == 8*i, sym)
            entry = syms.get_symbol(r["r_info_sym"])
            section = elf.get_section(entry["st_shndx"])
            at = entry["st_value"] + r["r_addend"]
            result.append(section.data()[at:at+lengths[i]].decode())
    return "strings", result


def archives(save):
    """Full source artifacts already committed in two separate Rust packets."""
    for va, folder, manifest in [
        (0x2F10D70, "RE-010-i3912-direct-action-serializers", "records.json"),
        (0x46D3550, "RE-005-i3912-pretty-labels", "census.json"),
    ]:
        directory = HERE.parent / folder
        records = json.loads((directory / manifest).read_bytes())
        require(records["target_sha256"] == SHA, manifest)
        if va == 0x2F10D70:
            row, = (r for r in records["sources"] if r["offset"] == 36418)
            at, n, sha = row["offset"], row["bytes"], row["body_sha256"]
            fields = [(dict(f, width=4), w) for f, w in zip(row["relocations"], row["refers"], strict=True)]
        else:
            row, = (r for r in records["records"] if r["start"] == va)
            at, n, sha = row["source_offset"], row["end"]-va, row["source_body_sha256"]
            by_off = {r["offset"]: r for r in row["compiled_bindings"]}
            fields = []
            for r in row["relocations"]:
                f = dict(r)
                name = f.pop("symbol")
                b = by_off.get(r["offset"], {})
                if "literal" in b:
                    what = "bytes", b["literal"].encode().hex()
                elif r["kind"] == 2:
                    what = "data", None
                else:
                    what = "symbol", name
                fields.append((f, what))
        body = (directory / "bodies.bin").read_bytes()[at:at+n]
        require(digest(body) == sha, folder)
        save(folder, "bodies.bin+"+str(at), row["symbol"], body, fields, hex(va))


def extract(folder):
    sections = bytearray()
    records, roots = [], {}

    def save(variant, obj, sym, body, fields, name=None):
        record = dict(build=variant, object=obj, symbol=sym, offset=len(sections), length=len(body),
                      sha256=digest(body), fields=fields)
        sections.extend(body)
        if name is not None:
            roots.setdefault(name, []).append(len(records))
        records.append(record)

    for build, picks in PICKS.items():
        place = folder / build
        if build == "expiry":
            place = place / "release/deps"
        funcs, shared, dup = load_objects(place)
        queue = {}
        selection = {}
        for va, fragment, n, count in picks:
            found = sorted(s for s, (_, b, _) in funcs.items() if fragment in s and (not n or n == len(b)))
            if build == "expiry":
                found = [sym for sym in found if any(w[0] == "bytes" and bytes.fromhex(w[1]) == b"expiresAfter"
                                                    for f, w in funcs[sym][2])]
            require(found and (count is None or len(found) == count),
                    f"{build} {fragment} expected {count}, found {found}")
            for s in found:
                queue[s] = 2 if isinstance(va, int) else 1
                selection[s] = hex(va) if isinstance(va, int) else va
        seen = set()
        while queue:
            sym = next(iter(queue))
            depth = queue.pop(sym)
            if sym in seen:
                continue
            seen.add(sym)
            require(sym not in dup, f"ambiguous {build} {sym}")
            obj, body, fs = funcs[sym]
            fields = []
            for f, w in fs:
                if w[0] == "symbol":
                    ref = w[1]
                    if f["kind"] == 2 and ref in shared:
                        require(ref not in dup, ref)
                        w = shared[ref]
                    elif ref in funcs and depth:
                        queue[ref] = max(depth-1, queue.get(ref, 0))
                fields.append((f, w))
            if selection.get(sym) == "0x25eacf0":
                fields[1] = (fields[1][0], tif_table(folder / build / obj, sym, fields))
            save(build, obj, sym, body, fields, selection.get(sym))
        print(build, len(seen), "compiler sections", flush=True)
    archives(save)
    for name in ("0x4220170", "0x54a9a40"):
        roots[name] = roots["0x2415210"]
    roots["0x51ad190"] = roots["0x25eacf0"]
    index = dict(target_sha256=SHA, roots=roots, sections=records)
    return {"unlinked.json": (json.dumps(index, separators=(",", ":"), sort_keys=True)+"\n").encode(),
            "unlinked.bin": bytes(sections)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    for filename, content in extract(args.build).items():
        if args.write:
            (HERE / filename).write_bytes(content)
        require(content == (HERE / filename).read_bytes(), "drift in " + filename)
        print(digest(content), filename, len(content))

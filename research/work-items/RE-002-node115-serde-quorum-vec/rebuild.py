"""Static #115 replay for the pair of serde_core quorum-vector visitors."""
from collections import defaultdict
from hashlib import sha256
from pathlib import Path
import argparse
import json
import re
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
OLD = "RE-001-node115-alt-hhq-vec-visitors-58ca280"
PAIRS = (0x58CA280, 0x58CD140)

# Empirical link map from the captured readers. Only the three columns below
# vary. Both stand-in hash types have identical visitor and helper shapes.
COMMON = {"_rjem_malloc": 0x64df480, "_rjem_sdallocx": 0x64df4a0, "handle_error": 0x64df498,
          "panic_in_cleanup": 0x64df4c0, "_Unwind_Resume": 0x63f0a50, "tuple_drop": 0x5946e00,
          "quorum_drop": 0x5b0d830}
SPECIFIC = ({"tuple_reader": 0x4c00430, "grow": 0x64e5110, "vector_drop": 0x594c3e0},
            {"tuple_reader": 0x4bec580, "grow": 0x64e5120, "vector_drop": 0x594a190})
SLOTS = {0x64df480: 0x6355830, 0x64df4a0: 0x635de30, 0x64df498: 0x141e264,
         0x64df4c0: 0x1680cab, 0x64e5110: 0x43bc210, 0x64e5120: 0x43bc210}


def check(value, why):
    if not value:
        raise ValueError(why)


def digest(data):
    return sha256(data).hexdigest()


def stable(name):
    return re.sub(r"\.llvm\.\d+$", "", name)


def role(name):
    if name in COMMON:
        return name
    tags = {"16panic_in_cleanup": "panic_in_cleanup", "12handle_error": "handle_error",
            "12TupleVisitor": "tuple_reader", "8grow_one": "grow", "13drop_in_placeTy": "tuple_drop",
            "13drop_in_placeINtC": "quorum_drop", "13drop_in_placeINtNtC": "vector_drop"}
    found, = [v for k, v in tags.items() if k in name]
    if found not in {"panic_in_cleanup", "handle_error"}:
        check("14HashHardQuorum" in name, "type evidence")
    return found


def replay(root, out):
    sys.path.insert(0, str(root/"tools"))
    from byte_progress import compare
    from fde_extents import fde_extents
    items = root/"research/work-items"
    api = runpy.run_path(str(items/"RE-001-node115-lock-name/rebuild.py"))
    image = (root/"artifacts/node/115/hl-node").read_bytes()
    prior = json.loads((items/OLD/"compiled.json").read_text(encoding="utf-8"))
    control = (items/OLD/"bodies.bin").read_bytes()
    check(digest(image) == NODE == prior["target_sha256"], "captured ELF")
    frames = {r["start"]: r for r in fde_extents(image)[1] if r["section"] == ".text"}
    dyn = api["PREV"]["relative_relocations"](image)
    imports = api["LIFE"]["dynamic_symbols"](image)
    check(all(dyn[k] == v and v in frames for k, v in SLOTS.items()), "GOT destinations")
    advice = (out/"advice.txt").read_bytes()
    check(len(advice.splitlines()) == 2, "advisor rows")

    def read(pc, n):
        return api["read_va"](image, pc, n)

    def body(pc):
        return read(pc, frames[pc]["end"] - pc)

    def extract(o, s):
        code = o.symbol_bytes(s)
        check(s[3] == 0 and code == o.section(s[2]), "entire source function")
        names, fields = [], []
        for i, k, add, t in sorted(o.rels(s[2])):
            check(k in {2, 4, 9} and code[i:i+4] == bytes(4), "ET_REL displacement")
            names.append(api["name"](o, t))
            fields.append(dict(offset=i, kind=k, addend=add, width=4))
        return code, fields, names

    source = defaultdict(list)
    deps = out/"x86_64-unknown-linux-gnu/release/deps"
    for path in sorted(deps.glob("alt_state_decode_bin-*.rcgu.o")):
        raw = path.read_bytes()
        if raw[:4] != b"\x7fELF":
            continue
        o = api["Object"](raw)
        for s in o.syms:
            if s[0] and s[1] == 2 and s[4]:
                source[s[0]].append((o, s))

    helper_rows = {}
    rows = []
    blob = bytearray()
    covered = [pc for pc, frame in frames.items() if frame["end"]-pc == 826]
    for idx, pc in enumerate(PAIRS):
        old = prior["records"][idx]
        check(pc == old["start"] and frames[pc]["end"] == old["end"] == pc+826, "FDE")
        target = body(pc)
        check(digest(target) == old["target_body_sha256"], "captured function")
        baseline = control[idx*826:(idx+1)*826]
        check(digest(baseline) == old["source_body_sha256"], "prior body")
        old_cmp = compare(baseline, target, old["relocations"])
        check(old_cmp["non_relocation_difference_offsets"] == [612, 613, *range(615, 622)], "negative")
        (o, sym), = source[old["symbol"]]
        code, fields, names = extract(o, sym)
        check(fields == old["relocations"] and len(fields) == 15, "field shape")
        check(code[:612] == baseline[:612] and code[622:] == baseline[622:], "changed extent")
        check(code[612:616] == b"\x48\x83\xc7\x08", "field at +8")
        report = compare(code, target, fields)
        check(report["relocation_qualified"] and not report["raw_equal"], "full function")
        hits = [p for p in covered if compare(code, body(p), fields)["relocation_qualified"]]
        check(hits == list(PAIRS), ("ambiguous pair", hits))
        refs, linked = [], bytearray(code)
        placements = COMMON | SPECIFIC[idx]
        for j, (field, name) in enumerate(zip(fields, names, strict=True)):
            off = field["offset"]
            key = role(name)
            dst = placements[key]
            check(field["addend"] == -4 and field["kind"] == (9 if dst in SLOTS else 4), "call kind")
            check(code[off-2:off] == b"\xff\x15" if dst in SLOTS else code[off-1] == 0xe8, "call")
            old_role = role(old["relocation_symbols"][j])
            if off in (0x27e, 0x2ed):
                check(old_role == "tuple_drop" and key == "quorum_drop", "field cleanup")
            else:
                check(key == old_role, "unrelated role changed")
            fn = SLOTS.get(dst, dst)
            if key == "_Unwind_Resume":
                slot = fn+6+struct.unpack("<i", read(fn+2, 4))[0]
                check(read(fn, 2) == b"\xff\x25" and imports[slot] == name, "unwind PLT")
            elif not key.startswith("_rjem_"):
                (ho, hs), = source[name]
                helper, hfields, _ = extract(ho, hs)
                match = compare(helper, body(fn), hfields)
                check(match["relocation_qualified"] == (key != "tuple_drop"), (key, hex(fn)))
                detail = dict(start=fn, role=key, target_sha256=digest(body(fn)), source_sha256=digest(helper),
                              length=len(helper), fields=hfields, comparison=match)
                check(helper_rows.setdefault(fn, detail) == detail, "shared helper conflict")
            struct.pack_into("<i", linked, off, dst + field["addend"] - pc - off)
            refs.append(dict(offset=off, symbol=stable(name), role=key, destination=dst, function=fn))
        check(set(r["role"] for r in refs) == set(placements), "role set")
        check(linked == target, "all bytes after placement")
        for j, field in enumerate(fields):
            check(not compare(code, target, fields[:j]+fields[j+1:])["relocation_qualified"], "omitted field")
            damaged = bytearray(linked)
            damaged[field["offset"]] ^= 1
            check(damaged != target, "bad placement")
        occupied = {p for f in fields for p in range(f["offset"], f["offset"]+4)}
        for p in set(range(len(code))) - occupied:
            damaged = bytearray(code)
            damaged[p] ^= 1
            check(not compare(damaged, target, fields)["relocation_qualified"], "non-field mutation")
        cfi = api["LIFE"]["program_frames"](image, frames[pc], o, sym)
        c, d = (bytes.fromhex(cfi[k]) for k in ("source_cie", "target_cie"))
        check(c == d[:19]+bytes(4)+d[23:], "CIE apart from personality")
        table = o.section(o.by_name[".gcc_except_table." + sym[0]])
        check(len(table) == 64 and table == read(frames[pc]["lsda"], len(table)), "LSDA")
        rows.append(dict(start=pc, end=pc+826, symbol=sym[0], target_body_sha256=digest(target),
                         source_offset=len(blob), source_length=len(code), source_body_sha256=digest(code),
                         control_sha256=digest(baseline), comparison=report, relocations=fields, placements=refs,
                         placed_sha256=digest(linked), matches=hits, cfi=cfi, lsda=table.hex(),
                         rejected=dict(omissions=len(fields), wrong_destinations=len(fields),
                                       flipped_nonfields=len(code)-len(occupied))))
        blob.extend(code)
    return bytes(blob), dict(target_sha256=NODE, advice_sha256=digest(advice), records=rows,
                             same_length_fdes=len(covered), helpers=list(helper_rows.values()))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=Path)
    parser.add_argument("--root", type=Path, default=HERE.parents[2])
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    blob, result = replay(args.root.resolve(), args.build.resolve())
    print("node #115", NODE)
    for row in result["records"]:
        c = row["comparison"]
        print(hex(row["start"]), "length", row["source_length"], "raw", c["raw_equal_bytes"],
              "outside fields", c["equal_non_relocation_bytes"], "fields", len(row["relocations"]),
              "placed", row["source_length"], "LSDA", len(row["lsda"])//2, "rejected", row["rejected"])
    print("same-length FDEs", result["same_length_fdes"], "matches per source", len(row["matches"]))
    for helper in result["helpers"]:
        c = helper["comparison"]
        print(hex(helper["start"]), helper["role"], "length", helper["length"], "outside fields",
              c["equal_non_relocation_bytes"], "of", c["non_relocation_bytes"])
    for name, data in [("bodies.bin", blob), ("records.json", (json.dumps(result, indent=2)+"\n").encode())]:
        file = HERE/name
        if args.write:
            file.write_bytes(data)
        check(file.read_bytes() == data, name)
        print(name, digest(data))


if __name__ == "__main__":
    main()

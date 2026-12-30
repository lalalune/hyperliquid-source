"""Compare the #115 IpSemaphore constructor and its owned helpers with the rebuild.

Run from the checkout root with the Cargo target directory as the argument.
Only four-byte relocation fields of the rebuilt object sections are masked.
CASES rows are (FDE start, purpose, symbol fragments, credit). The observer
drop glue comes from the comparison layout of the external observer and
earns no credit.
"""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-012-node115-tcp-stream-polls"))
sys.path.insert(0, str(HERE.parents[2] / "tools"))
from verify import SHA256, Object, compare, cstring, load_image, require, sha, stable, summarize  # noqa: E402
from elf_index import sections  # noqa: E402
import struct  # noqa: E402

GOT_KINDS = {9, 41, 42}
PC_KINDS = {2, 4}
ANCHORS = {
    "4Pool3new": None,
    "node115_observer_create": 0x1548bb0,
    "6LockId3new": 0x154c700,
    "5alloc3fmt6format": 0x141e3a0,
    "_rjem_malloc": 0x6355830,
    "_rjem_sdallocx": 0x635de30,
    "_Unwind_Resume": 0x63f0a50,
    "5PerIp3new28_$u7b$$u7b$closure": 0x4771660,
    "drop_in_place$LT$observer_layout..Observer$GT$": 0x4770650,
    "69drop_in_place$LT$ip_semaphore_constructor..ip_semaphore..Registry$GT$": 0x4770730,
    "4Pool17try_acquire_owned": None,
}

BINARY = "ip-semaphore-constructor"
CRATE = "ip_semaphore_constructor"
CASES = [
    (0x47710e0, "Pool constructor", ["12ip_semaphore4Pool3new"], True),
    (0x4771660, "compute closure call body", ["5PerIp3new28_$u7b$$u7b$closure"], True),
    (0x476fee0, "compute closure call_once shim", ["vtable.shim", "->PerIp3new28_$u7b$$u7b$closure"], True),
    (0x4770550, "compute closure capture drop", ["drop_in_place", "PerIp..new", "closure"], True),
    (0x4770730, "Registry drop", ["drop_in_place$LT$", "ip_semaphore..Registry$GT$17"], True),
    (0x47702e0, "Mutex<Registry> drop", ["drop_in_place", "RawMutex$C$", "Registry$GT$$GT$"], True),
    (0x4770f40, "global then per-IP acquisition (regression)", ["4Pool17try_acquire_owned"], True),
    (0x4770650, "observer drop through the comparison layout", ["drop_in_place$LT$observer_layout..Observer$GT$"], False),
]


def load(directory):
    deps = directory / "release" / "deps"
    root, = (p.name for p in deps.glob(CRATE + "-????????????????")
             if p.samefile(deps.parent / BINARY))
    return [Object(p) for p in sorted(deps.glob(root + ".*.o"))]


def choose(objects, fragments):
    """A fragment starting with -> must name a relocation target of the body."""
    found = {}
    calls = [f[2:] for f in fragments if f.startswith("->")]
    fragments = [f for f in fragments if not f.startswith("->")]
    for obj in objects:
        for name, sec, value, size, kind in obj.symbols:
            if kind == 2 and sec.startswith(".text.") and all(f in name for f in fragments) and all(
                    any(c in r[3][0] for r in obj.rela(sec)) for c in calls):
                code = obj.data[sec]
                require(value == 0 and len(code) == size, "complete STT_FUNC " + name)
                found.setdefault(stable(name), (obj, name, sec, code))
    require(len(found) == 1, f"{fragments} selected {sorted(found)}")
    return next(iter(found.values()))


def dynamic(im):
    """Map each GOT slot to its RELATIVE address or imported symbol name."""
    rows = {r["name"]: r for r in sections(im.blob)}
    symbols, strings = rows[".dynsym"]["offset"], rows[".dynstr"]["offset"]
    slots = {}
    for name in (".rela.dyn", ".rela.plt"):
        row = rows.get(name)
        if not row:
            continue
        for at, info, addend in struct.iter_unpack("<QQq", im.blob[row["offset"]:row["offset"] + row["size"]]):
            kind, index = info & 0xffffffff, info >> 32
            if kind == 8:
                slots[at] = addend
            else:
                slots[at] = cstring(im.blob, strings + struct.unpack_from("<I", im.blob, symbols + index * 24)[0])
    return slots


def bindings(im, slots, start, body, obj, sec):
    """Resolve each masked field of the target body to an address or import."""
    out = []
    for at, kind, addend, symbol in obj.rela(sec):
        disp, = struct.unpack_from("<i", body, at)
        ref = start + at + disp - addend
        resolved = slots.get(ref) if kind in GOT_KINDS else ref
        require(resolved is not None, "unresolved GOT slot %#x" % ref)
        out.append(dict(offset=at, kind=kind, addend=addend, symbol=stable(symbol[0]), target=resolved))
    return out


def consistent(records):
    """One rebuilt symbol and addend must bind to one target everywhere."""
    seen, hits = {}, set()
    for row in records:
        for b in row["bindings"]:
            if b["symbol"] == "anon" or b["symbol"].startswith(".") or b["symbol"].startswith("anon"):
                continue
            key = (b["symbol"], b["addend"] if b["kind"] not in PC_KINDS | GOT_KINDS else -4)
            require(seen.setdefault(key, b["target"]) == b["target"], "inconsistent binding %s" % (key,))
            for fragment, address in ANCHORS.items():
                if address is not None and fragment in b["symbol"]:
                    require(b["target"] == address, "anchor %s -> %r" % (fragment, b["target"]))
                    hits.add(fragment)
    missing = {f for f, a in ANCHORS.items() if a is not None} - hits
    require(not missing, "unbound anchors %s" % sorted(missing))
    return len(seen)


LOW, HIGH, SPAN = 0x140, 0x3a0, 0x260


def stack_swap(code, body, comparison, masks):
    """Explain every non-relocation difference as a displacement of rsp+0x140
    or rsp+0x3a0 regions exchanged by frame layout, then recompare. This is
    a stated normalization for the residual, never byte-equality credit."""
    offsets = sorted(comparison["non_relocation_difference_offsets"])
    patched, fields = bytearray(code), []
    for at in offsets:
        if any(f <= at < f + 4 for f in fields):
            continue
        for f in range(at - 3, at + 1):
            src, = struct.unpack_from("<i", code, f)
            dst, = struct.unpack_from("<i", body, f)
            if LOW <= src < HIGH + SPAN and dst - src == (SPAN if src < HIGH else -SPAN):
                fields.append(f)
                struct.pack_into("<i", patched, f, dst)
                break
        else:
            raise ValueError("unexplained difference at %d" % at)
    result = compare(bytes(patched), body, masks)
    require(result["relocation_qualified"], "swap does not explain the residual")
    return dict(fields=fields, displacement=SPAN, regions=[LOW, HIGH],
                differing_bytes=len(offsets), relocation_qualified_after_swap=True)


def check(directory):
    im = load_image()
    slots = dynamic(im)
    objects = load(directory)
    records, hexes, offset = [], [], 0
    for start, purpose, fragments, credit in CASES:
        obj, name, sec, code = choose(objects, fragments)
        _, end = im.exact_fde(start)
        at = im.offset(start)
        body = im.blob[at:at + end - start]
        masks = [dict(offset=o, kind=k, addend=a) for o, k, a, _ in obj.rela(sec)]
        binds = bindings(im, slots, start, body, obj, sec)
        row = dict(start=start, end=end, purpose=purpose, credit=credit, symbol=stable(name),
                   source_offset=offset, source_size=len(code), target_size=end - start,
                   source_body_sha256=sha(code), target_body_sha256=sha(body),
                   target=body.hex(), relocations=masks, bindings=binds, comparison=None)
        if len(code) == len(body):
            row["comparison"] = compare(code, body, masks)
            if start == 0x47710e0:
                row["residual"] = stack_swap(code, body, row["comparison"], masks)
        records.append(row)
        hexes.append(code.hex() + "\n")
        offset += len(code)
    compared = [r["comparison"] for r in records if r["comparison"] and r["credit"]]
    keys = consistent(records)
    return dict(target_sha256=SHA256, records=records, bound_symbols=keys,
                summary=summarize(compared)), "".join(hexes)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    report, data = check(args.directory)
    for r in report["records"]:
        c = r["comparison"]
        state = "extent mismatch" if c is None else (
            "raw equal" if c.get("raw_equal") else
            "relocation-qualified" if c.get("relocation_qualified") else "unmatched")
        print("%#x %s: %d/%d %s" % (r["start"], r["purpose"], r["source_size"], r["target_size"], state))
    if args.write:
        (HERE / "records.json").write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
        (HERE / "rebuilt.hex").write_text(data, encoding="utf-8")


if __name__ == "__main__":
    main()

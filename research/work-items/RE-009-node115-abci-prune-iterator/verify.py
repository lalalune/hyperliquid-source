"""RE-009 #3923. Rebuild and independently place four consuming-iterator cleanups."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REG = ROOT / "research/byte-windows"
SHARD = REG / "abci-prune-iterator.json"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
import unwind_compare_115 as uw

PARENTS = (0x28AC490, 0x28ACED0, 0x5376540, 0x5376F80)
STARTS = (0x2931280, 0x2931790, 0x53DAB20, 0x53DB030)
N = 242
KINDS = (4, 4, 4, 9, 4, 9, 4, 9)
OFFSETS = (0x55, 0x73, 0x7E, 0xA5, 0xC4, 0xE0, 0xE8, 0xEE)
SIZES = {"iterator": N, "map": 309, "split": 1276}
SYMBOLS = {
    "iterator": "drop_in_place$LT$base_stub..IntoIter$LT$u64$C$qprune..Round$GT$$GT$",
    "map": "drop_in_place$LT$base_stub..L1Map$LT$u64$C$qprune..Round$GT$$GT$",
    "split": "base_stub18L1Map$LT$K$C$V$GT$9split_off",
}


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def freeze(frame):
    return {k: (frame[k].hex() if isinstance(frame[k], bytes) else
                list(frame[k]) if k == "types" else frame[k]) for k in uw.FIELDS}


def extract(build):
    """Read complete STT_FUNCs, their section-relative RELA fields and unwind data."""
    result = {}
    for p in sorted(build.glob("qprune.*.rcgu.o")):
        obj = uw.Object(p.read_bytes())
        for names, sec, pos, size in obj.functions():
            for role, needle in SYMBOLS.items():
                if not any(needle in n for n in names):
                    continue
                require(role not in result and len(names) == 1, f"ambiguous {role}")
                body = obj.section(sec)
                require(pos == 0 and len(body) == size == SIZES[role], "partial function")
                ops = []
                for offset, (kind, sym, addend) in sorted(obj.relocations(sec).items()):
                    name, _, idx, _, _ = obj.syms[sym]
                    symbol = obj.text(name) if name else obj.section_name(idx)
                    require(body[offset:offset + 4] == bytes(4), "nonzero RELA field")
                    ops.append(dict(offset=offset, width=4, kind=kind, addend=addend, symbol=symbol))
                result[role] = dict(symbol=names[0], body=body.hex(), sha256=sha(body),
                                    fields=ops, frame=freeze(obj.frame(sec, pos)))
    require(result.keys() == SYMBOLS.keys(), "incomplete build")
    return result


def check_source(src):
    for k, size in SIZES.items():
        item = src[k]
        body = bytes.fromhex(item["body"])
        require(SYMBOLS[k] in item["symbol"] and len(body) == size and sha(body) == item["sha256"],
                f"wrong {k} symbol or bytes")
        require(all(r["width"] == 4 and r["addend"] == -4
                    and body[r["offset"]:r["offset"] + 4] == bytes(4)
                    for r in item["fields"]), f"{k} RELA")
    fields = src["iterator"]["fields"]
    require(tuple(r["offset"] for r in fields) == OFFSETS, "iterator offsets")
    require(tuple(r["kind"] for r in fields) == KINDS, "iterator kinds")
    syms = [r["symbol"] for r in fields]
    require("btree..map..IntoIter" in syms[0] and "Drop$GT$4drop" in syms[0], "tree drop")
    require("u64$C$qprune..Round$RP$$u5d$" in syms[1] and syms[1] == syms[2] == syms[4],
            "slice drop")
    require(syms[3] == syms[5] == "_rjem_sdallocx" and syms[6] == "_Unwind_Resume"
            and syms[7].endswith("16panic_in_cleanup"), "runtime symbols")
    other = src["map"]["fields"]
    require([(x["kind"], x["symbol"]) for x in other] == list(zip(KINDS, syms)),
            "map and iterator compiler symbols disagree")
    require(tuple(x["offset"] for x in other) == (150, 190, 201, 236, 267, 291, 299, 305),
            "map relocations")
    split = src["split"]["fields"]
    require(len(split) == 20 and [x["offset"] for x in split if x["symbol"] == syms[0]]
            == [0x279, 0x352], "split reuses tree cleanup")


def rel32(code, base, off, opcode=b"\xe8"):
    require(code[off-len(opcode):off] == opcode, f"unexpected instruction at {base:#x}+{off:#x}")
    return base + off + 4 + struct.unpack_from("<i", code, off)[0]


def place(body, start, fields, dests):
    linked = bytearray(body)
    for field, dest in zip(fields, dests, strict=True):
        q = field["offset"]
        require(field["kind"] in (4, 9) and field["addend"] == -4
                and linked[q:q+4] == bytes(4), "invalid placement field")
        struct.pack_into("<i", linked, q, dest + field["addend"] - (start + q))
    return bytes(linked)


def registrations(file):
    windows = json.loads((REG / file).read_text())["windows"]
    return {w["start"]: w for w in windows if w["target"] == "node115"}


def runtime(image):
    # Resolve the only .got slot for each independently registered runtime symbol.
    got = image.secs[".got"]
    results = []
    for shard, name, needle in (
        ("dep-native-libraries-02.json", "node115-native-w3-tls-0320", "_rjem_sdallocx"),
        ("dep-rust-core-01.json", "node115-std-1680cab", "panic_in_cleanup"),
    ):
        match, = (w for w in registrations(shard).values() if w["id"] == name)
        require(needle in match["label"], name)
        slot, = (a for a, v in image.slots.items() if v == hex(match["start"])
                 and got["address"] <= a < got["address"] + got["size"])
        results.append(dict(slot=slot, target=match["start"], registration=name))
    # x86-64 .plt has a reserved first entry. Resolve the import by name and
    # confirm that the entry jumps through the exact JUMP_SLOT in .rela.plt.
    dyn = list(image._symtab(".dynsym", ".dynstr"))
    plt, rela = image.secs[".plt"], image.secs[".rela.plt"]
    require(plt["size"] == 16 * (1 + rela["size"] // 24), "PLT stride")
    offset = rela["offset"]
    slots = struct.iter_unpack("<QQq", image.data[offset:offset + rela["size"]])
    (index, slot), = ((i, a) for i, (a, info, add) in enumerate(slots, 1)
                      if (info & 0xFFFFFFFF) == 7 and add == 0
                      and dyn[info >> 32][0] == "_Unwind_Resume")
    va = plt["address"] + 16 * index
    pos = plt["offset"] + 16 * index
    require(rel32(image.data[pos:pos+16], va, 2, b"\xff\x25") == slot, "wrong PLT binding")
    results.append(dict(slot=slot, target=va, symbol="_Unwind_Resume"))
    return results


def resolve(image, src, support):
    """Resolve each edge without consulting any of the four compared .text windows."""
    def other(a, length):
        require(all(a + length <= b or a >= b + N for b in STARTS), "source overlaps iterator")
        require(image.fdes[a]["end"] == a + length, f"wrong FDE at {a:#x}")
        return image.body(a, length)

    maps = registrations("fp-abci.json")
    helpers = registrations("harness-rematch-05.json")
    alloc, panic, resume = support
    bindings = []
    for p, expected in zip(PARENTS, STARTS, strict=True):
        parent = other(p, 2619)
        a = rel32(parent, p, 0x9EA)
        require(a == expected, "unexpected iterator cleanup")
        m, split = rel32(parent, p, 0xA29), rel32(parent, p, 0x41)
        peer = other(m, 309)
        require(maps[m]["target_body_sha256"] == sha(peer), "sibling registration")
        for role, va, raw in (("map", m, peer), ("split", split, other(split, 1276))):
            obj = src[role]
            require(compare(bytes.fromhex(obj["body"]), raw, obj["fields"])["relocation_qualified"],
                    f"{role} differs")
            require(obj["frame"] == freeze(image.frame(va)), f"{role} unwind differs")
        # Both drop symbols have exactly the same eight ordered references.
        tree = rel32(peer, m, 0x96)
        rows, = {rel32(peer, m, j) for j in (0xBE, 0xC9, 0x10B)}
        for dest, n in ((tree, 336), (rows, 292)):
            require(sha(other(dest, n)) == helpers[dest]["target_body_sha256"], "helper identity")
        require(all(rel32(parent, p, j) == rows for j in (0x8D0, 0x8DB, 0x960)), "parent slices")
        require(rel32(parent, p, 0x90A) == tree, "parent tree")
        split_body = other(split, 1276)
        require(all(rel32(split_body, split, j) == tree for j in (0x279, 0x352)), "split tree")
        dests = [tree, rows, rows, alloc["slot"], rows, alloc["slot"], resume["target"], panic["slot"]]
        require(place(bytes.fromhex(src["map"]["body"]), m, src["map"]["fields"], dests) == peer,
                "inconsistent sibling placement")
        bindings.append(dict(parent=p, start=a, split=split, map=m, peer=maps[m]["id"],
                             tree=helpers[tree]["id"], rows=helpers[rows]["id"], destinations=dests))
    return bindings


def mutation_checks(body, a, fields, bindings, target):
    mask = {j for q in OFFSETS for j in range(q, q+4)}
    for i in range(N):
        bad = bytearray(target)
        bad[i] ^= 1
        require(compare(body, bad, fields)["relocation_qualified"] == (i in mask), "mask coverage")
        require(not compare(place(body, a, fields, bindings), bad, [])["raw_equal"], "bit flip")
    for i in range(len(bindings)):
        changed = list(bindings)
        changed[i] += 4
        require(place(body, a, fields, changed) != target, "redirect was not detected")


def check_frame(actual, expected, size):
    require(expected["range"] == size and actual == expected, "iterator unwind mismatch")


def inspect(src):
    check_source(src)
    data = (ROOT / uw.TARGET).read_bytes()
    require(sha(data) == uw.SHA256, "node #115 digest mismatch")
    im = uw.Image(data, uw.TARGET_NAMES)
    support = runtime(im)
    plans = resolve(im, src, support)
    original = bytes.fromhex(src["iterator"]["body"])
    fields = src["iterator"]["fields"]
    placed = [place(original, b["start"], fields, b["destinations"]) for b in plans]
    records = []
    for b, code in zip(plans, placed, strict=True):
        a = b["start"]
        require(im.fdes[a]["end"] == a + N, "iterator extent")
        frame = im.frame(a)
        check_frame(freeze(frame), src["iterator"]["frame"], N)
        target = im.body(a, N)
        first, last = compare(original, target, fields), compare(code, target, [])
        require(first["relocation_qualified"] and last["raw_equal"], "iterator mismatch")
        require(data.count(code) == 1, "non-unique placement")
        mutation_checks(original, a, fields, b["destinations"], target)
        records.append(dict(**b, end=a + N, fde=frame["fde"], lsda=frame["lsda_va"],
                            source_offset=N * len(records), source_body_sha256=sha(code),
                            target_body_sha256=sha(target), original=first, linked=last,
                            relocations=[]))
    return b"".join(placed), dict(target_sha256=uw.SHA256, runtime=support, records=records)


def shard(doc):
    root = str(HERE.relative_to(ROOT))
    ev = root + "/records.json"
    prior = (HERE / "prior.json").read_bytes()
    require(sha(prior) == "7160a57242b4a50cca72b2ca37d6cd8953ca033bc505ee226a65b8f82fd2d378",
            "prior candidates from f4eb8f890e changed")
    entries = []
    for i, (row, old) in enumerate(zip(doc["records"], json.loads(prior), strict=True)):
        a, digest = row["start"], row["target_body_sha256"]
        require((old["start"], old["end"], old["target_body_sha256"]) == (a, row["end"], digest),
                "window to replace changed")
        entries.append(dict(
            id=old["id"], prior_candidate=old, component="abci", dependency="rust-core",
            target="node115", start=a, end=row["end"], target_body_sha256=digest,
            label=f"drop_in_place for the pruned height iterator with 80-byte rows ({a:#x})",
            boundary_basis="Complete FDE, caller, compiler STT_FUNC and matching CIE/CFA/LSDA",
            source_kind="Rust 1.95.0 ThinLTO, RELA resolved from sibling cleanup, GOT and PLT",
            source=dict(path=root + "/placed.bin", offset=row["source_offset"], length=N,
                        encoding="binary", body_sha256=row["source_body_sha256"]),
            evidence=ev, relocations=dict(path=ev, pointer=["records", i, "relocations"])))
    return dict(schema_version=1, windows=entries)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("left", type=Path)
    parser.add_argument("right", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(args.left.resolve() != args.right.resolve(), "need two separate builds")
    src = extract(args.left)
    require(src == extract(args.right), "different compiler outputs")
    linked, doc = inspect(src)
    def encode(x):
        return (json.dumps(x, indent=2) + "\n").encode()

    files = {HERE / "compiler.json": encode(src), HERE / "placed.bin": linked,
             HERE / "records.json": encode(doc), SHARD: encode(shard(doc))}
    print("Linux x86-64 #115", uw.SHA256)
    print("Two builds agree on bodies, symbols, relocations and unwind.")
    for path, payload in files.items():
        if args.write:
            path.write_bytes(payload)
        require(path.read_bytes() == payload, str(path))
        print(sha(payload), path.name)
    for row in doc["records"]:
        print(hex(row["start"]), hex(row["end"]), row["original"]["raw_equal_bytes"],
              "original,", row["linked"]["raw_equal_bytes"], "placed, matching CIE/CFA/LSDA")
    print("Rejected 968 one-bit changes and 32 recomputed redirects.")


if __name__ == "__main__":
    main()

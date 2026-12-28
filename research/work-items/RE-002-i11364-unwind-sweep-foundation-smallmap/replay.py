"""RE-001 #3906 / RE-002 #11364. SmallMap constructor and callee records on node #115."""
import argparse
from collections import defaultdict
import csv
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import struct

import capstone as cs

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
    from hashlib import sha256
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

base = runpy.run_path(str(HERE.with_name("RE-002-i11364-unwind-sweep-foundation-json-maps") / "replay.py"))
shared, uc, require, references = (base[k] for k in ("shared", "uc", "require", "references"))
USER, CHANGE, RANGE, PENDING, ANNOTATION, TOKEN = 0x2DA0720, 0x2DA2310, 0x2DA7D40, 0x2DAA670, 0x2DAE0D0, 0x2DAE7C0
GAP, RESUME = 0x23AC460, 0x63F0A50
# Full sizes, element stride, type fragments, offset of the two crossover comparisons.
PLAN = {
    USER: (429, 48, ("6String", "4User"), 0x93, 0x123),
    CHANGE: (432, 72, ("6String", "ReferenceOracleConfigChange"), 0x93, 0x123),
    RANGE: (462, 40, ("4Spot", "6Option", "5Range"), 0x16a, 0xa7),
    PENDING: (543, 48, ("7Address", "TransactionSigned"), 0x170, 0xaa),
    ANNOTATION: (428, 120, ("4Perp", "10Annotation"), 0x148, 0xa4),
    TOKEN: (429, 48, ("9TokenName", "4User"), 0x93, 0x123),
}
SIZES = {a: spec[0] for a, spec in PLAN.items()}
SORT = {0x64E8258: 0x3700060, 0x64E82D0: 0x36FA7D0, 0x64E8458: 0x36E7630,
        0x64E8510: 0x36F2410, 0x64E8608: 0x3703C70, 0x64E8628: 0x36E70B0}
GOT = {**base["SLOTS"], 0x64DF9F8: (None, "bcmp"),
       **{s: (a, "driftsort_main") for s, a in SORT.items()},
       **{s: (a, "driftsort_main") for s, a in [(0x64E5450, 0x36E65A0), (0x64E53B8, 0x36EE460),
           (0x64E5570, 0x3700180), (0x64E59E0, 0x36FB850), (0x64E5150, 0x36ED410)]}}
CALLERS = {
    0x2da0720: [(0x27ab5a0, 0x27ab6bc), (0x27ada20, 0x27adc27), (0x27d5000, 0x27d51a6), (0x27dcc10, 0x27dcda5), (0x27f3990, 0x27f3b14)],
    0x2da2310: [(0x278e8f0, 0x278eb5b), (0x2792d30, 0x2792f7c), (0x2794d60, 0x2794fa8), (0x27c7dd0, 0x27c7f4e), (0x27d1260, 0x27d14a8), (0x27d74b0, 0x27d76bb), (0x27dadb0, 0x27dafae), (0x2818dd0, 0x2818fb9), (0x281e590, 0x281e7fb)],
    0x2da7d40: [(0x27b7180, 0x27b73d0), (0x27be710, 0x27be950), (0x27f36d0, 0x27f3840), (0x2803960, 0x2803ac6), (0x280c9a0, 0x280cb20)],
    0x2daa670: [(0x2790480, 0x27906ba), (0x27cb670, 0x27cb8b6), (0x27d8150, 0x27d8318), (0x2810790, 0x281093f), (0x281c6f0, 0x281c89b)],
    0x2dae0d0: [(0x27a1da0, 0x27a2073), (0x27a3a60, 0x27a3c7f), (0x27fe5b0, 0x27fe876), (0x28051c0, 0x2805418), (0x281a080, 0x281a341)],
    0x2dae7c0: [(0x27c4860, 0x27c4a6e), (0x27c5aa0, 0x27c5bbc), (0x280f410, 0x280f5b6), (0x2810c70, 0x2810df4), (0x2817820, 0x28179b5)],
}


def label(name):
    return re.sub(r"\.llvm\.\d+$", "", name)


def key(name):
    # The separate visitor uses Cargo's small_map crate instead of the rustc-only build.
    return re.sub(r"Cs[A-Za-z0-9]+_9small_map", "C9small_map", name)


def objects(root, model, prefix):
    found = defaultdict(list)
    for p in sorted((root/model).glob(prefix+"map_rows.*rcgu.o")):
        obj = uc.Object(p.read_bytes())
        for names, sec, off, n in obj.functions():
            for name in names:
                found[key(label(name))].append((obj, sec, off, n, label(name), sorted(map(label, names))))
    return found


def record(a, model, items):
    require(items, f"missing compiler function {a:#x} in {model}")
    rows = []
    for obj, sec, off, n, name, aliases in items:
        raw, spans = obj.body(sec, off, n)
        fields = [(p-off, k, label(obj.symbol(j)), add) for p, (k, j, add) in sorted(obj.relocations(sec).items())
                  if off <= p < off+n]
        require(spans == tuple((p, 4) for p, *_ in fields), "object field extents")
        frame = obj.frame(sec, off)
        section, lo, hi, *_ = obj._sites[sec, off]
        require(0 <= lo < hi <= len(obj.section(section)), "source FDE bounds")
        rows.append(dict(start=a, packet=HERE.name, model=model, symbol=name, aliases=aliases,
                         body=raw.hex(), relocations=[[p, k] for p, k, *_ in fields],
                         names=[sym for _, _, sym, _ in fields], addends=[v for *_, v in fields],
                         fde_bytes=hi-lo, frame={k: frame[k].hex() if isinstance(frame[k], bytes) else frame[k]
                                                for k in uc.FIELDS}, record=shared["ledger"].frame_digest(frame)))
    require(all(r == rows[0] for r in rows), f"differing CGU copies at {a:#x}")
    return rows[0]


def profile(a, dest, sym):
    if dest == 0x3703C70:
        return "visitor"
    if dest == 0x36F2410:
        return "thin"
    if "driftsort_main" in sym or "BTreeMap" in sym:
        return "thin205"
    return "ten" if a == PENDING else "three"


def edges(row, fields):
    for (pos, kind), sym in zip(row["relocations"], row["names"], strict=True):
        dest = fields[pos]
        if dest in SORT:
            require(kind == 9, "sort slot")
            yield SORT[dest], sym
        elif dest != RESUME and dest not in GOT:
            require(kind == 4, "internal helper kind")
            yield dest, sym


def decoder():
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    return md


def rebuild(root, image):
    groups = {"three": objects(root, "s3", ""), "ten": objects(root, "linked", ""),
              "thin": objects(root, "link", "retain."), "thin205": objects(root, "linked", "retain."),
              "visitor": objects(root, "annotation", "map_rows_bin.")}
    md = decoder()
    rows, helpers = {}, {}
    for a, (size, _, types, *_) in PLAN.items():
        matches = [item for name, items in groups["three"].items() if "9small_map5build5build" in name[:60]
                   and all(t in name for t in types) for item in items]
        require(len(matches) == 1, f"constructor ambiguity {a:#x}")
        row = record(a, "three", matches)
        if a == PENDING:
            control = row
            row = record(a, "ten", [item for name, items in groups["ten"].items()
                                    if name.endswith("8map_rows7pending") for item in items])
        rows[a] = row
        fields = references(md, image.body(a, size), a)
        for dest, sym in edges(row, fields):
            model = profile(a, dest, sym)
            helper = record(dest, model, groups[model][key(sym)])
            require(helpers.setdefault(dest, helper) == helper, "inconsistent helper binding")
    gap = helpers.pop(GAP)
    owner, = groups["thin205"][key(gap["symbol"])]
    drops = groups["thin205"][key(gap["names"][-3])]
    local = record(0x2428850, "thin205", [item for item in drops if item[0] is owner[0]])
    short = record(0x2428850, "thin205", [item for item in drops if item[3] == 95])
    return dict(target_sha256=uc.SHA256, rows=list(rows.values()), helpers=[helpers[a] for a in sorted(helpers)],
                control=control, gap=gap, local_drop=local, short_drop=short)


def context(image, md):
    with shared["INVENTORY"].open() as f:
        owners = {int(r["start"], 16): r for r in csv.DictReader(f, delimiter="\t")}
    for a, (n, stride, _, sort, tree) in PLAN.items():
        require(owners[a]["decision"] == "foundation" and int(owners[a]["end"], 16) == a+n, "inventory")
        for caller, pc in CALLERS[a]:
            body = image.body(caller, image.frame(caller)["range"])
            require((pc, 5, "call", hex(a)) in md.disasm_lite(body, caller), "caller edge")
        insns = {j-a: (mn, op) for j, _, mn, op in md.disasm_lite(image.body(a, n), a)}
        for at, value, branch in [(sort, 21, "jae"), (tree, 64, "jbe")]:
            require(insns[at] == ("cmp", "r12, "+hex(value)) and insns[at+4][0] == branch, "threshold")
        step = ("add", "r13, "+hex(stride))
        if a in (RANGE, ANNOTATION):
            step = ("lea", f"rcx, [rcx + {stride:#x}]")
        elif a == PENDING:
            step = ("add", "rcx, "+hex(stride))
        require(step in insns.values(), "row stride")
    # Bind imported bcmp via the dynamic symbol and check the shared allocator,
    # memory operations and unwind stub as in the JSON reader packet.
    base["imports"](image)
    section = image.secs[".rela.dyn"]
    at = section["offset"]
    syms = list(image._symtab(".dynsym", ".dynstr"))
    imports = [(info & 0xffffffff, add, syms[info >> 32][0])
               for d, info, add in struct.iter_unpack("<QQq", image.data[at:at+section["size"]]) if d == 0x64DF9F8]
    require(imports == [(6, 0, "bcmp")], "bcmp import")


def place(row, image, md):
    a = row["start"]
    raw = bytearray.fromhex(row["body"])
    target = image.body(a, len(raw))
    fields = references(md, target, a)
    require(sorted(fields) == [p for p, _ in row["relocations"]], "operand boundaries")
    require(row["symbol"] in row["aliases"] and row["packet"] == HERE.name and row["fde_bytes"] > 0, "capture")
    for (p, k), sym, add in zip(row["relocations"], row["names"], row["addends"], strict=True):
        d = fields[p]
        require(k in (4, 9) and add == -4, "relocation type or addend")
        if k == 9:
            require(d in GOT and GOT[d][1] in sym, "GOT role")
            address = GOT[d][0]
            if address is not None:
                require(image.slots[d] == hex(address), "GOT target")
        elif d == RESUME:
            require(sym == "_Unwind_Resume", "resume")
        else:
            require(d not in GOT and image.frame(d)["range"] > 0, "callee FDE")
        struct.pack_into("<i", raw, p, d-(a+p+4))
    require(raw == target, "placed text")
    return fields, dict(sha256=sha256(raw).hexdigest(), fields={str(p): hex(d) for p, d in fields.items()})


def negatives(doc, image, rows):
    control, gap = doc["control"], doc["gap"]
    local, short = doc["local_drop"], doc["short_drop"]
    for row in [control, gap, local, short]:
        frame = shared["decode"](row["frame"])
        require(shared["ledger"].frame_digest(frame) == row["record"] and
                len(bytes.fromhex(row["body"])) == frame["range"], "negative capture")
    require(control["start"] == PENDING and control["model"] == "three" and
            control["relocations"] == rows[PENDING]["relocations"], "pending control")
    x, y = (bytes.fromhex(r["body"]) for r in (control, rows[PENDING]))
    diff = [i for i, (b, c) in enumerate(zip(x, y, strict=True)) if b != c]
    require(diff == list(range(137, 143)) and x[136:140] == bytes.fromhex("498d7e18"), "pending cleanup")
    for p in (158, 493):
        j = control["relocations"].index([p, 4])
        require("7Address" not in control["names"][j] and "7Address" in rows[PENDING]["names"][j], "row drop")
    raw = bytes.fromhex(gap["body"])
    target = image.body(GAP, image.frame(GAP)["range"])
    require(gap["start"] == GAP and len(raw) == 405 and len(target) == 380, "collector sizes")
    mask = [(p, 4) for p, _ in gap["relocations"] if p < 357]
    require(len(mask) == 7 and uc.same_code(raw[:357], mask, target[:357]) and
            raw[357:360] == b"\x48\x89\xc3" and target[357:359] == b"\xeb\x00", "collector divergence")
    require(local["start"] == short["start"] == 0x2428850 and
            local["symbol"] == short["symbol"] == gap["names"][-3] == gap["names"][-5] and
            local["frame"]["range"] == 172 and short["frame"]["range"] == 95, "drop variants")
    require([p for p, k in local["relocations"] if k == 4] == [46, 126, 162] and local["names"][-2] == "_Unwind_Resume" and
            all("10Annotation" in sym for (_, k), sym in zip(local["relocations"], local["names"], strict=True)
                if k == 4 and sym != "_Unwind_Resume"), "drop cleanup calls")
    drop = image.body(0x2428850, image.frame(0x2428850)["range"])
    fields = references(decoder(), drop, 0x2428850)
    require(len(drop) == 95 and fields == {36: 0x230ac20, 79: 0x64df4a0}, "vector destructor")
    mismatches = [j for j, (x, y) in enumerate(zip(bytes.fromhex(short["body"]), drop, strict=True))
                  if x != y and not any(p <= j < p+4 for p in fields)]
    require(mismatches == list(range(24, 31)), "element pointer discrepancy")
    return dict(pending_offsets=diff, vector_drop_offsets=mismatches, collector_compiled=raw[357:].hex(), collector_node=target[357:].hex())


def compare(doc, image):
    require(doc["target_sha256"] == uc.SHA256, "wrong node")
    ledger = shared["check"](doc["rows"], image, SIZES)
    rows = {r["start"]: r for r in doc["rows"]}
    md = decoder()
    context(image, md)
    helpers = {r["start"]: r for r in doc["helpers"] + [doc["gap"]]}
    require(len(helpers) == 41 and GAP in helpers, "helper set")
    lengths = {a: image.frame(a)["range"] for a in helpers if a != GAP}
    shared["check"](doc["helpers"], image, lengths)
    placed, used = {}, set()
    for row in doc["rows"] + doc["helpers"]:
        a = row["start"]
        fields, placed[hex(a)] = place(row, image, md)
        if a not in PLAN:
            continue
        if a == PENDING:
            require(row["model"] == "ten" and row["symbol"].endswith("8map_rows7pending"), "pending wrapper")
        else:
            require(row["model"] == "three" and all(tag in row["symbol"] for tag in PLAN[a][2]), "constructor")
        for d, sym in edges(row, fields):
            require(d in helpers and key(helpers[d]["symbol"]) == key(sym), "helper binding")
            require(helpers[d]["model"] == profile(a, d, sym), "compiler profile")
            used.add(d)
    require(used == helpers.keys(), "unused helper")
    require(rows[USER]["body"] == rows[TOKEN]["body"] and rows[USER]["names"] != rows[TOKEN]["names"],
            "user instantiations")
    return dict(placed=placed, controls=negatives(doc, image, rows)), ledger


def main():
    check_manifest()
    parser = argparse.ArgumentParser()
    parser.add_argument("--objects", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(not args.write or args.objects, "writing requires compiler objects")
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
    print("Recompiled objects" if args.objects else "Saved compiler records")
    for a, n in SIZES.items():
        print(hex(a), n, "bytes, unwind equal,", len(CALLERS[a]), "caller sites")
    for label_, rows in (("constructors", doc["rows"]), ("helpers", doc["helpers"])):
        print(len(rows), label_, sum(len(bytes.fromhex(r["body"])) for r in rows), "placed bytes,",
              sum(len(r["relocations"]) for r in rows), "operands")
    print("Excluded pending cleanup variant differs at +137..142. Collector 405 vs 380, first difference +357.")


if __name__ == "__main__":
    main()

"""Compare the maintenance caller and both iterator cleanup paths in one ELF."""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-001-agent-cleanup-39052e0"))
import cleanup as c
import vacant
from cleanup import compare, digest, m, require, trees

PENDING = 0x392ffe0
SIZES = {m.START: m.SIZE, **c.BODIES, vacant.ENTRY: 1030, PENDING: 849,
         0x4717440: 363, 0x45927a0: 471, 0x3ee64f0: 300}
NAMES = {**m.NAMES, PENDING: "4drop17", vacant.FINISH: "11finish_grow17"}
SLOTS = {**c.GOT, **{u: (x, vacant.TAGS[u]) for u, x in vacant.SLOTS.items()},
         **{u: (x, m.ROLES[u]) for u, x in m.GOT.items()}}


EXPECTED_README_MD_EXACT = ['# RE-001 #3914 · Maintenance and both tree cursors in one Rust link', '', 'Component l1-shared. Linux x86-64 node #115, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Base f92be44fba. The [16-unit caller](../RE-001-agent-drop-3be847a/)', 'at 253017babd matched 0x3be7fc0 but missed both cursors. The', '[six-unit link](../RE-001-agent-cleanup-39052e0/) at 1f6dde246f', 'matched both cursors but shortened the caller by 32 bytes. Can the', 'full caller, including its exception paths, reach matching cursors and', 'the matching pending-tree destructor together?', '', '## Reproduce', '', 'From the repository root on Linux x86-64 with rustc 1.95.0 (59807616e),', 'Python 3.12.3, pyelftools 0.33, Capstone 5.0.7 and GNU binutils 2.42.', '', '```sh', 'D=research/work-items/RE-001-agent-cursors-39094e0', '(cd "$D" && sha256sum -c MANIFEST.sha256)', 'tmp=$(bash "$D/build.sh")', 'python3 -B "$D/check.py" "$tmp" >"$tmp/cursors.log"', 'cmp "$D/offline.log" "$tmp/cursors.log"', 'objdump -d -Mintel --start-address=0x39094e0 --stop-address=0x390988a artifacts/node/115/hl-node', 'objdump -dr -Mintel --start-address=0x3c710 --stop-address=0x3caba "$tmp/first/release/pending_prune"', '```', '', '[build.sh](build.sh) preserves the earlier links as controls. It moves', 'the independent Rust maintain function into a module and changes the', 'binary codegen unit count to five. Both builds use the same locked,', 'offline [dependency set](../RE-001-agent-tree-inserts/allocator.lock),', 'two library units, release optimization 3, overflow checks, ThinLTO and', 'emitted relocations. Neither ELF runs. Pass --write to check.py to', 'regenerate [comparison.json](comparison.json), which retains linked', 'bytes, field destinations, raw differences, symbol and frame records.', '', '## Evidence', '', 'ELF virtual addresses and half-open extents. Offsets below identify', 'the start of each four-byte displacement. The call at 0x2be4149 uses', '0x64e7908 to reach [0x3be7fc0,0x3be8654). In the five-unit builds,', '[0x3a880,0x3af14) has all 31 fields at the original positions, equal', 'frame instructions, identical 96-byte exception data and all 15 decoded', 'routes. Both direct and cleanup paths converge on the same two cursors.', '', '| Target FDE | Linked VA | Caller displacement offsets | Raw equal |', '|---|---|---|---|', '| 0x39052e0..0x390568a | 0x3cac0 | +0x1e3, +0x497, +0x657 | 906/938 |', '| 0x39094e0..0x390988a | 0x3c710 | +0x537, +0x5b7 | 906/938 |', '| 0x3933940..0x39339cb | 0x3d110 | +0x5f2 | 136/139 |', '| 0x3935f50..0x3935fdb | 0x3d500 | +0x607, +0x61c, +0x66f, +0x67c | 136/139 |', '', 'Both drop wrappers call their respective cursor at +0x77. The cursor', 'fields at decimal offsets 229, 298, 499 and 904 use sdallocx via', '0x64df4a0. Both unwrap paths use 0x64df830 and the navigate.rs', "locations at 600/48 and 198/39. The caller's +0x330 reaches", '0x3ec7f10, whose +991 and +1012 decimal fields both reach', '[0x392ffe0,0x3930331), linked at 0x3d1a0. Its 825 non-field bytes', 'all agree. The insertion and destructor each have four extra trailing', 'DW_CFA_nop bytes in the build. The CIE and remaining frame instructions', 'and exception tables agree after resolving pointers.', '', '## Implementation and comparison', '', '[Offline results](offline.log) cover ten distinct FDEs in each link.', '6,527/6,851 positions agree raw. All 6,519 outside 37 GOTPCREL, 27', 'PLT32 and 19 PC32 fields agree. The checker requires a corresponding', 'decoded reference and linked relocation at every site. It resolves the', 'section-relative writer call at 0x4717440+117 to the raw-equal 471-byte', '0x45927a0 counterpart. The other nine bodies qualify after field checks.', 'Each build rejects 6,851 one-bit source mutations, 83 redirected target', 'operands and 40 shortened or extended extents. Repeated calls count once.', '', 'The original 16-unit controls reproduce 138 and 142 raw positions in', 'the two cursors. The first three fields instead occur at 394, 454 and', '856. Their pending destructor has 14 non-field differences in the', 'ranges +67..74 and +500..507 inclusive. The module and unit choices', 'are a code generation experiment. Original source layout is unknown.', '', '## Remaining gaps', '', 'This result cannot be combined with the earlier 39-helper count.', 'Following +0x1d6 now gives 631 bytes versus 389 at 0x3900d60. The', 'primary retain wrapper at 0x3ed36d0 reaches a 677-byte loop versus', '1,265 at 0x3d97a90. The five linked retain sizes are recorded, including', 'an 895-byte loop outside this caller comparison. Next isolate the', 'inlining change in the primary retain and the tree insertion. Recursive', 'allocator and panic implementations, data and vtable placement, the', 'full denominator and ELF identity remain open. No new window or gate.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['960532d739b06c7a1b8d4d99058e28023458e23186e809e25bd33a69aff2cabb  README.md', 'c812475b9ba6decc2bf7eea393b0b4dde4f3b09562f6cdf197a9767f4ffe6af2  build.sh', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '6fd384ab6a24cd5085fbb965ae0982c28eb786b4188e4b8205b6c87f3779c3ef  comparison.json', '408bbaaab8f496323e095e9733908e699833e15aa15ca627c5fac6ef69954678  offline.log', 'c021c486816c24499816804ca6f24304b3031d7f8ac4fce7a5073ee3fb010489  ../RE-001-agent-drop-3be847a/MANIFEST.sha256', '50c2a1db499e6ef2a441543459093704ae2f849e9cfac0425e285a70330d505d  ../RE-001-agent-cleanup-39052e0/MANIFEST.sha256']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def unwind(image, va, target, personality):
    if target in (m.START, vacant.ENTRY):
        f = (m.frame if target == m.START else vacant.frame)(image, va)
        require(f["personality"] == personality, "personality")
        cie, fde = (bytes.fromhex(f[k + "_hex"]) for k in ("cie", "fde"))
        return f, (cie[:19]+cie[23:], fde[12:17]+fde[21:], bytes.fromhex(f["lsda_hex"]))
    size = {c.PAIR: 16, c.SINGLE: 16, PENDING: 11}.get(target, 0)
    return trees.unwind(image, va, SIZES[target], size, personality)


def reference(node, img, symbols, rel, u, w):
    sym = symbols.get_symbol(rel["r_info_sym"])
    kind, add = rel["r_info_type"], rel["r_addend"]
    base = sym["st_value"]
    data = dict(type=kind, addend=add, symbol=sym.name, symbol_va=base)
    if u in SLOTS:
        fn, name = SLOTS[u]
        require(kind == 9 and add == -4 and name in sym.name and node.relative[u] == fn
                and img.relative[w] == base, "GOTPCREL")
        data.update(target_fn=fn, linked_fn=base)
    elif u == m.PLT:
        require(kind == 4 and add == -4 and sym.name == "_Unwind_Resume", "resume")
        m.primary.resume(node, u)
        m.primary.resume(img, w)
    elif u == 0x45927a0:
        data["local"] = m.local_writer(img, symbols, sym, kind, add, w).name
    elif u in NAMES:
        require(kind == 4 and add == -4 and base == w and NAMES[u] in sym.name
                and sym["st_info"]["type"] == "STT_FUNC", "PLT32")
    else:
        require(kind == 2 and base + add + 4 == w, "PC32")
        if u in c.LOC:
            for elf, va in ((node, u), (img, w)):
                require(elf.read(va+8, 16) == struct.pack("<QII", len(c.NAV), *c.LOC[u])
                        and elf.read(elf.relative[va], len(c.NAV)) == c.NAV, "navigate location")
            data["location"] = [c.NAV.decode(), *c.LOC[u]]
        elif u in m.primary.LITERALS:
            value = m.primary.LITERALS[u]
            require(node.read(u, len(value)) == img.read(w, len(value)) == value, "literal")
            data["literal"] = value.hex()
        else:
            location = m.location(node, u)
            require(location == m.location(img, w), "location")
            data["location"] = location
    return data


def gaps(node, img, funcs, linked):
    def extent(image, va, n):
        f, = [f for f in image.fdes if f["start"] == va and f["end"] == va+n]
        return f
    rows = []
    for target, actual in [(0x3900d60, 631), (0x3d97a90, 677)]:
        if target == 0x3900d60:
            y = linked[target]
        else:
            # Follow the primary retain wrapper into its inner loop.
            x, base = 0x3ed36d0, linked[0x3ed36d0]
            require(m.dest(node.read(x, 745), x, 33) == target, "primary loop")
            y = m.dest(img.read(base, 745), base, 33)
        f, = [s for s in funcs if s["st_value"] == y]
        size = 389 if target == 0x3900d60 else 1265
        require(f["st_size"] == actual != size, "reassess gap")
        rows.append(dict(target=target, linked=y, symbol=f.name, target_fde=extent(node, target, size),
                         source_fde=extent(img, y, actual), compiled_hex=img.read(y, actual).hex()))
    return rows


def check(node, root):
    img = m.Image(root / "release/pending_prune")
    symbols = img.elf.get_section_by_name(".symtab")
    funcs = [s for s in symbols.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"]
    fn, = [s for s in funcs if "8maintain17" in s.name]
    personality, = [s["st_value"] for s in funcs if s.name == "rust_eh_personality"]
    loops = sorted(s["st_size"] for s in funcs if "10retain_mut17" in s.name)
    require(loops == [366, 502, 631, 677, 895], "retain sizes")
    rels = list(img.elf.get_section_by_name(".rela.text").iter_relocations())
    linked = {m.START: fn["st_value"]}
    rows = []
    for x, n in SIZES.items():
        y = linked[x]
        sym, = [s for s in funcs if s["st_value"] == y and s["st_size"] == n]
        a, b = node.read(x, n), img.read(y, n)
        t, left = unwind(node, x, x, 0x5cad7b0)
        p, right = unwind(img, y, x, personality)
        if x in (PENDING, vacant.ENTRY):
            left = (left[0], left[1] + bytes(4), left[2])
        require(left == right, f"unwind {x:x}")
        inventory = sorted((r for r in rels if y <= r["r_offset"] < y+n), key=lambda r: r["r_offset"])
        fields = []
        for (i, u, op), (j, w, verb), rel in zip(m.references(a, x), m.references(b, y), inventory, strict=True):
            require(i == j == rel["r_offset"]-y and op == verb and linked.setdefault(u, w) == w, "site")
            field = reference(node, img, symbols, rel, u, w)
            fields.append(dict(offset=i, width=4, target=u, linked=w, **field))
        q = compare(b, a, fields)
        require(q["relocation_qualified"] and q["equal_non_relocation_bytes"] == q["non_relocation_bytes"],
                f"mismatch {x:x}")
        row = dict(target=x, linked=y, size=n, symbol=sym.name, target_fde=t, source_fde=p,
                   target_sha256=digest(a), compiled_hex=b.hex(), fields=fields, comparison=q,
                   rejected=trees.controls(a, b, x, y, fields))
        if x == m.START:
            names = {r["offset"]: r["target"] for r in fields}
            routes = c.routes(a, x, t, names)
            require(len(names) == 31 and routes == c.routes(b, y, p, names) and len(routes) == 15, "pads")
            row["routes"] = routes
        rows.append(row)
    require(len(set(linked.values())) == len(linked), "alias")
    return dict(text_sha256=digest(img.elf.get_section_by_name(".text").data()), rows=rows,
                retain_sizes=loops, gaps=gaps(node, img, funcs, linked))


def control(node, path):
    img = m.Image(path)
    require(digest(img.elf.get_section_by_name(".text").data()) == trees.IMPLICIT, "16-unit drift")
    fn, = [s for s in img.elf.get_section_by_name(".symtab").iter_symbols() if "8maintain17" in s.name]
    va = fn["st_value"]
    parent = img.read(va, m.SIZE)
    expected = HERE.parent / "RE-001-agent-drop-3be847a" / "bodies.bin"
    require(parent == expected.read_bytes(), "original parent")
    results = []
    for x, offset, raw in [(c.PAIR, 0x1e3, 138), (c.SINGLE, 0x537, 142), (PENDING, 0x330, 812)]:
        y = m.dest(parent, va, offset)
        if x == PENDING:
            refs = [m.dest(img.read(y, 1030), y, i) for i in (991, 1012)]
            require(refs[0] == refs[1], "original destructor alias")
            y = refs[0]
        a, b = node.read(x, SIZES[x]), img.read(y, SIZES[x])
        frame = img.extent(y, len(b))
        require(sum(i == j for i, j in zip(a, b)) == raw, "original raw")
        offsets = [i for i, _, _ in m.references(b, y)]
        if x == PENDING:
            require(offsets == [i for i, _, _ in m.references(a, x)], "original drop fields")
            fields = {j for i in offsets for j in range(i, i+4)}
            diff = [i for i in range(len(a)) if a[i] != b[i] and i not in fields]
            require(len(diff) == 14, "original drop differences")
        else:
            require(offsets[:3] == [394, 454, 856], "original cursor fields")
        results.append(dict(target=x, linked=y, source_fde=frame, raw=raw, compiled_hex=b.hex(),
                            offsets=offsets, non_field_diff=diff if x == PENDING else None))
    return results


def run():
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = m.Image(m.ROOT / "artifacts/node/115/hl-node")
    require(digest(node.data) == trees.SHA, "target digest")
    call = node.read(0x2be4149, 6)
    require(call[:2] == bytes.fromhex("ff15") and m.dest(call, 0x2be4149, 2) == 0x64e7908
            and node.relative[0x64e7908] == m.START, "maintenance caller")
    results = []
    for name in ("first", "second"):
        root = args.build / name
        results.append(dict(target_sha256=trees.SHA, original_text=trees.IMPLICIT,
                            controls=control(node, root / "original"), **check(node, root)))
    doc, repeat = results
    require(doc == repeat, "link drift")
    data = (json.dumps(doc, indent=2) + "\n").encode()
    record = HERE / "comparison.json"
    if args.write:
        record.write_bytes(data)
    require(record.read_bytes() == data, "record drift")
    print("node #115", trees.SHA)
    print("two 16-unit controls", trees.IMPLICIT)
    print("two 5-unit links", doc["text_sha256"])
    counts = Counter()
    for row in doc["rows"]:
        q = row["comparison"]
        print(hex(row["target"]), hex(row["linked"]), q["raw_equal_bytes"], "/", row["size"],
              "raw,", q["non_relocation_bytes"], "outside", len(row["fields"]), "fields,",
              row["rejected"], "controls")
        counts.update(size=row["size"], raw=q["raw_equal_bytes"], outside=q["non_relocation_bytes"],
                      fields=len(row["fields"]), rejected=row["rejected"])
    print(len(doc["rows"]), "distinct FDEs", dict(counts))
    for row in doc["controls"]:
        print("16-unit control", hex(row["target"]), row["raw"], "/", SIZES[row["target"]], "raw")
    print("5-unit retain sizes", doc["retain_sizes"])
    for row in doc["gaps"]:
        print("extent mismatch", hex(row["target"]), row["target_fde"]["end"] - row["target"],
              "vs", len(bytes.fromhex(row["compiled_hex"])))


if __name__ == "__main__":
    from pathlib import Path as _ExactPath
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
        raise AssertionError('MANIFEST.sha256 exact mismatch')
    run()

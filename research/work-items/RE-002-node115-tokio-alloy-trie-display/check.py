"""RE-002. Link the Alloy trie displays, const-hex encoders and genesis glue."""
import argparse
from collections import Counter
from copy import deepcopy
from hashlib import sha256
import importlib.util
import io
import json
from pathlib import Path
import re
import struct

from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("Use Python without -O")

HERE = Path(__file__).resolve().parent
WORK = Path("research/work-items")
CHECK = WORK / "RE-002-node115-tokio-alloy-trie-roots/check.py"
assert sha256(CHECK.read_bytes()).hexdigest() == "3b482483781565c74ae1c2a46c5fc9c30143fe6e2cda979e0a02f0746bd95822"
spec = importlib.util.spec_from_file_location("roots", CHECK)
roots = importlib.util.module_from_spec(spec)
spec.loader.exec_module(roots)
helpers, update, vt, infer, link = roots.helpers, roots.update, roots.vt, roots.infer, roots.link

MODELS = [
    ("i11389-p20-genesis-intoiter", {"tuple": 0, "iterator": 1},
     "3fc71561e2aad53cfd7b99cba42489638601ddbe661b817453aa169bb2b9950a",
     "9e2a237c6c5205ada2dc48347bc21a1f7c1dbc9381b132f28b905977528440a2"),
    ("i3929-p20-revm-trie", {"maybe": 1},
     "e50b7a8e81755eb9e9bfbf639b9795546d213ae7f4238d8f61a9ee350259016c",
     "322935ba30b0e7e56be9cf949312bd88ca71da1bce0c8428306b4d57daed70ee"),
]


def compiler(folder):
    paths = [p for p in sorted(folder.glob("hl_hf_probe*.o")) if p.read_bytes()[:4] == b"\x7fELF"]
    files = {p.name: ELFFile(io.BytesIO(p.read_bytes())) for p in paths}
    names = {"leaf":"LeafNodeRef", "branch":"BranchNodeRef",
             "extension":"ExtensionNodeRef", "value":"HashBuilderValueRef"}
    tokens = ("encode_ssse3", "encode_inner", "Debug", "Display", "SpecFromIterNested")
    rows = vt.objects(paths, lambda n: 1 if any(k in n for k in tokens) else None)
    units = {}
    for role, token in names.items():
        units[role], = [(m, c) for m, c in rows if "alloy_trie" in m["symbol"]
                        and "fmt..Debug" in m["symbol"] and token in m["symbol"]]
    refs = {f["symbol"] for m, _ in units.values() for f in m["relocations"]}
    for role, token, size in (("fromiter", "SpecFromIterNested", 303),
                              ("displayref", "Display", 19), ("display", "Display", 20),
                              ("hex", "encode_inner", 372), ("hexlong", "encode_inner", 387)):
        units[role], = [(m, c) for m, c in rows if token in m["symbol"]
                        and m["symbol"] in refs and len(c) == size]
    for m, c in rows:
        if "encode_ssse3" in m["symbol"]:
            role = "simd" if ".alloy_trie." in m["object"] else "alternate"
            assert role not in units and len(c) == 319
            units[role] = m, c
    public, private = {}, {}
    for fn, elf in files.items():
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if not isinstance(sym["st_shndx"], int):
                continue
            if sym.name.startswith(".L"):
                private[(fn, sym.name)] = elf, sym
            elif sym.name:
                public[sym.name] = elf, sym
    for owner, index, role, size in (("branch", 0, "fmtvec", 205), ("leaf", 0, "debug", 20),
                                     ("extension", 0, "debug2", 20), ("fmtvec", 24, "debugref", 20)):
        symbols = set()
        for f in units[owner][0]["relocations"]:
            if f["symbol"] not in public:
                continue
            elf, sym = public[f["symbol"]]
            i = sym["st_shndx"]
            if elf.get_section(i).name.startswith(".data.rel.ro") and sym["st_size"] == 32:
                targets = update.relocations(elf, i)
                if index in targets:
                    symbols.add(targets[24][0].name)
        units[role], = [(m, c) for m, c in rows if m["symbol"] in symbols and len(c) == size]
    for packet, models, meta, source in MODELS:
        p = WORK / ("RE-002-" + packet)
        entries = json.loads(vt.get(p/"records.json", meta))["models"]
        bodies = vt.get(p/"bodies.bin", source)
        for role, k in models.items():
            m = entries[k]
            c = bodies[m["offset"]:][:m["length"]]
            assert len(c) == m["length"] and vt.digest(c) == m["body_sha256"]
            for f in m["relocations"]:
                f["kind"] = f.pop("type")
            units[role] = m, c
    return units, public, private


def anchors(t):
    rows = json.loads(vt.get(HERE/"anchors.json", "b1ee8549af2587f2d1f14ed82b34fce7bda5ff0c8172cc870ec3fbce49fb5fa8"))
    for items in rows.values():
        for item in items:
            u = item["start"]
            assert t.frames[u] == item["end"] and vt.digest(t.body(u)) == item["target_body_sha256"]
    return {name:[r["start"] for r in items] for name, items in rows.items()}


def select(t, units, local):
    hits = helpers.scan(t, units, 0)
    assert hits == helpers.scan(t, units, 255)
    assert sorted(hits["simd"] + hits["alternate"]) == local["ssse3"]
    assert (len(hits["hex"]), len(hits["hexlong"])) == (8, 6)
    assert len(hits["tuple"]) == 2
    # Two identical simd placements remain unlinked in the baseline.
    hits["simd"] = hits["simd"][7:9]
    for role in ("debug", "debug2", "debugref", "fmtvec", "displayref", "display"):
        if role in ("debug", "debug2"):
            choice = local["debug"][int(role == "debug2")]
        else:
            choice, = local[role]
        assert choice in hits[role]
        hits[role] = [choice]
    for role, sites in hits.items():
        if role not in ("hex", "hexlong", "simd", "tuple"):
            assert len(sites) == 1, role
    return hits


def cache(t, local, slots):
    # The independent std_detect initialization FDE references one GOT
    # destination in .bss. No operand from a candidate FDE is used.
    import capstone as cs
    engine = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    engine.detail = True
    bss = ELFFile(io.BytesIO(t.raw)).get_section_by_name(".bss")
    u, = local["21detect_and_initialize"]
    results = set()
    for insn in engine.disasm(t.body(u), u):
        for op in insn.operands:
            if op.type == cs.x86.X86_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP:
                slot = insn.address + insn.size + op.mem.disp
                dest = t.rel.get(slot, 0)
                if bss["sh_addr"] <= dest < bss["sh_addr"]+bss["sh_size"]:
                    assert slot in slots[dest]
                    results.add(dest)
    addr, = results
    return addr


def cluster(t, local, locations):
    origin, = [p for p, d in locations.items() if update.matches(d, (b"alloy-trie/src/nodes/branch.rs", 160, 77))]
    pairs = []
    for p, ref in t.rel.items():
        if ref != local["nibbles"][0]:
            continue
        start = p-56
        if t.rel.get(start) in local["drop"] and t.rel.get(start+24) in local["debug"]:
            pairs.append(start)
    first, second = sorted(pairs)
    assert first < second < origin
    spans = {
        "leaf": [(first, local["drop"][0], local["debug"][0]), (first+32, 0, local["nibbles"][0])],
        "extension": [(second, local["drop"][1], local["debug"][1]), (second+32, 0, local["nibbles"][0])],
        "fmtvec": [(second-32, 0, local["debugref"][0])],
        "branch": [(origin+24, 0, local["debugword"][0]), (origin+56, local["dropvec"][1], local["fmtvec"][0]),
                   (origin+88, 0, local["triemask"][0])],
    }
    for entries in spans.values():
        for p, drop, debug in entries:
            assert [t.rel.get(p+i, 0) for i in range(0,32,8)] == [drop, 0, 0, debug]
    return spans


def literal(t, role, value):
    def one(q):
        u, = infer.aligned(t, q, 1)
        return u
    names = b"keyvalueLeafNodeRef"
    branch = b"keyNibbles(0x)\nNibbles(0x\xd3 \x00\x00i\x01\x00\x01)\x00Bytesstackstate_maskfirst_child_indexBranchNodeRef"
    braces = b" { .. }, .. }..\n})]"
    other = None
    if role == "leaf" and value in (b"key", b"value", b"LeafNodeRef"):
        addr = one(names) + names.index(value)
        if value == b"key":
            other = one(branch)
    elif value in (b"key", b"Bytes", b"stack", b"state_mask", b"first_child_index", b"BranchNodeRef"):
        addr = one(branch) + branch.index(value)
        if value == b"key":
            other = one(names)
    elif value in (b"node", b"Hash"):
        lo, hi = one(b"ExtensionNodeRef"), one(names)
        pool = [p for p in infer.aligned(t, value, 4) if lo < p < hi]
        assert len(pool) == (4 if value == b"node" else 2)
        addr = one(b"safenodepeer")+4 if value == b"node" else one(b"Hashcode.lz4")
        other = next(p for p in pool if p != addr)
        assert addr in pool
    elif value in (b"}", b"]"):
        addr = one(braces)+braces.rindex(value)
    elif value == b" }":
        before = b"assertion failed: noborrow"
        addr = one(before+value+b"assertion failed: digits < 4")+len(before)
    elif value == b"[":
        addr = one(b".{[attempt to add with overflow")+2
    elif len(value) == 16:
        pool = list(infer.aligned(t, value, 16))
        addr = pool[0]
        if len(pool) > 1:
            other = pool[1]
    else:
        addr = one(value)
    assert t.read(t.ro, addr, len(value)) == value
    return addr, "literal", other


def detail(t, role, elf, sym, rank, spans, locations):
    i = sym["st_shndx"]
    sec = elf.get_section(i)
    if sec.name.startswith(".rodata"):
        value = update.payload(elf, (sym, 0), 16) if sym.name.startswith(".LCPI") else update.definition(elf, sym)
        assert value
        return literal(t, role, value)
    assert sec.name.startswith(".data.rel.ro")
    value = update.definition(elf, sym)
    if len(value) == 24:
        src = update.location(elf, i)
        possible = sorted(p for p, d in locations.items() if update.matches(d, src))
        assert len(possible) == (6 if role == "hexlong" else 1)
        return possible[rank], "source location", possible[(rank+1)%6] if len(possible)==6 else None
    assert len(value) == 32
    addr, = [p for p, _, _ in spans[role] if t.read(t.dr, p, len(value)) == value]
    targets = update.relocations(elf, i)
    assert set(targets) == {j for j in range(0,32,8) if addr+j in t.rel}
    other = None
    if role in ("leaf", "extension"):
        alt = "leaf" if role == "extension" else "extension"
        other, = [p for p, _, _ in spans[alt] if t.read(t.dr, p, len(value)) == value]
    return addr, "debug table", other


def resolve(t, folder):
    units, public, private = compiler(folder)
    local = anchors(t)
    hits = select(t, units, local)
    locations = update.descriptors(t)
    spans = cluster(t, local, locations)
    bases, slots, imports, resume = infer.bindings(t)
    known = {k:bases[k] for k in ("handle_error", "panic_in_cleanup")}
    for k in ("_rjem_sdallocx", "_rjem_malloc"):
        known[k] = bases[k.replace("_rjem_", "_rjem_je_")]
    for k in ("16get_removed_mask", "15track_nontarget", "map..BTreeMap", "11DebugStruct5field",
              "3fmt5write", "unwrap_failed", "9DebugList5entry", "9Formatter3pad",
              "5Debug3fmt", "21detect_and_initialize"):
        known[k], = local[k]
    known["panic_const_add_overflow"], = update.anchors(t)["panic_const_add_overflow"]
    known["5cache5CACHE"] = cache(t, local, slots)
    (elf, masks), = [(e, sym) for k, (e, sym) in public.items() if "SLICE_MASKS" in k and sym["st_size"] == 2080]
    known["SLICE_MASKS"], = infer.aligned(t, update.definition(elf, masks), 1)
    # SSSE3 ABI variants have many equivalent non-field matches. These
    # rank hypotheses use the observed layout and have independent controls.
    ranks = {"hex":[0, 2, 4, 7, 8, 9, 10, 11], "hexlong":[3, 4, 6, 7, 8, 10]}
    notes = dict(spans=spans, sites=hits, simd_ranks=ranks, cache=known["5cache5CACHE"])
    plan, sources = [], []
    for role, (m, code) in units.items():
        for rank, u in enumerate(hits[role]):
            row = dict(role=f"trie_{role}_{u:x}", start=u, size=len(code), symbol=m["symbol"],
                       input_sha256=vt.digest(code), fields=[])
            for original in m["relocations"]:
                f = dict(original)
                token, alternate = f["symbol"], None
                if token == "_Unwind_Resume":
                    addr, basis = resume, "PLT"
                elif token.startswith(("anon.", ".LCPI")):
                    elf, sym = private[(m["object"], token)] if token.startswith(".L") else public[token]
                    addr, basis, alternate = detail(t, role, elf, sym, rank, spans, locations)
                elif "encode_ssse3" in token:
                    i = ranks[role][rank]
                    options = local["ssse3"]
                    addr, basis = options[i], "SSSE3"
                    nearest = helpers.nearest(u, options)
                    alternate = nearest if nearest != addr else options[(i+1)%len(options)]
                elif "Vec$LT$alloc..string..String" in token and "drop_in_place" in token:
                    options = local["dropvec"]
                    addr, basis = helpers.nearest(u, options), "Vec drop"
                    alternate, = set(options)-{addr}
                elif token == units["tuple"][0]["symbol"]:
                    addr, basis = helpers.nearest(u, hits["tuple"]), "tuple"
                    alternate, = set(hits["tuple"])-{addr}
                elif any(token == units[k][0]["symbol"] for k in ("displayref", "display", "fromiter", "hexlong", "hex")):
                    basis, = [k for k in ("displayref", "display", "fromiter", "hexlong", "hex")
                              if token == units[k][0]["symbol"]]
                    addr = helpers.nearest(u, hits[basis])
                    if basis != "fromiter":
                        other = {"display":"displayref", "displayref":"display", "hex":"hexlong", "hexlong":"hex"}
                        alternate = helpers.nearest(u, hits[other[basis]])
                else:
                    keys = [k for k in known if k in token]
                    assert len(keys) == 1, (role, token, keys)
                    basis, = keys
                    addr = known[basis]
                if f["kind"] == 9:
                    f["got_value"] = addr
                    addr, = slots[addr]
                    assert alternate is None
                if alternate is not None:
                    assert addr != alternate
                    f["other_address"] = alternate
                f.update(address=addr, basis=basis)
                row["fields"].append(f)
            plan.append(row)
            sources.append(code)
    plan, sources = zip(*sorted(zip(plan, sources), key=lambda row: row[0]["start"]))
    return list(plan), list(sources), notes


def verify(folder, out):
    t = vt.Image(Path("artifacts/node/115/hl-node"), infer.TARGET)
    plan, sources, notes = resolve(t, folder)
    out.mkdir(parents=True, exist_ok=False)
    actual, wrong = link(out / "placed", plan, sources)
    cycle = deepcopy(plan)
    alternatives = set()
    for row in cycle:
        for f in row["fields"]:
            if "other_address" in f:
                f["address"] = f["other_address"]
                if "other_value" in f:
                    f["got_value"] = f["other_value"]
                alternatives.add((row["start"], f["offset"]))
    shifted, _ = link(out / "pool", cycle, sources)
    total = raw = 0
    kinds = Counter()
    for row, source, code, bad, other in zip(plan, sources, actual, wrong, shifted, strict=True):
        u = row["start"]
        native = t.body(u)
        before = vt.compare(source, native, vt.bare(row["fields"]))
        after = vt.compare(code, native, [])
        print(row["role"], before["raw_equal_bytes"], "->", after["raw_equal_bytes"], "/", len(code),
              "fields", len(row["fields"]), "remaining", after["raw_difference_offsets"])
        assert before["relocation_qualified"] and not before["raw_equal"]
        assert after["raw_equal"] and not after["relocation_bytes"]
        assert all(t.read(t.text, u+delta, len(code)) != code for delta in (-1,1))
        changed = bytearray(code)
        for i in range(len(code)):
            changed[i] ^= 1
            assert changed != native
            changed[i] ^= 1
        for field in row["fields"]:
            p = field["offset"]
            assert bad[p:p+4] != native[p:p+4]
            assert (other[p:p+4] != native[p:p+4]) == ((u, p) in alternatives)
            kinds[field["kind"]] += 1
        row.update(offset=total, output_sha256=vt.digest(code), before=before, after=after,
                   displaced=vt.compare(bad, native, []), rotated=vt.compare(other, native, []))
        total += len(code)
        raw += before["raw_equal_bytes"]
    assert (len(plan), total, sum(kinds.values())) == (32, 8847, 259)
    print("Original", raw, "linked", total, "/", total, "no exclusions")
    print("RELA types", sorted(kinds.items()), "same candidates under 00 and ff")
    print("Rejected", total, "byte flips,", len(plan)*2, "shifted starts,", sum(kinds.values()),
          "displaced fields,", len(alternatives), "alternative destinations")
    report = dict(target_sha256=infer.TARGET, pools=notes, functions=plan,
                  byte_flips=total, shifted_starts=len(plan)*2, displaced_fields=sum(kinds.values()),
                  rotated_fields=len(alternatives))
    (out/"raw-symbols.json").write_bytes(json.dumps(report, indent=2, sort_keys=True).encode()+b"\n")
    # Symbol presentation only. No code or relocation is changed.
    for row in plan:
        for item in [row, *row["fields"]]:
            item["symbol"] = re.sub(r"\.llvm\.[0-9]+$", "", item["symbol"])
    return {"input.bin": b"".join(sources), "linked.bin": b"".join(actual),
            "links.json": json.dumps(report, separators=(",", ":"), sort_keys=True).encode() + b"\n"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("objects", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    for name, data in verify(args.objects, args.output).items():
        if args.write:
            (HERE / name).write_bytes(data)
        assert (HERE / name).read_bytes() == data, name
        print(vt.digest(data), name)

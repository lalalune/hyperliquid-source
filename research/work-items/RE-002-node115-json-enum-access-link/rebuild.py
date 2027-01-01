"""Rebuild remaining Serde JSON enum-reader placements for Linux x86-64 node #115."""
import argparse
from bisect import bisect_left
from collections import Counter, defaultdict
import itertools
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

import capstone


HERE = Path(__file__).resolve().parent
P = runpy.run_path(str(HERE.parent / "RE-002-node115-clap-alloc-roles-link/rebuild.py"))
TARGET, digest, require, relocations, link = [P[k] for k in
    ("TARGET", "digest", "require", "relocations", "apply")]
WAVES = {
    2:("7a0efff04c553f192a9ac8e2c58c31e35b9cf0eff7f87cdf3638d750acd83e57",{
        "w2_e0":"2d049b9cfabe39818f311116dc4587bf88fa9a7b722818ca6b1ea7a5a2bd0995",
        "w2_e1":"c34d46983dca7e8f544b40710a2b7525461d5e9e88dac2e239a02147248e1b69",
        "w2_e2":"2d0f0ac7f70a3b291bb9ed64135ecf89f7fccd2bddec65ad5ac3852e0186108c"}),
    3:("b11adc07af6842da50ca09920ef76ffce17abfab73ffe577a035432163dd20ee",{
        "harness_aliases":"64cf61e8cba9a952a00dcf2a9e47b22a44786cfcc24c354ccf57036b99d9d16a",
        "harness_main":"d79187e526d54f68a34900d1cdf0f8cf0e990c70bf8497cd9dbb389c4457c6ed",
        "harness_w2_e0":"2d049b9cfabe39818f311116dc4587bf88fa9a7b722818ca6b1ea7a5a2bd0995"})}
OBS = "RE-002-node115-serde-enum-reader-placements"
EARLY = "RE-002-node115-serde-json-variant-link"


def folder(base, wave):
    return base / f"RE-002-node115-serde-monomorph-wave{wave}-census"


def build(base, out, waves):
    for wave, (_, projects) in waves.items():
        for project in projects:
            manifest = folder(base, wave) / project / "Cargo.toml"
            subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "-j1", "--release",
                            "--manifest-path", manifest, "--target", "x86_64-unknown-linux-gnu",
                            "--target-dir", out], check=True, env=dict(os.environ, RUSTFLAGS="-C save-temps"))
    return out / "x86_64-unknown-linux-gnu/release/deps"


def generate(base, directory, image, waves):
    require(digest(image) == TARGET, "node #115")
    prior = runpy.run_path(str(base / "RE-001-node115-l1map-pairs/rebuild.py"))
    Object = prior["NAME"]["Object"]
    frames = {r["start"]: r for r in prior["PREV"]["fde_extents"](image)[1] if r["section"] == ".text"}
    links = prior["PREV"]["relative_relocations"](image)
    sys.path.insert(0, str(base.parents[1] / "tools"))
    from elf_index import sections
    parts = {s["name"]: s for s in sections(image)}
    ro, data, text = [parts[x] for x in (".rodata", ".data.rel.ro", ".text")]
    census = {}
    inputs = {}

    def archive(path, expected):
        blob = path.read_bytes()
        require(digest(blob) == expected, "prior evidence "+path.name)
        inputs[str(path.relative_to(base))] = expected
        return blob

    for wave, (sha, projects) in waves.items():
        parent = folder(base, wave)
        for subdir, lock in projects.items():
            archive(parent / subdir / "Cargo.lock", lock)
        rows = json.loads(archive(parent / "census.json", sha))["records"]
        for row in rows:
            if row["crate"] == "serde_json":
                v = row["start"]
                require(v not in census and frames[v]["end"] == row["end"], "reader frame")
                census[v] = row
    audit = json.loads(archive(base / OBS / "comparison.json",
        "25a3db406c09aab1bfe7731bb990569e3156badafadb5d0c9ea7f52f70f2aab4"))
    records = {w["start"]: w for w in audit["records"] if w["group"] == "partial"}
    require(audit["target_sha256"] == TARGET and len(records) == 162 and len(census) == 231, "cohorts")
    old = {}
    for name in ("partial-comparison.json", "partial-code.bin"):
        old[name] = archive(base / EARLY / name, audit["inputs"]["research/work-items/"+EARLY+"/"+name])
    previous = json.loads(old["partial-comparison.json"])
    require(previous["target_sha256"] == TARGET, "partial archive target")

    # The large Wave 3 object uses e_shnum == 0 and SHN_XINDEX.
    class ExtendedObject(Object):
        def __init__(self, raw):
            self.raw = raw
            require(raw[:6] == b"\x7fELF\x02\x01" and raw[16:20] == b"\x01\x00\x3e\x00" and
                    struct.unpack_from("<HH", raw, 58) == (64, 0), "extended x86-64 ET_REL")
            offset, = struct.unpack_from("<Q", raw, 40)
            size, = struct.unpack_from("<Q", raw, offset+32)
            headers = list(struct.iter_unpack("<IIQQQQIIQQ", raw[offset:offset+64*size]))
            idx, = struct.unpack_from("<H", raw, 62)
            if idx == 65535:
                idx = headers[0][6]
            require(len(headers) == size and headers[idx][1] == 3, "section headers")
            start, length = headers[idx][4:6]
            names = raw[start:start+length]
            self.secs = [dict(name=names[n:names.index(0, n)].decode(), offset=o, size=z)
                         for n, _, _, _, o, z, *_ in headers]
            self.by_name = {s["name"]: i for i, s in enumerate(self.secs)}
            tab = self.by_name[".symtab"]
            strings = self.section(headers[tab][6])
            ext, = [i for i, h in enumerate(headers) if h[1] == 18 and h[6] == tab]
            indices = self.section(ext)
            self.syms = []
            for i, (n, info, _, sid, v, z) in enumerate(struct.iter_unpack("<IBBHQQ", self.section(tab))):
                if sid == 65535:
                    sid, = struct.unpack_from("<I", indices, i*4)
                    require(sid < size, "extended symbol section")
                self.syms.append((strings[n:strings.index(0, n)].decode(), info & 15, sid, v, z))
            require(len(self.syms)*4 == len(indices), "extended section index count")

    sources = {census[v]["source_body_sha256"] for v in records}
    objects, definitions, aliases = {}, defaultdict(dict), defaultdict(list)
    names, hashes = {}, {}
    for stem in sorted({c["bin_name"] for c in census.values()}):
        for file in sorted(directory.glob(stem+"-*.rcgu.o")):
            if not file.name.split(".")[1].startswith((stem, "serde_json-", "serde_core-")):
                continue
            blob = file.read_bytes()
            if blob[:4] != b"\x7fELF":
                continue
            hashes[file.name] = digest(blob)
            obj = (Object if blob[60:62] != bytes(2) else ExtendedObject)(blob)
            names[obj] = (stem, file.name)
            objects[file.name] = obj
            for s in obj.syms:
                if not s[2] or not s[0]:
                    continue
                definitions[stem][s[0]] = obj, s
                if (s[1] == 2 and not s[3] and s[4] and "serde_json..de.." in s[0]
                        and s[0].split("17h")[0].endswith(("$GT$12variant_seed", "$GT$12unit_variant"))):
                    key = digest(obj.symbol_bytes(s))
                    if key in sources:
                        aliases[key].append((obj, s))
    require(set(aliases) == sources, "compiler alias coverage")

    def resolve(obj, sym):
        return (obj, sym) if sym[2] else definitions[names[obj][0]][sym[0]]

    def value(obj, sym):
        o, s = resolve(obj, sym)
        data = o.section(s[2])
        require(s[3]+s[4] <= len(data) and (s[4] or s[3] == 0), "literal extent")
        return o.symbol_bytes(s) if s[4] else data

    def outside(part, addr, length):
        return part["address"] <= addr and addr+length <= part["address"]+part["size"]

    def at(v, length):
        if outside(text, v, length):
            part = text
            require(v in frames and v not in census and frames[v]["end"] == v+length, "external witness")
        else:
            require(outside(ro, v, length) or outside(data, v, length), "read-only data")
            part = ro if outside(ro, v, length) else data
        off = v + part["offset"] - part["address"]
        return image[off:off+length]

    def body(v):
        return at(v, frames[v]["end"]-v)

    def unwind(start, obj, func):
        report = prior["profile"](image, frames[start], obj, func, links)
        fde = bytearray.fromhex(report["source_fde"])
        cie = bytearray.fromhex(report["source_cie"])
        f, c = (int(report[x], 16) for x in ("fde_va", "cie_va"))
        struct.pack_into("<Ii", fde, 4, f+4-c, start-f-8)
        if report["lsda"]:
            slot, = [q for q, target in links.items() if target == 0x5cad7b0]
            require(slot == report["personality_slot"], "unique personality slot")
            struct.pack_into("<i", cie, 19, slot-c-19)
            struct.pack_into("<i", fde, 17, int(report["lsda"], 16)-f-17)
        require(cie.hex() == report["target_cie"] and fde.hex() == report["target_fde"], "linked unwind")
        return report

    # Classify external helpers by complete FDE length and all bytes outside
    # their own typed reference sites. No helper receives byte-match credit.
    unit, = [o for f, o in objects.items() if f.startswith("hl_mono_w2_e0-") and f.endswith("cgu.5.rcgu.o")]
    templates, fixed = {}, {}
    for role, sid, tag in (("unknown", 11, "15unknown_variant"), ("fix", 13, "12fix_position")):
        sym, = [s for s in unit.syms if s[1] == 2 and s[2] == sid and tag in s[0]]
        raw = unit.symbol_bytes(sym)
        fields = relocations(unit, sym)
        candidates = []
        for v, fde in frames.items():
            if v in census or fde["end"]-v != len(raw):
                continue
            probe = bytearray(body(v))
            for j, kind, a, name in fields:
                require(kind in (2, 4, 9) and raw[j:j+4] == bytes(4), "helper field")
                probe[j:j+4] = bytes(4)
            if probe == raw:
                candidates.append(v)
        templates[role] = dict(object=names[unit][1], section=sid, symbol=sym[0],
                               fields=fields, sha256=digest(raw), length=len(raw), candidates=sorted(candidates))
        fixed[role] = set(candidates)

    # Dynamic pointer/length pairs and formatter vtables are outside the
    # measured code. A string table need not have a unique placement.
    slices = defaultdict(list)
    literals, formatters = {}, {}
    head = struct.pack("<3Q", 0, 0, 1)
    for slot, ptr in sorted(links.items()):
        if outside(data, slot, 16) and outside(ro, ptr, 1):
            n, = struct.unpack("<Q", at(slot+8, 8))
            if 0 < n <= 256 and outside(ro, ptr, n):
                val = at(ptr, n)
                slices[val].append(slot)
                literals[slot] = val
        if (ptr in frames and ptr not in census and frames[ptr]["end"]-ptr == 25
                and outside(data, slot-24, 32) and at(slot-24, 24) == head):
            code = body(ptr)
            off, n = struct.unpack_from("<i", code, 14)[0], struct.unpack_from("<I", code, 19)[0]
            literal = ptr+18+off
            if n and n <= 256 and outside(ro, literal, n):
                val = at(literal, n)
                if val in (b"variant identifier", b"unit") or val.startswith(b"unit struct "):
                    formatters[slot-24] = dict(fmt=ptr, literal=literal, value=val.decode(), sha256=digest(code))

    # A candidate out-of-line visit_str calls a matching unknown_variant
    # helper and takes the address of an ordered array of variant names.
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    visitors = {}
    for v, fde in frames.items():
        if v in census:
            continue
        raw = body(v)
        hits = []
        for op in (b"\xe8", b"\xe9"):
            j = raw.find(op)
            while 0 <= j <= len(raw)-5:
                q = v+j+5+struct.unpack_from("<i", raw, j+1)[0]
                if q in fixed["unknown"]:
                    hits.append(v+j)
                j = raw.find(op, j+1)
        if not hits:
            continue
        calls, arrays = [], []
        for insn in md.disasm(raw, v):
            if insn.address in hits and insn.mnemonic in ("call", "jmp") and insn.operands[0].type == 2:
                dest = insn.operands[0].imm
                if dest in fixed["unknown"]:
                    calls.append((insn.address, dest))
            if insn.mnemonic == "lea" and insn.operands[1].mem.base == capstone.x86.X86_REG_RIP:
                addr = insn.address + insn.size + insn.disp
                if addr in literals and addr+16 in literals:
                    arrays.append((insn.address, addr, digest(literals[addr]), digest(literals[addr+16])))
        if calls and arrays:
            visitors[v] = dict(end=fde["end"], calls=calls, arrays=arrays, sha256=digest(raw))

    # Source slices and their ordered labels are bound together. Keep the
    # aliases from all matching post-LTO caller sections, including variants
    # with different names but identical instructions and operand geometry.
    pools = {}
    table_sources = {}
    candidate_groups = {}
    groups = defaultdict(list)
    for v, row in records.items():
        groups[census[v]["source_body_sha256"]].append(v)
    for key, starts in sorted(groups.items()):
        offsets = sorted({x["offset"] for v in starts for x in records[v]["relocations"]})
        classes = defaultdict(list)
        for obj, sym in aliases[key]:
            rels, types = obj.rels(sym[2]), {}
            require([dict(offset=j, kind=k, addend=a, width=4) for j, k, a, ref in rels] ==
                    census[starts[0]]["relocations"], "compiler alias geometry")
            for j, kind, a, ref in rels:
                if j not in offsets:
                    continue
                owner, x = resolve(obj, ref)
                rs = owner.rels(x[2])
                if kind == 4:
                    name = x[0].split("17h")[0]
                    if name.endswith("12fix_position"):
                        types[j] = ("fix",)
                    else:
                        require(name.endswith("Visitor$GT$9visit_str") and any(
                            k == 4 and "15unknown_variant" in r[0] for _, k, _, r in rs), "visit_str helper")
                        types[j] = ("visit",)
                    continue
                require(kind == 2, "local constant")
                blob = value(owner, x)
                if not rs:
                    types[j] = ("literal", blob.hex())
                elif len(rs) == 1 and rs[0][:3] == (24, 1, 0):
                    require(blob == head+bytes(8), "ZST Expected table")
                    fmt, s = resolve(owner, rs[0][3])
                    body_bytes = fmt.symbol_bytes(s)
                    loc, = [r for p, k, a, r in fmt.rels(s[2]) if (p, k, a) == (14, 2, -4)]
                    label = value(fmt, loc).decode()
                    require(len(body_bytes) == 25 and label in ("unit", "variant identifier"), "Expected format")
                    table_sources[label] = body_bytes
                    types[j] = ("expected", label)
                else:
                    require(len(rs)*16 == len(blob), "ordered array")
                    values = []
                    for i, (p, k, a, r) in enumerate(rs):
                        item = value(owner, r)
                        require((p, k, a) == (16*i, 1, 0) and
                                struct.unpack_from("<QQ", blob, p) == (0, len(item)), "slice entry")
                        values.append(item.hex())
                    types[j] = ("array", *values)
            classes[tuple(sorted(types.items()))].append((names[obj][1], sym[2], sym[0]))
        candidate_groups[key] = [(list(desc), entries) for desc, entries in sorted(classes.items())]

    fixed["visit"] = set(visitors)
    for label, raw in table_sources.items():
        fixed[label] = set()
        for p, witness in formatters.items():
            literal = witness["value"]
            if not (literal == label or label == "unit" and literal.startswith("unit struct ")):
                continue
            code = body(witness["fmt"])
            if code[:14] == raw[:14] and code[18] == raw[18] and code[23:] == raw[23:]:
                fixed[label].add(p)
    for name, group in fixed.items():
        require(group, "empty candidate pool "+name)
        pools[name] = sorted(group)

    def candidates(key, needed):
        arrays = set()
        axes = defaultdict(list)
        expected_types = {}
        for desc, _ in candidate_groups[key]:
            labels = {j: kind for j, kind in desc if j in needed}
            require(set(labels) == needed, "all unresolved references")
            for j, role in labels.items():
                label = role[1] if role[0] == "expected" else role[0]
                if label in ("literal", "array"):
                    label = "constants"
                require(expected_types.setdefault(j, label) == label, "alias reference role")
            local = [(j, tag) for j, tag in labels.items() if expected_types[j] == "constants"]
            if not local:
                continue
            tables = [tag[1:] for j, tag in local if tag[0] == "array"]
            if tables:
                strings, = tables
                for start in slices[bytes.fromhex(strings[0])]:
                    if any(literals.get(start+16*i) != bytes.fromhex(w) for i, w in enumerate(strings)):
                        continue
                    row = []
                    for j, tag in local:
                        if tag[0] == "array":
                            row.append(start)
                        else:
                            require(strings.count(tag[1]) == 1, "literal index")
                            row.append(links[start+16*strings.index(tag[1])])
                    arrays.add(tuple(row))
            else:
                (_, tag), = local
                lookup = bytes.fromhex(tag[1])
                require(len(lookup) > 4, "lookup length")
                data = at(ro["address"], ro["size"])
                start = data.find(lookup)
                while start >= 0:
                    arrays.add((ro["address"]+start,))
                    start = data.find(lookup, start+1)
        for j, label in sorted(expected_types.items()):
            axes[label].append(j)
        if arrays:
            pools["constants/"+key] = sorted(arrays)
            axes["constants/"+key] = axes.pop("constants")
        return dict(axes)

    # Finish generation for every row before scoring any measured operands.
    trials = {}
    for v, row in sorted(records.items()):
        c = census[v]
        key = c["source_body_sha256"]
        (obj, sym), = [(o, s) for o, s in aliases[key] if names[o][1] == c["cgu"] and s[0] == c["symbol"]]
        fields = relocations(obj, sym)
        raw = obj.symbol_bytes(sym)
        require(sym[3] == 0 and len(raw) == len(obj.section(sym[2])) == row["end"]-v and
                [dict(offset=j, kind=k, addend=a, width=4) for j, k, a, name in fields] == c["relocations"],
                "complete original compiler window")
        offsets = {j: i for i, (j, k, a, n) in enumerate(fields)}
        occupied = [p for j, k, a, name in fields for p in range(j, j+4)]
        require(len(occupied) == len(set(occupied)) and min(occupied) >= 0 and max(occupied) < len(raw),
                "disjoint operand intervals")
        earlier = previous["records"][row["index"]]
        require(row["id"] == earlier["id"] and c["target_body_sha256"] == earlier["target_body_sha256"]
                and earlier["unlinked_sha256"] == key, "prior identity")
        unresolved = {r["offset"] for r in row["relocations"]}
        require([x for x in c["relocations"] if x["offset"] in unresolved] == row["relocations"] and
                sorted(unresolved) == sorted(j for j, reason in earlier["unresolved"]), "prior operand roles")
        choices = candidates(key, unresolved)
        require(all(k in pools and pools[k] for k in choices), "no candidates "+hex(v))
        trials[v] = (obj, sym, fields, raw, offsets, choices)

    def compatible(desc, placed):
        for j, role in desc:
            q = placed[j]
            if role[0] == "array":
                if any(literals.get(q+16*i) != bytes.fromhex(x) for i, x in enumerate(role[1:])):
                    return False
            if role[0] == "literal":
                expected = bytes.fromhex(role[1])
                if at(q, len(expected)) != expected:
                    return False
        return True

    def histogram(vectors, fixed_count):
        hist = Counter({fixed_count: 1})
        for scores in vectors:
            step = Counter()
            for prior_score, n in hist.items():
                for score, count in Counter(scores).items():
                    step[prior_score+score] += n*count
            hist = step
        return hist

    def unique(vectors, fixed_count):
        hist = histogram(vectors, fixed_count)
        require(hist[0] == 1, "nonunique selection")
        return [values.index(0) for values in vectors], hist

    def compare(a, b):
        return sum(x != y for x, y in zip(a, b, strict=True))

    output, raw_archive, linked, references = [], bytearray(), bytearray(), []
    totals = Counter()
    plans = {}
    for v, (obj, sym, fields, raw, offsets, axes) in trials.items():
        row, c = records[v], census[v]
        key = c["source_body_sha256"]
        partial = previous["records"][row["index"]]
        old_fields = {r["offset"]: r for r in partial["fields"]}
        todo = {p for js in axes.values() for p in js}
        require(not todo.intersection(old_fields) and todo.union(old_fields) == set(offsets), "field partition")
        slots = []
        for j, kind, add, name in fields:
            if j in todo:
                slots.append(v+j-add)   # the still unresolved i32 stays zero
            else:
                previous_field = old_fields[j]
                require((previous_field["kind"], previous_field["addend"]) == (kind, add), "retained geometry")
                slots.append(previous_field["destination"])
        earlier = link(v, raw, fields, slots)
        i = row["source_offset"]
        require(digest(earlier) == row["source_body_sha256"] == partial["partial_sha256"] and
                earlier == old["partial-code.bin"][i:i+len(raw)], "unchanged prior field values")
        target = prior["read_va"](image, v, len(raw))
        require(digest(target) == c["target_body_sha256"] and
                [i for i in range(len(raw)) if earlier[i] != target[i]] == row["differences"], "prior differences")
        dynamic = {p for j in todo for p in range(j, j+4)}
        fixed_count = sum(x != y for i, (x, y) in enumerate(zip(earlier, target)) if i not in dynamic)

        def bind(values, axis, option):
            choice = pools[axis][option]
            for j, q in zip(axes[axis], choice if isinstance(choice, tuple) else (choice,), strict=True):
                values[offsets[j]] = q

        def bindings(combo):
            ret = slots.copy()
            for axis, option in zip(axes, combo, strict=True):
                bind(ret, axis, option)
            return ret

        # Every score outside the varying fields is constant. Fields in
        # different axes are disjoint, including repeated source symbols.
        vectors = []
        for axis, js in axes.items():
            scores = []
            for n in range(len(pools[axis])):
                alt = slots.copy()
                bind(alt, axis, n)
                code = link(v, raw, fields, alt)
                scores.append(sum(compare(code[j:j+4], target[j:j+4]) for j in js))
            vectors.append(scores)
        selected, hist = unique(vectors, fixed_count)
        require(hist == Counter(fixed_count+sum(x) for x in itertools.product(*vectors)), "score product")
        sample = [[idx, (idx+1) % len(vs)] for idx, vs in zip(selected, vectors, strict=True)]
        short = [[vs[idx] for idx in opts] for opts, vs in zip(sample, vectors, strict=True)]
        first = next(i for i in range(len(raw)) if i not in dynamic)
        changed = bytearray(target)
        changed[first] ^= 1
        controls = {}
        for case in ("one", "none", "repeat"):
            wanted = changed if case == "none" else target
            indices = [axis.copy() for axis in sample]
            costs = [axis.copy() for axis in short]
            if case == "repeat":
                indices[0].append(selected[0])
                costs[0].append(0)
            brute = Counter(compare(link(v, raw, fields, bindings(combo)), wanted)
                            for combo in itertools.product(*indices))
            fixed_diff = fixed_count + (case == "none")
            require(brute == histogram(costs, fixed_diff) and
                    brute[0] == {"one": 1, "none": 0, "repeat": 2}[case], "Cartesian control")
            if case != "one":
                try:
                    unique(costs, fixed_diff)
                except ValueError as error:
                    require(str(error) == "nonunique selection", "selection error")
                else:
                    raise ValueError("accepted invalid control")
            controls[case] = dict(sorted(brute.items()))
        chosen = bindings(selected)
        code = link(v, raw, fields, chosen)
        require(code == target, "complete linked reader")
        placed = dict(zip(offsets, chosen, strict=True))
        possible = [entries for desc, entries in candidate_groups[key] if compatible(desc, placed)]
        require(possible, "no compatible compiler alias")
        compatible_names = [entry for entries in possible for entry in entries]
        cgu, section, source_name = compatible_names[0]
        source = objects[cgu]
        func, = [s for s in source.syms if s[2] == section and s[0] == source_name]
        fields = relocations(source, func)
        require(source.symbol_bytes(func) == raw and link(v, raw, fields, chosen) == code,
                "matched compiler representative")
        table = []
        negative = []
        for i, (j, k, a, name) in enumerate(fields):
            alt = chosen.copy()
            alt[i] += 8
            negative.append(compare(link(v, raw, fields, alt), target))
            method = "prior" if j in old_fields else next(label for label in axes if j in axes[label])
            table.append(dict(method=method, index=len(references)))
            references.append(dict(kind=k, name=name, address=chosen[i], sites=[(v, j)]))
        require(all(negative), "shifted operands")
        for i in range(len(raw)):
            modified = bytearray(raw)
            modified[i] ^= 1
            try:
                result = link(v, modified, fields, chosen)
            except ValueError as error:
                require(str(error) == "nonzero relocation", "unrelated compile error")
            else:
                require(compare(result, target) == 1, "source-byte control")
        require(all(prior["read_va"](image, v+off, len(raw)) != code for off in (-1, 1)), "shifted interval")
        plans[v] = dict(axes=axes, axis_order=list(axes), differing_bytes=vectors, selected=selected,
                        constant_differences=fixed_count, combinations=dict(sorted(hist.items())),
                        controls=controls, compatible=compatible_names, original_symbol=sym[0],
                        prior_index=row["index"], prior_sha256=digest(earlier), prior_fields=sorted(old_fields),
                        trial_fields=sorted(todo))
        totals.update(dict(references=len(fields), retained=len(old_fields), trial=len(todo),
                           combinations=sum(hist.values()), wrong_binding_mismatches=sum(negative),
                           previous_raw_equal_bytes=len(raw)-compare(earlier, target),
                           compiler_raw_equal_bytes=len(raw)-compare(raw, target)))
        output.append(dict(id=row["id"], start=v, end=row["end"], length=len(raw), new=False,
                           dependency="vendored-crates", offset=len(linked), source_offset=len(raw_archive),
                           source_symbol=source_name, section=section, cgu=cgu,
                           source_sha256=key, sha256=digest(code), fields=fields, bindings=chosen,
                           before_raw_equal_bytes=len(raw)-compare(raw, target),
                           previous_raw_equal_bytes=len(raw)-compare(earlier, target), references=table,
                           wrong_per_reference=negative, wrong_binding_mismatches=sum(negative),
                           source_corruptions=len(raw), unwind=unwind(v, source, func),
                           start_evidence=dict(method="Original Wave 2/3 ID and exact FDE", fde_end=row["end"])))
        raw_archive.extend(raw)
        linked.extend(code)
    require(len(output) == 162 and len(linked) == 54337 and totals["trial"] == 290
            and totals["previous_raw_equal_bytes"] == 53221 and totals["compiler_raw_equal_bytes"] == 48647,
            "complete partial cohort")
    proof = dict(templates=templates, visitors=visitors, formatters=formatters, compiler_candidates=candidate_groups,
                 pools=pools, placements=plans, objects=hashes, inputs=inputs, totals=totals)
    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(raw_archive),
                  linked_sha256=digest(linked), bytes=len(linked), locks=waves,
                  raw_equal_before=totals["compiler_raw_equal_bytes"], records=output,
                  reference_groups=references, placement_evidence=proof)
    return {"source-code.bin": raw_archive, "linked-code.bin": linked,
            "linked-comparison.json": (json.dumps(report, separators=(",", ":"), sort_keys=True)+"\n").encode()}


def check_registry(path, report):
    """Reject overlaps or changed identities before and after registration."""
    from byte_progress import load_registry
    reg = load_registry(path.parents[1], path)
    measured = {w["start"]: w for w in report["records"]}
    intervals = sorted((s, r["end"]) for s, r in measured.items())
    require(all(b <= c for (a, b), (c, d) in zip(intervals, intervals[1:])), "packet overlap")
    starts = sorted(measured)
    seen = set()
    for row in reg["windows"]:
        if row["target"] != "node115":
            continue
        i = bisect_left(starts, row["end"])-1
        if i < 0 or intervals[i][1] <= row["start"]:
            continue
        v = starts[i]
        w = measured[v]
        require(v not in seen and row["start"] == v and row["end"] == w["end"] and
                row["id"] == w["id"] and row["dependency"] == w["dependency"] and
                row["target_body_sha256"] == w["sha256"], "registry identity "+row["id"])
        if row["source"]["body_sha256"] == w["sha256"]:
            require(row["relocations"] is None, "registered exact body")
        else:
            plan = report["placement_evidence"]["placements"][str(v)]
            require(row["source"]["body_sha256"] == plan["prior_sha256"] and
                    row["evidence"] == "research/work-items/"+OBS+"/comparison.json", "prior registration")
        seen.add(v)
    require(seen == set(measured), "missing registered reader")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--objects", type=Path)
    mode.add_argument("--build-dir", type=Path)
    parser.add_argument("--evidence-root", type=Path, default=HERE.parent)
    parser.add_argument("--registry", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    base = args.evidence_root.resolve()
    image = (base.parents[1] / "artifacts/node/115/hl-node").read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        directory = args.objects or build(base, (args.build_dir or Path(tmp)).resolve(), WAVES)
        outputs = generate(base, directory.resolve(), image, WAVES)
    report = json.loads(outputs["linked-comparison.json"])
    check_registry((args.registry or base.parent / "byte-windows.json").resolve(), report)
    print("node #115", TARGET)
    print(len(report["records"]), "registered readers,", report["bytes"], "bytes")
    print(json.dumps(report["placement_evidence"]["totals"], sort_keys=True))
    for name, blob in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(blob)
        else:
            require((HERE / name).read_bytes() == blob, "replay "+name)
        print(digest(blob), name)


if __name__ == "__main__":
    main()

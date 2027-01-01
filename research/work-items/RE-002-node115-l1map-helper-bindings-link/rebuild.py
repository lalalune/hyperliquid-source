"""Resolve remaining #115 L1Map helper fields with disjoint queue and tree witnesses."""
import argparse
from collections import defaultdict
import json
import mmap
from pathlib import Path
import runpy
import struct
import tempfile

import capstone as cs

HERE = Path(__file__).resolve().parent
G = runpy.run_path(str(HERE.parent / "RE-002-node115-vecdeque-growth-link" / "rebuild.py"))
A, C, require, digest = [G[k] for k in ("A", "C", "require", "digest")]
PAIRS = "RE-001-node115-l1map-pairs"
PROFILE = "e4b2715ce09aa08f26bbc033ed6caa5fbed1a21ddbca363e4bac2c9043fa59a9"
REVIEWED = {
    0x24ba180, 0x24baa70, 0x24bac90, 0x24badc0, 0x24bb490, 0x24bb940, 0x24bbb80, 0x24bbff0,
    0x24bc350, 0x24bd280, 0x24be360, 0x24be8f0, 0x24bed70, 0x24bf670, 0x26d4f60, 0x26d5810,
    0x26d84c0, 0x26d8fb0, 0x26d9990, 0x26dd2c0, 0x370aa20, 0x370f6f0, 0x3710500, 0x4546250,
    0x4546b50, 0x4548730, 0x454aa20, 0x454b0e0, 0x454b210, 0x454ccc0, 0x51ecab0, 0x51ed100,
    0x51ee500, 0x51f0890, 0x51f3050, 0x57e9490, 0x57e9f40, 0x57ea4b0, 0x57ea710, 0x57ec810,
    0x57ecb90, 0x57ecf00, 0x57ed160, 0x57ed290, 0x57edec0, 0x57ee9e0, 0x57ef520, 0x57efdf0,
}
MEASURED = REVIEWED - {0x24bb490, 0x24bbb80, 0x454aa20, 0x454ccc0, 0x57ee9e0}
# The ordered, intervening FDEs consume one slot each except for the two listed omissions.
BRACKETS = (
    (0x24ba080, 0x24ba3c0), (0x24ba930, 0x24bab70), (0x24bab70, 0x24baef0),
    (0x24bb830, 0x24bba70), (0x24bbed0, 0x24bc120), (0x24bc230, 0x24bc480),
    (0x24bd180, 0x24bd3b0), (0x24be210, 0x24be490), (0x24be7c0, 0x24bea20),
    (0x24beb50, 0x24beea0), (0x24bf570, 0x24bf7a0), (0x4546a20, 0x4546c80),
    (0x4548610, 0x4548860), (0x454afd0, 0x454b340),
)


def load(root, objects, prior):
    report, helpers = [(root / file).read_bytes() for file in ("linked-comparison.json", "helpers.bin")]
    data = json.loads(report)
    rows = {r["start"]: r for r in data["records"]}
    require(data["target_sha256"] == A["TARGET"] and data["helpers_sha256"] == digest(helpers)
            and len(rows) == 134 and REVIEWED <= rows.keys(), "paired helper archive")
    names = {r["symbol"] for r in rows.values()}
    defs = defaultdict(list)
    for path in sorted(objects.glob("probe.probe.*.rcgu.o")):
        obj = prior["NAME"]["Object"](path.read_bytes())
        for s in obj.syms:
            key = s[0].split(".llvm.")[0]
            if s[1] == 2 and s[2] and key in names:
                defs[key].append((obj, s))
    inputs = {}
    for v, r in rows.items():
        at, n = r["source_offset"], r["end"]-v
        b = helpers[at:at+n]
        require(digest(b) == r["source_body_sha256"], "source section hash")
        choices = [(o, s) for o, s in defs[r["symbol"]] if o.symbol_bytes(s) == b == o.section(s[2])
                   and prior["helper_fields"](o, s) == r["relocations"]]
        require(choices, f"missing compiler section {v:x}")
        o, s = choices[0]
        inputs[v] = (o, s, b, [(f["offset"], f["kind"], f["addend"], f["symbol"])
                              for f in r["relocations"]])
    return digest(report), rows, inputs, data["entries"]


def place(v, raw, fields, slots):
    out = bytearray(raw)
    for (p, k, a, name), q in zip(fields, slots, strict=True):
        require(a == -4 and raw[p:p+4] == bytes(4), "compiler rel32 field")
        if q is not None:
            struct.pack_into("<i", out, p, q+a-v-p)
    return bytes(out)


def generate(root, objects, prior, image):
    require(digest(image) == A["TARGET"], "node #115 target")
    doc, rows, inputs, entries = load(root, objects, prior)
    links = prior["PREV"]["relative_relocations"](image)
    frames = {r["start"]: r for r in prior["PREV"]["fde_extents"](image)[1] if r["section"] == ".text"}
    read = lambda v, n: prior["read_va"](image, v, n)
    body = lambda v: read(v, frames[v]["end"]-v)
    anchors = (G["HERE"] / "linked-comparison.json").read_bytes()
    base = json.loads(anchors)
    require(base["target_sha256"] == A["TARGET"], "allocator evidence")
    fixed = base["fixed_bindings"]
    sites, common, locations = {}, defaultdict(set), defaultdict(set)
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True

    def references(v, raw, fields):
        require(v not in REVIEWED, "measured FDE as helper witness")
        b = body(v)
        slots = [v+p-a+struct.unpack_from("<i", b, p)[0] for p, k, a, name in fields]
        require(place(v, raw, fields, slots) == b, f"witness geometry {v:x}")
        sites[v] = dict(length=len(b), sha256=digest(b), source_sha256=digest(raw), references=slots)
        return slots

    for v in sorted(rows.keys() - REVIEWED):
        obj, sym, raw, fields = inputs[v]
        slots = references(v, raw, fields)
        require(sites[v]["sha256"] == rows[v]["target_sha256"], "witness hash")
        for (_, k, _, name), q in zip(fields, slots):
            if k == 2:
                locations[v >> 20, name].add(q)
            elif (k == 9 and "4grow17h" not in name) or name == "_Unwind_Resume":
                common[name].add(q)
    require(all(len(ss) == 1 for ss in [*common.values(), *locations.values()]), "disagreeing witnesses")
    shared = {n: next(iter(ss)) for n, ss in common.items()}
    for name, q in shared.items():
        if name in fixed:
            require(fixed[name] == q, "allocator or unwind reference")
        if name != "_Unwind_Resume":
            require(links[q] in frames, "internal GOT slot")

    def data(v, obj, sym, j, name):
        q, = locations[v >> 20, name]
        ref = obj.rels(sym[2])[j][3]
        native = obj.section(ref[2])
        if obj.rels(ref[2]):
            (pos, k, a, path), = obj.rels(ref[2])
            filename = obj.section(path[2])
            require((pos, k, a) == (0, 1, 0) and len(native) == 24 and
                    read(q+8, 16) == native[8:] and read(links[q], len(filename)) == filename,
                    "Location file and context")
        else:
            require(read(q, len(native)) == native, "literal")
        return q

    def growth_site(v):
        require(v not in REVIEWED, "measured growth witness")
        ins = list(md.disasm(body(v), v))
        require(ins[-1].address+ins[-1].size == frames[v]["end"], "GOT witness decode")
        x, = [x for x in ins if x.address < v+82 and x.mnemonic == "call" and x.bytes[:2] == b"\xff\x15"]
        q = x.address + x.size + x.disp
        require(links[q] in frames, "GOT growth target")
        sites.setdefault(v, dict(length=len(body(v)), sha256=digest(body(v)))).update(
            growth_call=x.address-v, growth_slot=q)
        return q

    owner = {}
    for path in sorted(objects.glob("probe.owner.*.rcgu.o")):
        obj = prior["NAME"]["Object"](path.read_bytes())
        for s in obj.syms:
            if s[1] == 2 and s[2] and "4grow17h" in s[0]:
                name = s[0].split(".llvm.")[0]
                require(name not in owner, "ambiguous grow symbol")
                owner[name] = obj, s
    growth = {}
    for left, right in BRACKETS:
        lo, hi = growth_site(left), growth_site(right)
        occupied = sorted(v for v in frames if left < v < right)
        free = list(range(lo+8, hi, 8))
        if left == 0x24bab70:
            # There is an extra 159-byte grow between the required 164 and 144 byte layouts.
            require([frames[links[q]]["end"]-links[q] for q in free] == [164, 159, 144],
                    "interleaved growth shape")
            require([owner[inputs[v][3][0][3]][1][4] for v in occupied] == [164, 144],
                    "intervening source layouts")
            del free[1]
        if left == 0x454afd0:
            # Only the 152-byte grow can consume the fresh slot. The 144-byte layout reuses one.
            require(len(free) == 1 and frames[links[free[0]]]["end"]-links[free[0]] == 152,
                    "reused growth slot")
            require([owner[inputs[v][3][0][3]][1][4] for v in occupied] == [144, 152],
                    "reused source layouts")
            occupied.remove(0x454b0e0)
        for v, q in zip(occupied, free, strict=True):
            if v in MEASURED:
                growth[v] = q
    # A dispatch shape with one first-region queue predicts its repeated call in region three.
    pairs, paired_drops = {}, {}
    for row in entries:
        tree, = [f for f in row["fields"] if f["role"] == "12insert_entry"]
        queue, = [f for f in row["fields"] if f["role"] == "10insert_mut"]
        t, v, start = tree["destination"], queue["destination"], row["start"]
        if v not in MEASURED:
            continue
        require(start not in REVIEWED and digest(body(start)) == row["sha256"], "dispatch witness")
        for ref in (tree, queue):
            p = ref["offset"]
            require(body(start)[p-1] == 0xe8 and start+p+4+struct.unpack_from("<i", body(start), p)[0]
                    == ref["destination"], "dispatch call")
        require(queue["symbol"] == rows[v]["symbol"], "dispatch queue symbol")
        pairs[v] = dict(dispatch=start, dispatch_length=len(body(start)), sha256=row["sha256"], tree=t, shape=row["source_sha256"])
        if t not in REVIEWED:
            drop = [(name, q) for (_, k, _, name), q in zip(inputs[t][3], sites[t]["references"])
                    if k == 4 and "4drop17h" in name]
            if drop:
                require(len(drop) == 2 and drop[0][0] == drop[1][0], "paired BTree drops")
                paired_drops[v] = drop[0]
    for v, pair in sorted(pairs.items()):
        if v >> 20 == 0x57:
            candidates = [t for t, other in pairs.items() if t >> 20 == 0x24
                          and pair["shape"] == other["shape"] and rows[v]["symbol"] == rows[t]["symbol"]]
            if len(candidates) == 1:
                growth[v] = growth[candidates[0]]
                pair["alias_of"] = candidates[0]

    # Validate the already chosen targets against the separate owner object.
    # No queue growth displacement contributes to the slot prediction.
    owners = {}
    for v, q in growth.items():
        label = inputs[v][3][0][3]
        obj, sym = owner[label]
        target = links[q]
        actual = bytearray(body(target))
        refs = obj.rels(sym[2])
        for pos, k, add, s in refs:
            require(k == 9 and add == -4, "grow helper relocation")
            actual[pos:pos+4] = bytes(4)
        require(actual == obj.symbol_bytes(sym), "growth layout")
        owners[v] = dict(slot=q, target=target, length=len(actual), source_sha256=digest(actual),
                         target_sha256=digest(body(target)), role=label)

    def sibling(v, obj, sym, raw, fields):
        if len(raw) == 271:
            candidates = [0x454cf00 if v >> 20 == 0x45 else 0x57eddb0]
        else:
            candidates = [t for t, r in frames.items() if t >> 20 == v >> 20 and abs(t-v) <= 0x10000
                          and t not in REVIEWED and r["end"]-t == len(raw)]
        choices = []
        for t in candidates:
            other = bytearray(body(t))
            for p, k, a, name in fields:
                other[p:p+4] = bytes(4)
            if other != raw:
                continue
            slots = references(t, raw, fields)
            require(slots[1] == slots[2], "wrap_copy direct pair")
            choices.append((abs(t-v), t, slots[1]))
        if not choices:
            return None, []
        choices.sort()
        require(len(choices) == 1 or choices[0][0] < choices[1][0], "ambiguous nearest sibling")
        _, t, w = choices[0]
        ref = obj.rels(sym[2])[1][3]
        fs = [(p, k, a, prior["name"](obj, s)) for p, k, a, s in obj.rels(ref[2])]
        require(fs and all(k == 9 and name == "memmove" for p, k, a, name in fs), "wrap_copy roles")
        b = obj.symbol_bytes(ref)
        require(place(w, b, fs, [fixed["memmove"]]*len(fs)) == body(w), "complete disjoint wrap_copy")
        sites[t].update(wrap=w, wrap_sha256=digest(body(w)))
        return w, choices

    plans = {}
    for v in sorted(MEASURED):
        obj, sym, raw, fields = inputs[v]
        slots, copies = [], []
        w = None
        if v in pairs and (len(raw) == 271 or v in paired_drops or pairs[v]["dispatch_length"] == 284):
            w, copies = sibling(v, obj, sym, raw, fields)
        for j, (p, k, a, name) in enumerate(fields):
            if k == 2:
                q = data(v, obj, sym, j, name)
            elif name in shared:
                q = shared[name]
            elif "4grow17h" in name:
                q = growth.get(v)
            elif "9wrap_copy17h" in name:
                q = w
            elif v in paired_drops and paired_drops[v][0] == name:
                q = paired_drops[v][1]
            else:
                q = None
            slots.append(q)
        plans[v] = place(v, raw, fields, slots), slots, copies

    # The 386-byte dispatch roots use a distinct compiler specialization with the
    # same unlinked insert_mut bytes as the 284-byte roots. Test the alias rule only
    # as a negative. Both wrap fields remain unresolved in the resulting records.
    alias_controls = {}
    for v in (0x24ba180, 0x57efdf0):
        other, = [t for t in pairs if t >> 20 == v >> 20 and pairs[t]["dispatch_length"] == 284
                  and inputs[t][2] == inputs[v][2] and inputs[t][3][1][3] != inputs[v][3][1][3]]
        require(pairs[v]["dispatch_length"] == 386, "alias dispatch")
        _, _, raw, fields = inputs[v]
        wrong = plans[v][1].copy()
        wrong[1:3] = plans[other][1][1:3]
        test = place(v, raw, fields, wrong)
        mismatches = [i for i, (x, y) in enumerate(zip(test, body(v))) if x != y]
        require(mismatches and set(mismatches) <= {p+i for p, _, _, _ in fields[1:3] for i in range(4)},
                "alias counterexample")
        alias_controls[v] = dict(alias=other, wrap=wrong[1], raw_difference_offsets=mismatches)

    sources = bytearray()
    results = {kind: (bytearray(), []) for kind in ("linked", "partial")}
    for v, (code, slots, copies) in plans.items():
        obj, sym, raw, fields = inputs[v]
        native = body(v)
        require(digest(native) == rows[v]["target_sha256"] and len(native) == len(code), "target FDE")
        remaining = [r for r, q in zip(rows[v]["relocations"], slots) if q is None]
        mask = {p for r in remaining for p in range(r["offset"], r["offset"]+4)}
        mismatch = [i for i in range(len(code)) if native[i] != code[i]]
        require(set(mismatch) <= mask and bool(remaining) == bool(mismatch), f"placement {v:x}")
        before = sum(a == b for a, b in zip(raw, native))
        require(before == rows[v]["comparison"]["raw_equal_bytes"] and len(code)-len(mismatch) > before,
                "raw comparison")
        controls = []
        for i, q in enumerate(slots):
            if q is None:
                continue
            other = slots.copy()
            other[i] += 8
            bad = place(v, raw, fields, other)
            controls.append(sum(a != b for p, (a, b) in enumerate(zip(bad, native)) if p not in mask))
        require(all(controls) and any(a != b for p, (a, b) in enumerate(zip(code, read(v+1, len(code))))
                                      if p not in mask), "binding and shift controls")
        alternatives = []
        for w in sorted({c[2] for c in copies} - {slots[1]}):
            other = slots.copy()
            other[1:3] = [w, w]
            bad = place(v, raw, fields, other)
            diff = sum(a != b for i, (a, b) in enumerate(zip(bad, native)) if i not in mask)
            require(diff, "alternative wrap_copy control")
            alternatives.append(dict(wrap=w, differences=diff))
        unwind = prior["profile"](image, frames[v], obj, sym, links)
        archive, records = results["partial" if remaining else "linked"]
        records.append(dict(id=f"node115-l1map-alloc-{v:x}", start=v, end=v+len(raw), length=len(raw),
                            source_symbol=rows[v]["symbol"], dependency="rust-alloc", fields=fields,
                            source_sha256=digest(raw), unlinked_offset=len(sources), offset=len(archive),
                            source_offset=len(archive), source_body_sha256=digest(code),
                            sha256=digest(code), target_sha256=digest(native), bindings=slots,
                            dispatch=pairs.get(v), wrap_witnesses=copies, rejected_wraps=alternatives,
                            before_raw_equal_bytes=before, raw_equal_bytes=len(code)-len(mismatch),
                            wrong_binding_mismatches=sum(controls), wrong_per_reference=controls,
                            raw_difference_offsets=mismatch, relocations=remaining, unwind=unwind))
        archive.extend(code)
        sources.extend(raw)
    out = {"source-code.bin": bytes(sources)}
    require([len(rs) for _, rs in results.values()] == [7, 36], "cohort split")
    for kind, (archive, records) in results.items():
        report = dict(mode=kind, target="node115", target_sha256=A["TARGET"], bytes=len(archive),
                      linked_sha256=digest(archive), source_sha256=digest(sources), parent_sha256=doc,
                      anchors_sha256=digest(anchors), raw_equal_before=sum(r["before_raw_equal_bytes"]
                                                                          for r in records),
                      raw_equal_bytes=sum(r["raw_equal_bytes"] for r in records), records=records)
        if kind == "linked":
            report.update(brackets=BRACKETS, witnesses=sites, common=shared, growth_checks=owners)
        else:
            report.update(witnesses_sha256=digest(out["linked-comparison.json"]), alias_controls=alias_controls)
        out[kind+"-code.bin"] = bytes(archive)
        out[kind+"-comparison.json"] = (json.dumps(report, indent=2, sort_keys=True)+"\n").encode()
    return out

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--objects", type=Path)
    parser.add_argument("--evidence-root", type=Path, default=HERE.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    root = args.evidence_root.resolve() / PAIRS
    script = root / "rebuild.py"
    require(digest(script.read_bytes()) == PROFILE, "L1Map source replay")
    prior = runpy.run_path(str(script))
    with tempfile.TemporaryDirectory() as tmp, (C["ROOT"] / C["TARGET"]).open("rb") as fh:
        objects = args.objects or Path(tmp)
        if not args.objects:
            prior["build"](objects)
        with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as image:
            outputs = generate(root, objects.resolve(), prior, image)
    for name, data in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, name + " differs")
        print(digest(data), name)


if __name__ == "__main__":
    main()

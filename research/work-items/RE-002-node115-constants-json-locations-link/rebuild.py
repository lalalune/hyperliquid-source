"""Link constants CGU JSON source locations in Linux x86-64 node #115."""
import argparse
from collections import defaultdict
import json
import mmap
import sys
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
L = runpy.run_path(str(HERE.parent / "RE-002-node115-clap-alloc-roles-link/rebuild.py"))
TARGET, digest, require, symbol, relocations = [L[k] for k in
    ("TARGET", "digest", "require", "symbol", "relocations")]
P = runpy.run_path(str(HERE.parent / "RE-002-node115-clap-randomstate-tls-link/rebuild.py"))
check_registry, link = (P[k] for k in ("check_registry", "link"))
RECIPE = HERE.parent / "RE-002-node115-constants-json-errors-link"
COMPILE = runpy.run_path(str(RECIPE / "compile.py"))
PROJECTS = [dict(project=COMPILE["RECIPE"], recipe=COMPILE["PIN"], lock=COMPILE["LOCK"])]


def build(base, out):
    subprocess.run([sys.executable, "-B", RECIPE / "compile.py", "--evidence-root", base,
                    "--build-dir", out], check=True)
    return out / "target/release/deps"


def generate(base, directory, image):
    require(digest(image) == TARGET, "node #115 target")
    prior = runpy.run_path(str(base / "RE-001-node115-l1map-pairs/rebuild.py"))
    frames = {r["start"]: r for r in prior["PREV"]["fde_extents"](image)[1] if r["section"] == ".text"}
    seeds = {r["start"]: r for r in json.loads((HERE / "windows.json").read_bytes())}
    links = prior["PREV"]["relative_relocations"](image)
    by_size = defaultdict(list)
    for v, fr in frames.items():
        if all(fr["end"] <= t or v >= t+r["length"] for t, r in seeds.items()):
            by_size[fr["end"]-v].append(v)

    def at(v, size):
        require(all(v+size <= t or v >= t+r["length"] for t, r in seeds.items()),
                "measured interval in placement")
        return prior["read_va"](image, v, size)

    def unit(root, pattern):
        path, = root.glob(pattern)
        return prior["NAME"]["Object"](path.read_bytes())

    units = {str(i): unit(directory, f"app-*.global_constants-*.global_constants.*-cgu.{i}.rcgu.o.rcgu.o")
             for i in range(3)}

    core = unit(directory, "app-*.serde_core-*.serde_core.*-cgu.0.rcgu.o.rcgu.o")

    def method(obj, i):
        s, = [s for s in obj.syms if s[1] == 2 and s[2] == i]
        return s

    evidence = []
    sites = defaultdict(list)

    def section(name):
        start, = struct.unpack_from("<Q", image, 40)
        stride, count, strings = struct.unpack_from("<HHH", image, 58)
        secs = [struct.unpack_from("<IIQQQQIIQQ", image, start+i*stride) for i in range(count)]
        names = image[secs[strings][4]:secs[strings][4]+secs[strings][5]]
        s, = [s for s in secs if names[s[0]:].split(b"\0", 1)[0] == name]
        return s[3], image[s[4]:s[4]+s[5]]

    ro, data = section(b".rodata")
    relro, tables = section(b".data.rel.ro")
    decoded = {}

    def decode(v):
        if v not in decoded:
            b = at(v, frames[v]["end"]-v)
            evidence.append(dict(start=v, length=len(b), credited=False, sha256=digest(b)))
            decoded[v] = {i.address-v: i for i in prior["MD"].disasm(b, v)}
        return decoded[v]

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
        require(cie.hex() == report["target_cie"] and fde.hex() == report["target_fde"],
                "linked unwind bytes")
        return report

    def rip(op):
        require("rip" in op.op_str and op.disp_offset+4 == op.size and
                struct.unpack("<i", op.bytes[-4:])[0] == op.disp, "RIP-relative instruction")
        return op.address+op.size+op.disp

    linked_proofs = {}

    def artifact(folder, file, sha):
        blob = (base / folder / file).read_bytes()
        require(digest(blob) == sha, "prior "+folder)
        linked_proofs[folder+"/"+file] = dict(file=file, sha256=sha)
        return blob

    constants = artifact("RE-001-node115-first-party-wave4-consolidation", "bodies.bin",
                         "f02fbb196456efaff48bc67de2e6410b5758ebbcfbccdff6ee74d9e3e63c06d2")
    offsets = (11564, 25081)
    for v, off in zip(sorted(seeds), offsets, strict=True):
        seed = seeds[v]
        obj = units[seed["unit"]]
        original = obj.symbol_bytes(method(obj, seed["section"]))
        require(original == constants[off:off+len(original)], "original Wave 4 compiler input")

    # The section order spans the end of unit 0 and beginning of unit 1.
    # Collect complete Location and Expected objects, retaining repeated
    # read.rs entries and the two intervening 32-byte vtables.
    layout, cursor = [], 0
    for key, indexes in (("0", (117, 120)), ("1", range(48, 71, 2))):
        obj = units[key]
        for sid in indexes:
            raw = obj.section(sid)
            (p, k, a, r), = obj.rels(sid)
            rec = dict(unit=key, section=sid, offset=cursor, size=len(raw))
            if len(raw) == 24:
                require((p, k) == (0, 1) and a >= 0 and raw[:8] == bytes(8), "Location pointer")
                n, line, col = struct.unpack_from("<QII", raw, 8)
                path = obj.section(r[2])[r[3]+a:r[3]+a+n]
                file = path.split(b"/")[-1]
                require(len(path) == n and file in (b"de.rs", b"read.rs") and
                        path.endswith(b"/serde_json-1.0.154/src/"+file), "public crate source")
                rec.update(kind="location", file=file.decode(), source_line=line, column=col,
                           compiler_path_length=n, source_path_addend=a)
            else:
                require((p, k, a) == (24, 1, 0) and raw == struct.pack("<4Q", 0, 0, 1, 0),
                        "Expected table")
                (unit_key, func), = [(name, s) for name, t in units.items()
                                     for s in t.syms if s[0] == r[0] and s[1] == 2 and s[4] == 25]
                rec.update(kind="formatter", formatter_unit=unit_key, formatter_section=func[2])
            layout.append(rec)
            cursor += len(raw)
    require(len(layout) == 14 and cursor == 360, "complete object layout")

    def fits(start):
        if not relro <= start <= relro+len(tables)-cursor:
            return False
        paths = {}
        for rec in layout:
            t = start+rec["offset"]
            if rec["kind"] == "formatter":
                if links.get(t+24) not in by_size[25] or at(t, 32) != struct.pack("<4Q", 0, 0, 1, 0):
                    return False
                continue
            if t not in links or not ro <= links[t] < ro+len(data)-256:
                return False
            n, line, col = struct.unpack("<QII", at(t+8, 16))
            file = rec["file"]
            if n > 256 or col != rec["column"] or not at(links[t], n).endswith(
                    b"/z_vendor/serde_json/src/"+file.encode()):
                return False
            if file == "de.rs" and line != rec["source_line"]:
                return False
            if file == "read.rs" and rec["source_line"] != 597:
                return False
            if paths.setdefault(file, links[t]) != links[t]:
                return False
        return True

    first = layout[1]
    require(first["file"] == "de.rs", "compiler order")
    candidates = []
    key = struct.pack("<II", first["source_line"], first["column"])
    offset = tables.find(key)
    while offset >= 0:
        start = relro+offset-16-first["offset"]
        if start in links:
            candidates.append(start)
        offset = tables.find(key, offset+1)
    start, = [q for q in candidates if fits(q)]
    require(not fits(start-24) and not fits(start+24), "shifted data layout")
    location = {}
    paths = {}
    for rec in layout:
        t = start+rec["offset"]
        rec["address"] = t
        if rec["kind"] == "location":
            n, line, col = struct.unpack("<QII", at(t+8, 16))
            rec.update(target_line=line, target_path_length=n, target_path_pointer=links[t])
            if rec["file"] == "read.rs":
                require(line == 570, "observed vendor read.rs line")
            location[rec["unit"], rec["section"]] = t
            paths.setdefault(rec["file"], []).append(t)
            continue
        f = links[t+24]
        fmt = units[rec["formatter_unit"]]
        fn = method(fmt, rec["formatter_section"])
        ((p, k, a, text),) = fmt.rels(fn[2])
        require((p, k, a) == (14, 2, -4), "formatter literal")
        ops = decode(f)
        literal = rip(ops[11])
        if text[2]:
            source = fmt.section(text[2])
        else:
            text, = [s for s in core.syms if s[0] == text[0] and s[4]]
            source = core.symbol_bytes(text)
        raw = fmt.symbol_bytes(fn)
        require(at(literal, len(source)) == source and
                link(f, raw, relocations(fmt, fn), [literal]) == at(f, len(raw)),
                "external compiler formatter")
        rec.update(formatter=f, literal=literal, description=source.decode())
        evidence[-1].update(source_symbol=fn[0], source_sha256=digest(raw), table=t)
    require(len(location) == 11 and len(paths["read.rs"]) == 2, "full Location order")

    folder = "RE-015-i3909-cgu-reloc-placements"
    old = json.loads(artifact(folder, "linked-comparison.json",
                              "2e86c149e64a6a47571842688c88a67fa64613648f1dc5e89a32ae396050a8cf"))
    partials = {row["start"]: row for row in old["records"] if row["start"] in seeds}
    previous = {(v, row["offset"]): row for v, rec in partials.items() for row in rec["placed_fields"]}
    residuals = {(v, row["offset"]): row for v, rec in partials.items() for row in rec["relocations"]}
    require(old["target_sha256"] == TARGET and len(previous) == 65 and len(residuals) == 12,
            "prior coverage")
    choices = defaultdict(set)
    choices[2].update(location.values())
    changed = {}

    def resolve(v, obj, field, ref):
        p, k, a, n = field
        if (v, p) in previous:
            row = previous[v, p]
            require((k, a) == (row["kind"], row["addend"]), "old field geometry")
            return row["destination"], "RE-015 #3909 "+row["basis"]
        require(residuals[v, p] == dict(offset=p, width=4, kind=2, addend=-4) and (k, a) == (2, -4),
                "only residual PC32 fields")
        q = location[seeds[v]["unit"], ref[2]]
        changed[v, p] = q
        return q, "ordered vendor Location"

    methods, groups, kinds, aliases = {}, [], {}, defaultdict(list)
    for v, seed in seeds.items():
        t = units[seed["unit"]]
        s = method(t, seed["section"])
        original = t.symbol_bytes(s)
        require(seed["source_symbol"] == s[0] and digest(original) == seed["source"]["body_sha256"] and
                len(original) == seed["length"] == frames[v]["end"]-v, "source and FDE extent")
        fields = relocations(t, s)
        slots = []
        for field, (_, _, _, ref) in zip(fields, t.rels(s[2]), strict=True):
            q, kind = resolve(v, t, field, ref)
            p, k, a, n = field
            slots.append(q)
            choices[k].add(q)
            kinds[v, p] = kind
        methods[v] = t, s, original, fields, slots, link(v, original, fields, slots)
        for name, o in sorted(units.items()):
            for candidate in o.syms:
                if candidate[1] == 2 and candidate[2] and candidate[4] == len(original) and o.symbol_bytes(candidate) == original:
                    candidate_fields = relocations(o, candidate)
                    require([(p, k, a) for p, k, a, n in candidate_fields] ==
                            [(p, k, a) for p, k, a, n in fields], "alias geometry")
                    aliases[v].append(dict(unit=name, section=candidate[2], symbol=candidate[0],
                                           fields=candidate_fields, same_fields=candidate_fields == fields))
    require([len(aliases[v]) for v in sorted(seeds)] == [1]*2, "source alias counts")
    previous_bytes = artifact(folder, "linked-code.bin",
                              "1beff40f057619ef90c4e0aa2a69f30e80c505bcd168b60d1037fad3ac543e96")
    require(set(changed) == set(residuals), "all previous gaps")
    swaps = []
    for v, (obj, func, raw, fields, slots, code) in methods.items():
        rec = partials[v]
        keep = [f for f in fields if (v, f[0]) in previous]
        off = rec["source_offset"]
        partial = link(v, raw, keep, [previous[v, f[0]]["destination"] for f in keep])
        require(rec["id"] == seeds[v]["id"] and rec["symbol"].split("17h")[0] == func[0].split("17h")[0] and
                len(keep) == rec["placed_count"] and digest(raw) == rec["raw_compiled_sha256"] and
                digest(partial) == rec["source_body_sha256"] and
                previous_bytes[off:off+len(code)] == partial, "prior compiler object and full partial")
        require(sum(a == b for a, b in zip(raw, code)) == rec["raw_equal_before"] and
                sum(a == b for a, b in zip(partial, code)) == rec["raw_equal_after"], "prior counts")
        for j, q in enumerate(slots):
            if q not in paths["read.rs"]:
                continue
            other, = [t for t in paths["read.rs"] if t != q]
            altered = slots.copy()
            altered[j] = other
            trial = link(v, raw, fields, altered)
            require(trial != code, "equal-content Location swap")
            swaps.append(dict(start=v, offset=fields[j][0], original=q, alternate=other,
                              differences=sum(a != b for a, b in zip(code, trial))))
    require(len(swaps) == 4, "read.rs alias trials")
    records = []
    linked, sources = bytearray(), bytearray()
    for v, (t, s, original, fields, slots, code) in sorted(methods.items()):
        target = prior["read_va"](image, v, len(code))
        require(code == target and prior["read_va"](image, v+1, len(code)) != code, "raw body "+hex(v))

        def wrong(data):
            diff = sum(a != b for a, b in zip(data, target))
            require(diff and len(data) == len(target), "negative control")
            return diff

        refs, controls = [], []
        for i, (p, k, a, n) in enumerate(fields):
            changed = slots.copy()
            changed[i] += 8
            controls.append(wrong(link(v, original, fields, changed)))
            alts = sorted(choices[k]-{slots[i]})
            failures = []
            for q in alts:
                changed[i] = q
                failures.append(wrong(link(v, original, fields, changed)))
            groups.append(dict(kind=k, name=n, address=slots[i],
                               sites=[(t, j) for t, j, x in sites[k, n] if x == slots[i]]))
            refs.append(dict(method=kinds[v, p], index=len(groups)-1, alternatives=alts,
                             wrong_alias_mismatches=failures))
        for i in range(len(original)):
            changed = bytearray(original)
            changed[i] ^= 1
            try:
                trial = link(v, changed, fields, slots)
            except ValueError as err:
                require(str(err) in ("compiler relocation", "compiler TLS instruction"), "nonzero source operand")
            else:
                require(wrong(trial) == 1, "source corruption")
        row = seeds[v]
        require(row["source"]["offset"] == len(sources), "source interval")
        records.append(dict(id=row["id"], start=v, length=len(code), end=v+len(code), source_symbol=s[0],
                            component=row["component"], source_sha256=digest(original), sha256=digest(code),
                            offset=len(linked), source_offset=len(sources), fields=fields, bindings=slots,
                            references=refs, before_raw_equal_bytes=sum(a == b for a, b in zip(original, target)),
                            wrong_per_reference=controls, wrong_binding_mismatches=sum(controls),
                            source_corruptions=len(original), section=s[2], source_candidates=len(aliases[v]),
                            unwind=unwind(v, t, s),
                            new=row["new"], start_evidence=dict(
                                method="Wave 4 FDE and ordered constants locations",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        if "dependency" in row:
            records[-1]["dependency"] = row["dependency"]
        linked.extend(code)
        sources.extend(original)
    proof = dict(compiler_candidates=aliases, prior=linked_proofs, prior_partials=partials, layout=layout,
                 candidates=candidates, swaps=swaps, raw_offsets=offsets)
    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(sources),
                  linked_sha256=digest(linked), bytes=len(linked), locks=PROJECTS,
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  reference_groups=groups, witnesses=evidence, aliases={},
                  placement_evidence=proof)
    return {"source-code.bin": sources, "linked-code.bin": linked,
            "linked-comparison.json": (json.dumps(report, indent=2, sort_keys=True)+"\n").encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    paths = parser.add_mutually_exclusive_group()
    paths.add_argument("--objects", type=Path)
    paths.add_argument("--build-dir", type=Path)
    parser.add_argument("--evidence-root", type=Path, default=HERE.parent)
    parser.add_argument("--registry", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    base = args.evidence_root.resolve()
    require(digest((RECIPE / "probe.lock").read_bytes()) == COMPILE["LOCK"] and
            digest((base / COMPILE["RECIPE"]).read_bytes()) == COMPILE["PIN"], "constants harness")
    target = base.parents[1] / "artifacts/node/115/hl-node"
    with tempfile.TemporaryDirectory() as tmp, target.open("rb") as fh:
        directory = args.objects or build(base, (args.build_dir or Path(tmp) / "build").resolve())
        with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as image:
            outputs = generate(base, directory.resolve(), image)
    check_registry(args.registry or base.parent / "byte-windows.json",
                   json.loads(outputs["linked-comparison.json"])["records"])
    for name, data in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, name + " differs")
        print(digest(data), name)


if __name__ == "__main__":
    main()

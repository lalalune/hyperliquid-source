"""Rebuild node #115 serde_json raw values, integer skipping and errors."""
import argparse
from collections import defaultdict
import json
import mmap
import os
import subprocess
from pathlib import Path
import runpy
import tempfile
import struct


HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / "RE-002-node115-clap-alloc-roles-link"
L = runpy.run_path(str(SOURCE / "rebuild.py"))
TARGET, RANGE, digest, require, symbol, relocations, apply = [L[k] for k in
    ("TARGET", "RANGE", "digest", "require", "symbol", "relocations", "apply")]


P = runpy.run_path(str(HERE.parent / "RE-002-node115-clap-randomstate-tls-link/rebuild.py"))
check_registry, link = (P[k] for k in ("check_registry", "link"))
PROBE = HERE


def build(base, out):
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                    "--manifest-path", PROBE / "probe/Cargo.toml", "--target-dir", out],
                   env=dict(os.environ, RUSTFLAGS="-C save-temps"), check=True)
    return out / "release/deps"


def generate(base, directory, image):
    require(digest(image) == TARGET, "node #115 target")
    prior = runpy.run_path(str(base / "RE-001-node115-l1map-pairs/rebuild.py"))
    frames = {r["start"]: r for r in prior["PREV"]["fde_extents"](image)[1] if r["section"] == ".text"}
    seeds = {r["start"]: r for r in json.loads((HERE / "windows.json").read_bytes())}
    links = prior["PREV"]["relative_relocations"](image)

    def body(t):
        require(t not in seeds, "measured entry as witness")
        return prior["read_va"](image, t, frames[t]["end"]-t)

    def unit(key):
        path, = directory.glob("serde_json-*-cgu."+key+".rcgu.o")
        return path, prior["NAME"]["Object"](path.read_bytes())

    units = {str(i).zfill(2): unit(str(i).zfill(2))[1] for i in (1, 3, 4, 8)}

    def method(obj, i):
        s, = [s for s in obj.syms if s[1] == 2 and s[2] == i]
        return s

    evidence = []
    sites = defaultdict(list)
    decoder = L["cs"].Cs(L["cs"].CS_ARCH_X86, L["cs"].CS_MODE_64)

    def witness(unit, index, expected=None, collect=False):
        """Find a unique FDE by complete source intervals outside all measurements."""
        f = method(unit, index)
        source = unit.symbol_bytes(f)
        blocks = [(0, len(source), 0)]
        boundaries = {x.address for x in decoder.disasm(source, 0)} | {len(source)}
        fields = relocations(unit, f)
        parts = []
        for lo, hi, shift in blocks:
            require(lo in boundaries and hi in boundaries, "compiler instruction boundaries")
            rels = [(p, k, a, n) for p, k, a, n in fields if lo <= p < hi]
            require(all(p+4 <= hi for p, k, a, n in rels), "no partial field")
            parts.append((lo, hi, shift, rels))
        matches = []
        for v, fr in frames.items():
            if v in seeds or fr["end"]-v != len(source):
                continue
            b = body(v)
            traces = []
            for lo, hi, shift, rels in parts:
                predicted = bytearray(source[lo:hi])
                entries = []
                for p, k, a, n in rels:
                    j = p+shift
                    x = struct.unpack_from("<i", b, j)[0]
                    q = v+j-a+x
                    h = p-lo
                    require(k in (2, 4, 9) and source[p:p+4] == bytes(4), "compiler field")
                    struct.pack_into("<i", predicted, h, q+a-v-j)
                    entries.append(dict(source_offset=p, offset=j, name=n, kind=k, addend=a, address=q))
                if predicted != b[lo+shift:hi+shift]:
                    break
                traces.append(dict(lo=lo, hi=hi, shift=shift, sha256=digest(predicted), fields=entries))
            if len(traces) == len(parts):
                matches.append((v, traces))
        candidates = sorted(t for t, _ in matches)
        if collect:
            return candidates
        if expected is not None:
            matches = [(v, b) for v, b in matches if v == expected]
        require(len(matches) == 1, f"witness {index}: {len(candidates)} candidates, {len(matches)} retained")
        (addr, traces), = matches
        evidence.append(dict(candidates=candidates, symbol=f[0], start=addr, length=len(body(addr)), source_length=len(source),
                             source_sha256=digest(source), sha256=digest(body(addr)), blocks=traces,
                             credited=False))
        for trace in traces:
            for entry in trace["fields"]:
                sites[entry["kind"], entry["name"]].append((addr, entry["offset"], entry["address"]))
        return addr

    def section(name):
        at, = struct.unpack_from("<Q", image, 40)
        stride, count, strings = struct.unpack_from("<HHH", image, 58)
        secs = [struct.unpack_from("<IIQQQQIIQQ", image, at+i*stride) for i in range(count)]
        names = image[secs[strings][4]:secs[strings][4]+secs[strings][5]]
        s, = [s for s in secs if names[s[0]:].split(b"\0", 1)[0] == name]
        return s[3], image[s[4]:s[4]+s[5]]

    ro, data = section(b".rodata")
    base_rel, relro = section(b".data.rel.ro")
    got, got_data = section(b".got")

    def slot(q):
        x, = [p for p, dest in links.items() if dest == q and got <= p < got+len(got_data)]
        return x

    def locate(payload):
        p = data.find(payload)
        require(p >= 0 and data.find(payload, p+1) == -1, "unambiguous literal")
        return ro+p

    def at(v, n):
        return prior["read_va"](image, v, n)

    skip, peek, deserialize = sorted(seeds)
    obj, reader, err = units["01"], units["04"], units["03"]
    vendor = json.loads((base / "RE-002-node115-serde-json-release-sites/versions.json").read_bytes())
    require(vendor["1.0.152"] in (PROBE / "probe/Cargo.lock").read_text(encoding="utf-8"), "published crate checksum")

    def aligned(v):
        return (frames[v]["end"]+15) & ~15

    def sym(t, i):
        return method(t, i)[0]

    def single(k, name):
        q, = {q for _, _, q in sites[k, name]}
        return q

    def occurrences(blob, sample, base):
        pos = -1
        while (pos := blob.find(sample, pos+1)) >= 0:
            yield base+pos

    def scan_locations(t, order):
        paths = {}
        for j in order:
            payload = t.section(j)
            (p, k, a, f), = t.rels(j)
            path = t.section(f[2])[f[3]+a:].split(b"\0", 1)[0]
            require((p, k, len(path)) == (0, 1, int.from_bytes(payload[8:16], "little")),
                    "Location structure")
            suffix = path.split(b"/serde_json-1.0.152/src/")[-1]
            require(suffix in (b"de.rs", b"read.rs"), "path suffix")
            paths[j] = b"/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/"+suffix

        def match(origin):
            for i, j in enumerate(order):
                q = origin+24*i
                path = paths[j]
                if (q not in links or at(links[q], len(path)+1) != path+b"\0" or
                        at(q+8, 16) != struct.pack("<Q", len(path))+t.section(j)[16:]):
                    return False
            return True

        lead = t.section(order[0])[16:]
        origin, = [q-16 for q in occurrences(relro, lead, base_rel) if match(q-16)]
        require(not match(origin+24), "shifted Locations")
        return {j: origin+24*i for i, j in enumerate(order)}

    parser_rows = scan_locations(obj, (90, 92, 94, 96, 98, 100, 102, 104, 106, 109, 111, 113))
    reader_rows = scan_locations(reader, (82, 84, 86, 88, 90, 92, 94))
    require(obj.section(90)[16:] == struct.pack("<II", 1186, 34) and
            reader.section(84)[16:] == struct.pack("<II", 743, 29) and
            obj.section(109)[16:] == struct.pack("<II", 570, 9), "release coordinates")
    external, = [f[0] for p, k, a, f in obj.rels(33) if k == 2 and not f[2]]
    require(any(s[0] == external and s[2] == 84 for s in reader.syms), "read.rs location reference")
    choices = [p for p, q in links.items() if q == links[reader_rows[84]] and
               at(p+8, 16) == at(reader_rows[84]+8, 16)]
    require(len(choices) == 2 and reader_rows[84] in choices, "repeated read.rs location")

    # The unmerged unreachable message precedes the unmerged powers
    # array. The three unmerged jump tables immediately precede it.
    literal, powers = obj.section(88), obj.section(108)
    sections = [i for i, t in enumerate(obj.secs) if t["flags"] == 2 and t["name"].startswith(".rodata.")]
    require(sections == [29, 35, 53, 88, 108] and len(powers) == 309*8, "read-only object order")
    literal_candidates = list(occurrences(data, literal, ro))
    point = locate(literal+powers)
    require(len(literal_candidates) > 1 and point in literal_candidates, "repeated literal")
    size = len(obj.section(29))
    require(size == len(obj.section(35)) == len(obj.section(53)) == 132, "jump table lengths")
    tables = {}
    for i, j, v in ((27, 29, peek), (33, 35, deserialize)):
        q = point-size*(3 if j == 29 else 2)
        offsets = {ins.address for ins in decoder.disasm(obj.symbol_bytes(method(obj, i)), 0)}
        original = obj.section(j)
        table = bytearray(original)
        symbols = obj.rels(j)
        require(original == bytes(size) and len(symbols) == 33, "unsigned original slots")
        for h, (p, k, a, f) in enumerate(symbols):
            require((p, k, f[2]) == (h*4, 2, i) and f[3]+a-p in offsets, "jump table target")
            struct.pack_into("<i", table, p, v+f[3]+a-p-q)
        require(at(q, size) == table and at(q+size, size) != table, "entire table")
        tables[j] = dict(address=q, start=v, entries=len(symbols), sha256=digest(table),
                         source_sha256=digest(original))

    number = witness(obj, 12)
    integer = witness(obj, 21)
    wrappers = {sym(obj, j): single(4, sym(obj, j)) for j in (14, 44)}
    require(aligned(number) == wrappers[sym(obj, 14)] and aligned(integer) == skip, "parser order")
    invalid_slot = single(9, sym(err, 44))
    invalid = witness(err, 44, links[invalid_slot])
    require(err.symbol_bytes(method(err, 46)) == err.symbol_bytes(method(err, 44)), "other error alias")
    other_error = slot(aligned(invalid))
    ignored = witness(reader, 45)
    parsed = witness(reader, 43)
    other_reader = witness(reader, 57)
    # Between the two unique compiler anchors there are two
    # write_char copies. Both independently name the same reserve.
    writers = witness(err, 5, collect=True)
    writers = [v for v in writers if number < v < ignored]
    require(len(writers) == 2, "two local writers")
    for v in writers:
        witness(err, 5, v)
    reserve_name = sym(units["08"], 16)
    reserve = witness(units["08"], 16, single(4, reserve_name))
    reserve_candidates = evidence[-1]["candidates"]

    # Only the Wave 13 ThinLTO template has the same 85-byte extent.
    # Recheck the source, all non-reference bytes and the wrapper role.
    old = base / "RE-002-node115-rmp-serde-json-monomorph-census"
    census = json.loads((old / "census.json").read_bytes())
    require(census["target_sha256"] == TARGET, "Wave 13 digest")
    fix_name, = [f[0] for p, k, a, f in obj.rels(27) if "12fix_position" in f[0]]
    fix_role = fix_name.split("17h")[0]
    record, = [r for r in census["windows"] if r["source_symbol"].split("17h")[0] == fix_role and
               aligned(number) < r["start"] < ignored and r["bytes"] == 85]
    fix = record["start"]
    src = (old / "bodies.bin").read_bytes()
    pos = record["source_body_offset"]
    source = src[pos:pos+85]
    require(digest(source) == record["source_body_sha256"] and len(body(fix)) == 85, "fix_position source")
    refs = [(f["offset"], f["type"], f["addend"], "") for f in record["relocations"]]
    require([(p, k) for p, k, _, _ in refs] == [(21, 4), (40, 9), (73, 9), (81, 4)], "fix_position fields")
    addrs = [fix+p-a+struct.unpack_from("<i", body(fix), p)[0] for p, k, a, _ in refs]
    require(addrs[0] == wrappers[sym(obj, 44)] and addrs[1] == addrs[2] and
            apply(fix, source, refs, addrs) == body(fix), "fix_position links")
    evidence.append(dict(start=fix, length=85, symbol=record["source_symbol"], credited=False,
                         source_sha256=digest(source), sha256=digest(body(fix)), bindings=addrs, id=record["id"]))

    # Place core panic helpers by their own unlinked code and messages.
    sys = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "target-libdir"], text=True).strip())
    archive, = sys.glob("libcore-*.rlib")
    core_sha = digest(archive.read_bytes())
    require(core_sha == "ab33e4effb345047ed8302d2d278518b04ab70d53f21cc9924066394bfc8d4e2", "libcore")
    unit, = [s for s in subprocess.check_output(["ar", "t", archive], text=True).splitlines() if s.endswith(".o")]
    core = prior["NAME"]["Object"](subprocess.check_output(["ar", "p", archive, unit]))
    add_panic = witness(core, 376)
    panic = witness(core, 321)
    rt = witness(core, 282)
    fail_slot = single(9, sym(core, 278))
    fail = witness(core, 278, links[fail_slot])
    require(aligned(fail) == rt and slot(rt) == single(9, sym(core, 282)), "slice_error_fail_rt")
    require(slot(add_panic) == single(9, sym(core, 376)), "integer overflow slot")
    require(len(evidence[-1]["candidates"]) == 2, "other ten byte thunk")
    references = {
        **wrappers, sym(obj, 21): integer, sym(obj, 23): skip,
        fix_name: fix, reserve_name: reserve,
    }
    dynamic = {sym(obj, 12): slot(number), sym(err, 44): invalid_slot,
               sym(reader, 43): slot(parsed), sym(reader, 45): slot(ignored),
               sym(core, 278): fail_slot, sym(core, 321): slot(panic), sym(core, 376): slot(add_panic)}
    objects = {29: tables[29]["address"], 35: tables[35]["address"], 88: point, **parser_rows}

    def resolve(v, t, field, ref):
        p, k, a, n = field
        if k == 9:
            return dynamic[n], "source method and GOT"
        if k == 4:
            return references[n], "parser, error or writer reference"
        require(k == 2, "unknown source field")
        j = ref[2]
        if n == external:
            return reader_rows[84], "ordered reader Locations"
        if j in tables:
            return objects[j], "complete jump table"
        return objects[j], "ordered parser Locations" if j in parser_rows else "literal and powers array"

    methods = {}
    alternatives = defaultdict(set)
    proof_kind = {}
    for v, row in seeds.items():
        unit = units[row["unit"]]
        s = method(unit, row["section"])
        raw = unit.symbol_bytes(s)
        require(row["source_symbol"] == s[0] and digest(raw) == row["source"]["body_sha256"] and
                len(raw) == row["length"] == frames[v]["end"]-v, "source section and complete FDE")
        fields = relocations(unit, s)
        slots = []
        for field, (_, _, _, ref) in zip(fields, unit.rels(s[2]), strict=True):
            addr, role = resolve(v, unit, field, ref)
            slots.append(addr)
            proof_kind[v, field[0]] = role
        for (_, k, _, _), q in zip(fields, slots):
            alternatives[k].add(q)
        methods[v] = unit, s, raw, fields, slots, link(v, raw, fields, slots)
    alternatives[2].update(choices)
    alternatives[2].update(literal_candidates)
    alternatives[9].update((other_error, slot(other_reader)))
    alternatives[4].update(reserve_candidates)
    aliases = defaultdict(list)
    for key, obj in sorted(units.items()):
        for candidate in obj.syms:
            if candidate[1] != 2 or not candidate[2]:
                continue
            for v, (owner, chosen, b, fields, _, _) in methods.items():
                if candidate[4] == len(b) and obj.symbol_bytes(candidate) == b:
                    equivalent = relocations(obj, candidate) == fields
                    aliases[v].append(dict(unit=key, section=candidate[2], symbol=candidate[0],
                                           same_fields=equivalent))
    require([len(aliases[v]) for v in sorted(methods)] == [1, 1, 1],
            "source candidates")
    require(all(any(x["symbol"] == r["source_symbol"] for x in aliases[v])
                for v, r in seeds.items()), "selected compiler definitions")
    records, linked, sources = [], bytearray(), bytearray()
    groups = []
    for v, (unit, s, raw, fields, slots, code) in sorted(methods.items()):
        target = prior["read_va"](image, v, len(code))
        require(code == target and prior["read_va"](image, v+1, len(code)) != code, "raw body")
        def wrong(data):
            diff = sum(a != b for a, b in zip(data, target))
            require(diff and len(data) == len(target), "negative control")
            return diff

        refs, controls = [], []
        for i, (p, k, a, n) in enumerate(fields):
            changed = slots.copy()
            changed[i] += 8
            controls.append(wrong(link(v, raw, fields, changed)))
            options = alternatives[k].copy()

            alts = sorted(options-{slots[i]})
            failures = []
            for q in alts:
                changed[i] = q
                failures.append(wrong(link(v, raw, fields, changed)))
            groups.append(dict(kind=k, name=n, address=slots[i],
                               sites=[(t, j) for t, j, x in sites[k, n] if x == slots[i]]))
            refs.append(dict(method=proof_kind[v, p], index=len(groups)-1,
                             alternatives=alts, wrong_alias_mismatches=failures))
        row = seeds[v]
        require(row["source"]["offset"] == len(sources), "source interval")
        records.append(dict(id=row["id"], start=v, length=len(code), end=v+len(code), source_symbol=s[0],
                            dependency=row["dependency"], source_sha256=digest(raw), sha256=digest(code),
                            offset=len(linked), source_offset=len(sources), fields=fields, bindings=slots,
                            references=refs, before_raw_equal_bytes=sum(a == b for a, b in zip(raw, target)),
                            wrong_per_reference=controls, wrong_binding_mismatches=sum(controls),
                            section=s[2], source_candidates=len(aliases[v]), unwind=prior["profile"](image, frames[v], unit, s, links),
                            new=row["new"], start_evidence=dict(
                                method="FDE and source extent" if row["new"] else "registered FDE",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(raw)
    proof = dict(references=[x["start"] for x in evidence], compiler_candidates=aliases,
                 core_sha256=core_sha, data_roles=dict(parser=parser_rows, reader=reader_rows),
                 tables=tables, powers_sha256=digest(powers), literal_address=point,
                 literal_candidates=len(literal_candidates), reader_candidates=choices,
                 writers=writers, reserve_candidates=reserve_candidates)
    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(sources),
                  linked_sha256=digest(linked), bytes=len(linked), lock_sha256=digest((PROBE / "probe/Cargo.lock").read_bytes()),
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  reference_groups=groups, witnesses={x["start"]: x for x in evidence}, aliases={},
                  placement_evidence=proof)
    return {"source-code.bin": sources, "linked-code.bin": linked,
            "linked-comparison.json": (json.dumps(report, indent=2)+"\n").encode()}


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
    target = base.parents[1] / "artifacts/node/115/hl-node"
    with tempfile.TemporaryDirectory() as tmp, target.open("rb") as fh:
        directory = args.objects or build(base, (args.build_dir or Path(tmp)).resolve())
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

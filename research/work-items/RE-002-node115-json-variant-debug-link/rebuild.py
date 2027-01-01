"""Link serde_json error source, struct variants and RawValue debug in Linux x86-64 node #115."""
import argparse
from collections import defaultdict
import json
import mmap
import os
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
PROJECT = HERE / "probe"
LOCK = "ca5f4f19f424a22a4b6db3525e96823a4fc350a049cf6c305da5259ebd274c35"


def mapping(v, raw, fields, slots):
    if not any(k == 22 for p, k, a, n in fields):
        return link(v, raw, fields, slots)
    p, k, a, name = fields[0]
    require((p, k, a) == (25, 22, -4) and raw[p-3:p+4] == bytes.fromhex("4c8b3d00000000"),
            "compiler TLS instruction")
    result = bytearray(link(v, raw, fields[1:], slots[1:]))
    result[p-3:p+4] = bytes.fromhex("49c7c7")+struct.pack("<i", slots[0])
    return bytes(result)


def build(base, out):
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                    "--manifest-path", PROJECT / "Cargo.toml", "--target-dir", out],
                   env=dict(os.environ, RUSTFLAGS="-C save-temps"), check=True)
    return out / "release/deps"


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

    units = {str(i): unit(directory, "json_format_check-*.serde_json-*-cgu.%02d.rcgu.o.rcgu.o" % i)
             for i in (2, 3, 6, 7, 8, 11)}
    error, raw, tls, table, ser, index = (units[str(i)] for i in (2, 3, 6, 7, 8, 11))
    runtime = unit(directory, "json_format_check-*.core-*-cgu.0.rcgu.o.rcgu.o")

    def method(obj, i):
        s, = [s for s in obj.syms if s[1] == 2 and s[2] == i]
        return s

    def sym(t, i):
        return method(t, i)[0]

    def single(k, name):
        q, = {q for _, _, q in sites[k, name]}
        return q

    def aligned(v):
        return (frames[v]["end"]+15) & ~15

    evidence = []
    sites = defaultdict(list)

    def witness(t, i, select=None):
        f = method(t, i)
        raw = t.symbol_bytes(f)
        fields = relocations(t, f)
        choices = {}
        for v in by_size[len(raw)]:
            actual = at(v, len(raw))
            addrs = [v+p-a+struct.unpack_from("<i", actual, p)[0] for p, k, a, name in fields]
            if link(v, raw, fields, addrs) == actual:
                choices[v] = addrs
        require(choices, 'no witness '+f[0])
        v = select(sorted(choices)) if select else next(iter(choices))
        require(v in choices and (select is not None or len(choices) == 1), "disjoint witness")
        slots = choices[v]
        evidence.append(dict(start=v, source_symbol=f[0], length=len(raw), candidates=sorted(choices),
                             source_sha256=digest(raw), fields=fields, bindings=slots, credited=False,
                             sha256=digest(at(v, len(raw)))))
        for (p, k, a, n), q in zip(fields, slots, strict=True):
            sites[k, n].append((v, p, q))
        return v

    def section(name):
        start, = struct.unpack_from("<Q", image, 40)
        stride, count, strings = struct.unpack_from("<HHH", image, 58)
        secs = [struct.unpack_from("<IIQQQQIIQQ", image, start+i*stride) for i in range(count)]
        names = image[secs[strings][4]:secs[strings][4]+secs[strings][5]]
        s, = [s for s in secs if names[s[0]:].split(b"\0", 1)[0] == name]
        return s[3], image[s[4]:s[4]+s[5]]

    ro, data = section(b".rodata")
    got, got_data = section(b".got")

    def slot(q):
        x, = [p for p, dest in links.items() if dest == q and got <= p < got+len(got_data)]
        return x

    # Previous packets supply entire externally linked witnesses.
    saved = {}
    def packet(name):
        folder = HERE.parent / ("RE-002-node115-json-"+name+"-link")
        report = json.loads((folder / "linked-comparison.json").read_bytes())
        require(report["target_sha256"] == TARGET, "packet digest")
        return folder, report

    def earlier(name, marker):
        folder, report = packet(name)
        r, = [s for s in report["records"] if marker in s["source_symbol"]]
        v = r["start"]
        code = (folder / "linked-code.bin").read_bytes()[r["offset"]:r["offset"]+r["length"]]
        require(digest(code) == r["sha256"] and len(code) == frames[v]["end"]-v and
                at(v, len(code)) == code, "linked witness "+marker)
        saved[marker] = dict(start=v, packet=name, length=len(code), sha256=digest(code))
        for (p, k, a, n), q in zip(r["fields"], r["bindings"], strict=True):
            require(struct.unpack_from("<i", code, p)[0] == (q if k == 22 else q+a-v-p),
                    "witness reference")
            sites[k, n].append((v, p, q))
        return r

    # Direct compiler witnesses bracket Error::source. Three error
    # vtables preserve the same Display/source pair across codegen units.
    debug = witness(error, 22)
    display = witness(error, 26)
    unexpected = witness(error, 36)
    source = aligned(debug)
    require(aligned(source) == display, "source between Debug and Display")
    tables = [p for p, x in links.items() if x == display and links.get(p+16) == source]
    require(len(tables) == 3, "error vtables")

    # Match the surrounding serializers, their map initializer and
    # RandomState TLS access in disjoint FDEs before reading the variant.
    state = earlier("ordered-map", "13serialize_map")
    insert = earlier("map-growth", "11insert_full")
    from_string = earlier("unbounded-raw", "RawValue11from_string")
    visit = witness(raw, 15, lambda xs: aligned(from_string["start"]))
    write_fmt = witness(raw, 9, lambda xs: aligned(visit))
    string = witness(raw, 11, lambda xs: aligned(write_fmt))
    variant = aligned(unexpected)
    raw_debug = aligned(string)
    require(sorted(seeds) == [source, variant, raw_debug], "aligned FDE starts")
    require(earlier("randomstate-drop", "FnOnce9call_once")["start"] == aligned(variant),
            "FnOnce after variant")
    option = witness(ser, 19)
    drop = witness(ser, 22, lambda xs: aligned(option))
    require(aligned(drop) == state["start"], "map drop next to serializer")
    hash_fn = witness(table, 16)
    insert_fn = witness(index, 11, lambda xs: insert["start"])
    anchors = {p: q for (p, k, a, n), q in zip(state["fields"], state["bindings"], strict=True)}
    require(anchors[20] == anchors[278] and anchors[105] == anchors[117], "serializer evidence")
    disp, empty = anchors[20], anchors[105]
    require(at(empty, 32) == ser.section(34) and len(ser.rels(34)) == 1 and empty in links,
            "empty map initializer")
    slow = witness(tls, 3, lambda xs: anchors[288])

    # The Display adapter is named in the disjoint JsonUnexpected
    # witness. Two Arguments format bodies share the same code.
    adapter = witness(table, 5, lambda xs: single(2, sym(table, 5)))
    witness(runtime, 17)
    witness(runtime, 30)
    arguments = witness(runtime, 164, lambda xs: min(xs))
    peer = witness(runtime, 168, lambda xs: max(xs))
    previous = packet("serde-format")[1]
    float_entry, = [w for w in previous["witnesses"].values() if "float" in w["source_symbol"] and
                    "Display" in w["source_symbol"]]
    floating = float_entry["start"]
    require(digest(at(floating, float_entry["length"])) == float_entry["sha256"] and
            aligned(arguments) == floating and aligned(floating) == peer,
            "Arguments Debug, float Display and Arguments Display order")
    opt, = [w for w in previous["witnesses"].values() if "expect_failed" in w["source_symbol"]]
    require(digest(at(opt["start"], opt["length"])) == opt["sha256"], "expect_failed witness")
    template, = [q for (p, k, a, n), q in zip(opt["fields"], opt["bindings"], strict=True)
                 if k == 2 and at(q, 2) == raw.section(20)]

    # The nearest aligned RawValue constant to JsonUnexpected's null
    # avoids two other copies embedded in longer strings or cst16.
    raw_name = raw.section(19)
    require(raw_name == b"RawValue" and raw.secs[19]["name"] == ".rodata.cst8", "RawValue constant")
    adjacent = single(2, next(symbol(error, r) for p, k, a, r in error.rels(36) if p == 38))
    require(error.secs[103]["name"] == ".rodata.cst4" and error.section(103) == at(adjacent, 4) == b"null",
            "neighboring null constant")
    hits = []
    p = -1
    while (p := data.find(raw_name, p+1)) >= 0:
        if (ro+p) % 8 == 0:
            hits.append(ro+p)
    hits.sort(key=lambda v: abs(v-adjacent))
    require(len(hits) == 3 and abs(hits[0]-adjacent) < abs(hits[1]-adjacent), "raw constant proximity")

    def core_entry(j):
        return next(symbol(runtime, r) for p, k, a, r in runtime.rels(17) if r[2] == j)
    opening = single(2, core_entry(230))
    pad = single(2, core_entry(246))
    require(runtime.section(246) == at(pad, 48) and all(pad+i in links for i in (24, 32, 40)),
            "PadAdapter table")
    sequence = b"".join(runtime.section(j) for j in (230, 231, 232, 233))
    require(at(opening, len(sequence)) == sequence, "ordered debug punctuation")
    closing = data.find(runtime.section(235), opening-ro+len(sequence))+ro
    require(opening < closing < opening+256, "next closing parenthesis")
    # Check five RIP-relative LEAs together in an independent FDE.
    punctuation = {230: opening, 231: opening+2, 232: opening+3, 235: closing, 246: pad}
    other = []
    for v in by_size[335]:
        body = at(v, 335)
        if all(body[p-3:p] == bytes.fromhex("488d05" if dest == pad else "488d35") and
               struct.pack("<i", dest-v-p-4) == body[p:p+4] for p, dest in
               ((79, opening+2), (182, opening+3), (240, pad), (280, opening), (301, closing))):
            other.append(v)
    require(len(other) == 1, "disjoint tuple punctuation")

    def resolve(v, t, field, ref):
        p, k, a, n = field
        if k == 22:
            require("RandomState" in n, "TLS role")
            return disp, "disjoint serialize_map TLS"
        if k == 4:
            for marker, dest in (("4hash", hash_fn), ("11insert_full", insert_fn),
                                 ("get_or_init_slow", slow), ("Option", option), ("map..Map", drop)):
                if marker in n:
                    return dest, "independently matched helper"
        if k == 2:
            if t is ser:
                require(ref[2] == 34 and a in (-4, 12), "empty map offsets")
                return empty, "serialize_map initializer"
            if ref[2] in (19, 20):
                return (hits[0], "nearest aligned cst8") if ref[2] == 19 else (template, "expect_failed")
            if n == sym(table, 5):
                return adapter, "JsonUnexpected Display reference"
            section, = [s[2] for s in runtime.syms if s[0] == n and s[2]]
            return punctuation[section], "disjoint core formatter data"
        if k == 9 and n == sym(runtime, 164):
            return slot(arguments), "Arguments Debug before Display"
        return single(k, n), "disjoint compiler binding"

    groups, aliases = [], defaultdict(list)
    methods, kinds = {}, {}
    choices = defaultdict(set)
    choices[2].update(hits)
    choices[9].add(slot(peer))
    choices[22].update((disp-8, disp+8))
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
        methods[v] = t, s, original, fields, slots, mapping(v, original, fields, slots)
        for name, o in sorted(units.items()):
            for candidate in o.syms:
                if candidate[1] == 2 and candidate[2] and candidate[4] == len(original) and o.symbol_bytes(candidate) == original:
                    aliases[v].append(dict(unit=name, section=candidate[2], symbol=candidate[0],
                                           same_fields=relocations(o, candidate) == fields))
    require([len(aliases[v]) for v in sorted(seeds)] == [1]*3, "source alias counts")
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
            controls.append(wrong(mapping(v, original, fields, changed)))
            alts = sorted(choices[k]-{slots[i]})
            failures = []
            for q in alts:
                changed[i] = q
                failures.append(wrong(mapping(v, original, fields, changed)))
            groups.append(dict(kind=k, name=n, address=slots[i],
                               sites=[(t, j) for t, j, x in sites[k, n] if x == slots[i]]))
            refs.append(dict(method=kinds[v, p], index=len(groups)-1, alternatives=alts,
                             wrong_alias_mismatches=failures))
        for i in range(len(original)):
            changed = bytearray(original)
            changed[i] ^= 1
            try:
                trial = mapping(v, changed, fields, slots)
            except ValueError as err:
                require(str(err) in ("compiler relocation", "compiler TLS instruction"), "nonzero source operand")
            else:
                require(wrong(trial) == 1, "source corruption")
        row = seeds[v]
        require(row["source"]["offset"] == len(sources), "source interval")
        records.append(dict(id=row["id"], start=v, length=len(code), end=v+len(code), source_symbol=s[0],
                            dependency=row["dependency"], source_sha256=digest(original), sha256=digest(code),
                            offset=len(linked), source_offset=len(sources), fields=fields, bindings=slots,
                            references=refs, before_raw_equal_bytes=sum(a == b for a, b in zip(original, target)),
                            wrong_per_reference=controls, wrong_binding_mismatches=sum(controls),
                            source_corruptions=len(original), section=s[2], source_candidates=len(aliases[v]),
                            unwind=prior["profile"](image, frames[v], t, s, links),
                            new=row["new"], start_evidence=dict(
                                method="ordered compiler bodies and complete FDE" if row["new"] else "registered FDE",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(original)
    proof = dict(compiler_candidates=aliases, prior=saved, tls=disp, map_initializer=empty,
                 vtable_display_fields=tables, arguments=[arguments, floating, peer],
                 template=template, punctuation=punctuation, tuple_witness=other,
                 tuple_witness_sha256=digest(at(other[0], 335)), aligned_literals=hits,
                 neighboring_constant=adjacent)
    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(sources),
                  linked_sha256=digest(linked), bytes=len(linked), lock_sha256=LOCK,
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  reference_groups=groups, witnesses={x["start"]: x for x in evidence}, aliases={},
                  placement_evidence=proof)
    return {"source-code.bin": sources, "linked-code.bin": linked,
            "linked-comparison.json": (json.dumps(report, indent=2, sort_keys=True)+"\n").encode()}


def main():
    require(digest((PROJECT / "Cargo.lock").read_bytes()) == LOCK, "variant probe")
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

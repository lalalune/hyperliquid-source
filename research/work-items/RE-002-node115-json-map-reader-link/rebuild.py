"""Recover MapAccess, raw visitor and error bindings in Linux x86-64 node #115."""
import argparse
from collections import defaultdict
import json
import mmap
import os
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
L = runpy.run_path(str(HERE.parent / "RE-002-node115-clap-alloc-roles-link/rebuild.py"))
TARGET, digest, require, symbol, relocations = [L[k] for k in
    ("TARGET", "digest", "require", "symbol", "relocations")]
P = runpy.run_path(str(HERE.parent / "RE-002-node115-clap-randomstate-tls-link/rebuild.py"))
check_registry, link = (P[k] for k in ("check_registry", "link"))
LOCK = "c3127e9e5bace065eef5e04dd5b74b3dee20e1a192c950c3845ac2f215628680"


def build(base, out):
    original = base / "RE-002-node115-rmp-serde-json-monomorph-census/harness"
    require(digest((original / "Cargo.lock").read_bytes()) ==
            "33242a1efdbc5f1aeb6031f04ef29de7d65bde3d3a08d8165f99703d75639811", "Wave 13")
    project = out / "w13"
    shutil.copytree(original, project, dirs_exist_ok=True)
    path = project / "lib_rj/Cargo.toml"
    old = 'serde_json = { version = "=1.0.154", features = ["raw_value"] }'
    source = path.read_text(encoding="utf-8")
    require(source.count(old) == 1, "original serde_json dependency")
    path.write_text(source.replace(old, old.replace("1.0.154", "1.0.152")), encoding="utf-8")
    shutil.copyfile(HERE / "Cargo.lock", project / "Cargo.lock")
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                    "--target", "x86_64-unknown-linux-gnu", "--manifest-path", project / "Cargo.toml",
                    "--target-dir", out / "target"], env=dict(os.environ, RUSTFLAGS="-C save-temps"),
                   check=True)
    return out / "target/x86_64-unknown-linux-gnu/release/deps"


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

    def unit(key):
        family = "serde_json" if key[0] == "j" else "hl_node115_rmp_json_lib"
        path, = directory.glob("hl_node115_rmp_json_bin-*."+family+"-*-cgu."+key[1:]+".rcgu.o.rcgu.o")
        return prior["NAME"]["Object"](path.read_bytes())

    units = {key: unit(key) for key in ("j01", "j03", "j04", "j10", "l02", "l06", "l09", "l10")}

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

    def literal(payload):
        p = data.find(payload)
        require(p >= 0 and data.find(payload, p+1) == -1, "unique literal")
        return ro+p

    number, has, key, string, fix, visitor = sorted(seeds)
    parser, errors, read, raw, lib, external, drops, fmt = units.values()
    # make_error is unique. Of the eight peer peek_invalid_type bodies,
    # the preceding one calls this copy of ParserNumber and fix_position.
    make = witness(errors, 3)
    peek = witness(lib, 1118, lambda xs: max(x for x in xs if x < make))
    require(len(evidence[-1]["candidates"]) == 8, "parser alternatives")
    require(single(9, sym(parser, 3)) == slot(number) and single(4, sym(drops, 238)) == fix, "error branch labels")
    parse = single(9, sym(read, 37))
    require("StrRead" in sym(read, 37) and "SliceRead" in sym(read, 49), "reader alias")
    require(slot(links[parse]) == parse and frames[links[parse]]["end"]-links[parse] == 619 and
            digest(at(links[parse], 619)) == "b1116896f7e5f7ff18d8470564122213279503bdac661f09354a01582600a508",
            "earlier reader link")
    invalid_slot = single(9, sym(errors, 17))
    invalid = witness(errors, 17, lambda xs: links[invalid_slot])
    require(len(evidence[-1]["candidates"]) == 2 and invalid_slot == slot(invalid), "invalid_type aliases")
    witness(errors, 21, lambda xs: single(4, sym(errors, 21)))
    require(single(9, sym(errors, 3)) == slot(make), "custom calls make_error")
    require(aligned(make) == fix and aligned(number) == single(4, sym(lib, 1016)) and
            aligned(has) == key and aligned(key) == string and aligned(string) < make,
            "ordered source sections")
    require(sym(lib, 1439) in [n for p, k, a, n in relocations(lib, method(lib, 1469))] and
            sym(lib, 1118) in [n for p, k, a, n in relocations(lib, method(lib, 2308))],
            "reader family")
    for obj, i, other in ((lib, 1439, 1433), (lib, 1469, 1479), (lib, 2308, 2314), (drops, 238, 247)):
        require(obj.section(i) == obj.section(other) and obj.rels(i) != obj.rels(other),
                "equivalent unlinked alias")

    def location(o, j):
        obj = o.section(j)
        (p, k, a, ref), = o.rels(j)
        name = o.section(ref[2])[ref[3]+a:].split(b"\0", 1)[0]
        require((p, k, len(name)) == (0, 1, int.from_bytes(obj[8:16], "little")), "location record")
        suffix = name.split(b"/serde_json-1.0.152/src/")[-1]
        require(suffix in (b"de.rs", b"read.rs"), "location path")
        path = b"/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/"+suffix
        return literal(path+b"\0"), struct.pack("<Q", len(path))+obj[16:]

    def scan(o, ids):
        labels = [location(o, i) for i in ids]
        possible = [v for v, d in links.items() if d == labels[0][0]]
        start, = [v for v in possible if all(links.get(v+i*24) == d and at(v+i*24+8, 16) == record
                  for i, (d, record) in enumerate(labels))]
        return {j: start+24*i for i, j in enumerate(ids)}

    line = scan(lib, (2962, 2964, 2966, 2968, 2970, 2972, 2974, 2976, 2990, 3086, 3094, 3096))
    # A different compiler unit owns the equivalent next_key location.
    # Require a single distinct copy between the parser and reader runs.
    reader = scan(read, tuple(range(54, 74, 2)))
    d, record = location(external, 406)
    require((d, record) == location(lib, 3086) == location(read, 84) and
            record[8:] == struct.pack("<II", 570, 9), "three increment copies")
    extern, = [f[0] for p, k, a, f in lib.rels(1469) if k == 2]
    require(any(s[0] == extern and s[2] == 406 for s in external.syms), "separate increment")
    copies = sorted(v for v, t in links.items() if d == t and at(v+8, 16) == record)
    increment, = [v for v in copies if line[3096] < v < reader[54]]
    # The Expected vtable follows the parser. Use its function address
    # before comparing the independently compiled formatting body.
    table = line[3096]+24
    (p, k, a, s), = lib.rels(3256)
    require((p, k, a, s[0]) == (24, 1, 0, sym(fmt, 273)) and
            at(table, 32) == lib.section(3256) and links[table+24] == visitor and
            all(table+i not in links for i in (0, 8, 16)), "raw visitor table")
    require([q for q, v in links.items() if v == visitor] == [table+24], "unique formatter slot")
    (p, k, a, msg), = fmt.rels(273)
    require(any(s[0] == msg[0] and s[2] == 11 for s in raw.syms), "literal owner")
    text = raw.section(11)
    require(text == b"raw value" and raw.secs[11]["flags"] == 2, "nonmergeable raw message")
    prefix = text+b" was not emitted"
    marker = literal(prefix+text)+len(prefix)
    require(at(marker, len(text)) == text and data.count(text) == 2, "separate raw value literal")

    def resolve(v, t, field, ref):
        p, k, a, n = field
        if k == 2:
            if v == visitor:
                return marker, "distinct raw value literal"
            if n == extern:
                return increment, "separate read.rs location"
            if ref[2] == 3256:
                return table, "Expected vtable following de.rs"
            require(ref[2] == 3086, "parser Location")
            return line[3086], "ordered read.rs Location"
        if k == 4 and n == sym(lib, 1439):
            return has, "registered has_next_key and next_key order"
        if k == 4 and n == sym(lib, 1118):
            return peek, "preceding peek_invalid_type"
        return single(k, n), "disjoint make_error, peek_invalid_type or custom"

    groups, aliases = [], defaultdict(list)
    methods, kinds = {}, {}
    choices = defaultdict(set)
    choices[2].update(copies)
    choices[2].update(line.values())
    choices[2].update(reader.values())
    choices[2].add(marker-len(prefix))
    choices[4].update(evidence[1]["candidates"])
    choices[9].update(slot(v) for v in evidence[2]["candidates"])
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
                    aliases[v].append(dict(unit=name, section=candidate[2], symbol=candidate[0],
                                           same_fields=relocations(o, candidate) == fields))
    require([len(aliases[v]) for v in sorted(seeds)] == [1, 2, 2, 2, 2, 2], "source alias counts")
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
                require(str(err) == "compiler relocation", "nonzero source operand")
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
                                method="Expected vtable and complete FDE" if row["new"] else "registered FDE",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(original)
    proof = dict(compiler_candidates=aliases, parser=line, reader=reader, external=increment,
                 location_candidates=copies, vtable=table, formatter=visitor, text=marker,
                 earlier_str_read=links[parse], invalid_type=invalid)
    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(sources),
                  linked_sha256=digest(linked), bytes=len(linked), lock_sha256=LOCK,
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  reference_groups=groups, witnesses={x["start"]: x for x in evidence}, aliases={},
                  placement_evidence=proof)
    return {"source-code.bin": sources, "linked-code.bin": linked,
            "linked-comparison.json": (json.dumps(report, indent=2)+"\n").encode()}


def main():
    require(digest((HERE / "Cargo.lock").read_bytes()) == LOCK, "serde_json 1.0.152 probe")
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

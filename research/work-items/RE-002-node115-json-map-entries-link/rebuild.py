"""Link serde_json map entry writers in Linux x86-64 node #115."""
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
PROJECTS = [
    (5, "w5_serde_http", "11baa9c755ed377b6f9317947fc3c5c4cc6c20a25037dd7af01aec3eb3b41f59"),
]


def project(base, wave, name):
    return base / f"RE-002-node115-thinlto-wave{wave}-census" / name


def build(base, out):
    for wave, name, sha in PROJECTS:
        path = project(base, wave, name)
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                        "--target", "x86_64-unknown-linux-gnu", "--manifest-path", path / "Cargo.toml",
                        "--target-dir", out], env=dict(os.environ, RUSTFLAGS="-C save-temps"), check=True)
    return out / "x86_64-unknown-linux-gnu/release/deps"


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

    units = {
        "http": unit(directory, "thinlto_w5_serde_http-*.thinlto_w5_serde_http.*-cgu.13.rcgu.o"),
        "rmp": unit(directory, "thinlto_w5_serde_http-*.thinlto_w5_serde_http.*-cgu.05.rcgu.o"),
    }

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
    got, got_data = section(b".got")

    def slot(q):
        x, = [p for p, dest in links.items() if dest == q and got <= p < got+len(got_data)]
        return x


    def prior_data(key, sha, sha_code):
        root = base / ("RE-002-node115-"+key)
        info, code = (root / "census.json").read_bytes(), (root / "bodies.bin").read_bytes()
        require(digest(info) == sha and digest(code) == sha_code, key)
        saved[key] = (sha, sha_code)
        return json.loads(info), code

    saved = {}
    rows = {}
    meta, newer = prior_data("thinlto-wave5-census",
                             "0de4e72f8d17d30fb6ec964e2b24b36417ee81dd0fc2f6dfc2be05a336433f0b",
                             "20e3f60076cbb65eb5865876baddaa6ac937238d5cb2a11fccbeff0489430a54")
    rows.update({r["start"]: (r, newer) for r in meta["records"]})
    require(len(seeds) == 2, "writer group")
    for v, seed in seeds.items():
        o = units[seed["unit"]]
        s = method(o, seed["section"])
        r, code = rows[v]
        i = r["source_offset"]
        require(s[0] == r["symbol"] and r["end"]-v == s[4] and code[i:i+s[4]] == o.symbol_bytes(s)
                and [(x["offset"], x["kind"], x["addend"]) for x in r["relocations"]] ==
                [(p, k, a) for p, k, a, n in relocations(o, s)], "prior compiler evidence")


    def decode(v):
        b = at(v, frames[v]["end"]-v)
        evidence.append(dict(start=v, length=len(b), credited=False, sha256=digest(b)))
        return {i.address-v: i for i in prior["MD"].disasm(b, v)}

    def rip(op):
        require("rip" in op.op_str and op.disp_size == 4, "RIP-relative reference")
        return op.address+op.size+op.disp

    def direct(op):
        require(op.mnemonic == "call" and op.bytes[0] == 0xe8, "direct call")
        return op.operands[0].imm

    def dispatch(v, ops, p):
        op = ops[p]
        require(op.mnemonic == "lea" and op.op_str.startswith("rcx, [rip"), "dispatch load")
        q = rip(op)
        edges = [q+x for x in struct.unpack("<6i", at(q, 24))]
        require(ro <= q <= ro+len(data)-24 and len(set(edges)) == 6
                and all(x-v in ops for x in edges), "six internal destinations")
        return dict(table=q, edges=edges)

    def location(obj, index, slot, src, dst):
        (offset, k, a, r), = obj.rels(index)
        n, line, col = struct.unpack_from("<QII", obj.section(index), 8)
        text = obj.section(r[2])[r[3]+a:r[3]+a+n]
        size, l, c = struct.unpack("<QII", at(slot+8, 16))
        require((offset, k, l, c) == (0, 1, line, col) and len(text) == n and text.endswith(src)
                and at(links[slot], size).endswith(dst), "source Location")
        return dict(address=slot, line=line, column=col, source_length=n, node_length=size)

    http, rmp = units["http"], units["rmp"]
    vec = 0x159ce70
    native = decode(vec)
    table = dispatch(vec, native, 45)
    writer, = {direct(native[p]) for p in (275, 480, 638)}
    reserve, = {direct(native[p]) for p in (679, 712, 754, 802, 1015, 1269, 1299, 1332, 1365,
                                          1407, 1446, 1482, 1518, 1551, 1584, 1620, 1659, 1696)}
    require(reserve in by_size[142] and writer in by_size[552], "JSON helpers")
    adjacent = decode(0x159ca40)
    require(direct(adjacent[105]) == writer and all(direct(adjacent[p]) == reserve
            for p in (265, 304, 337, 382)), "JSON peer calls")
    message, loc, unreachable = [rip(adjacent[p]) for p in (212, 219, 231)]
    require(at(message, 40) == http.section(762) and links[unreachable] in by_size[18],
            "panic text and slot")
    key = location(http, 806, loc, b"/serde_json-1.0.154/src/ser.rs", b"/z_vendor/serde_json/src/ser.rs")
    require((key["line"], key["column"]) == (641, 42), "JSON key coordinates")
    reserve_file = (base / "RE-002-node115-sort-reverse-link/linked-code.bin").read_bytes()
    require(digest(reserve_file) == "e7924cb6c81f438c09550fff3e2aa2b10900c26d7186162ac3900592c6d6d8ca"
            and reserve_file[852:994] == at(reserve, 142), "reserve code")
    evidence.append(dict(start=reserve, length=142, credited=False, sha256=digest(at(reserve, 142))))
    options = [s for s in http.syms if s[1] == 2 and s[2] == 226]
    require(len(options) == 2 and all("format_escaped_str_contents" in s[0] for s in options),
            "contents aliases")
    s = options[0]
    source = http.symbol_bytes(s)
    fields = relocations(http, s)
    raw = at(writer, len(source))
    slots = [writer+p-a+struct.unpack_from("<i", raw, p)[0] for p, k, a, n in fields]
    require(len(source) == 552 and link(writer, source, fields, slots) == raw
            and {q for f, q in zip(fields, slots) if f[1] == 4} == {reserve}, "string contents")
    evidence.append(dict(start=writer, length=len(raw), credited=False, source_sha256=digest(source),
                         sha256=digest(raw), source_symbols=[x[0] for x in options], fields=fields, bindings=slots))

    # The first MessagePack Value method switches writers during a
    # buffered map. The other always uses the second writer.
    first = 0x531c260
    a = decode(first)
    second = direct(a[603])
    b = decode(second)
    t1 = dispatch(first, a, 51)
    t2 = dispatch(second, b, 51)
    require(t1["table"]+24 == t2["table"] and second in by_size[1550], "paired dispatch")
    outer, = {direct(a[p]) for p in (225, 480)}
    inner, = {direct(b[p]) for p in (217, 465, 531)}
    require(outer in by_size[1201] and inner in by_size[650] and direct(a[547]) == inner,
            "external and buffered strings")
    pack = (base / "RE-002-node115-rmp-encode-link/linked-code.bin").read_bytes()
    require(digest(pack) == "a42883f07295ea15c559b7c35269bf519b1796472a69b75de126487b7dffe2b3",
            "MessagePack linked helpers")
    for v, offset, n in ((outer, 30522, 1201), (inner, 29872, 650)):
        code = at(v, n)
        require(code == pack[offset:offset+n], "linked write_str")
        evidence.append(dict(start=v, length=n, credited=False, sha256=digest(code)))
    where, panic = rip(a[1206]), rip(a[1213])
    require(where == rip(b[1465]) and panic == rip(b[1472]) and links[panic] in by_size[25],
            "checked addition pair")
    count = location(rmp, 382, where, b"/rmp-serde-1.3.0/src/encode.rs", b"/z_vendor/rmp-serde/src/encode.rs")
    require((count["line"], count["column"]) == (525, 17), "rmp-serde coordinates")

    def writes(j):
        return [n for p, k, a, n in relocations(rmp, method(rmp, j)) if "9write_str" in n]

    x, y = writes(245)
    require(x != y and writes(269) == [x, x, y] and writes(279) == [y, y, y], "compiler string roles")
    placement = dict(json=dict(value=vec, writer=writer, reserve=reserve, table=table,
                               message=message, location=key, panic=unreachable),
                     messagepack=dict(first=first, second=second, outer=outer, inner=inner,
                                      dispatch=[t1, t2], location=count, panic=panic))
    def resolve(v, obj, field, r):
        p, k, a, n = field
        require(a == -4, "PC addend")
        if obj is http:
            if k == 4 and "do_reserve_and_handle" in n:
                return reserve, "two external reserve users"
            if k == 4:
                require(r[2] in (226, 353), "JSON method")
                return (writer if r[2] == 226 else vec), "JSON dispatch"
            if k == 2:
                require(r[2] in (762, 806), "JSON data")
                return (message if r[2] == 762 else loc), "JSON panic data"
            require(k == 9 and "9panicking5panic" in n, "panic")
            return unreachable, "JSON panic"
        if k == 4 and n in (x, y):
            return (outer if n == x else inner), "MessagePack writer role"
        if k == 4:
            require(r[2] in (269, 279), "Value method")
            return (first if r[2] == 269 else second), "paired Value dispatch"
        if k == 2:
            require(r[2] == 382, "counter Location")
            return where, "rmp-serde count"
        require(k == 9 and "panic_const_add_overflow" in n, "overflow panic")
        return panic, "addition panic"

    methods, groups, kinds, aliases = {}, [], {}, defaultdict(list)
    choices = defaultdict(set)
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
                    require([(p, k, a, n.split("17h")[0]) for p, k, a, n in candidate_fields] ==
                            [(p, k, a, n.split("17h")[0]) for p, k, a, n in fields], "alias field roles")
                    aliases[v].append(dict(unit=name, section=candidate[2], symbol=candidate[0],
                                           same_fields=relocations(o, candidate) == fields))
    require([len(aliases[v]) for v in sorted(seeds)] == [1, 2], "source alias counts")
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
                            dependency=row["dependency"], source_sha256=digest(original), sha256=digest(code),
                            offset=len(linked), source_offset=len(sources), fields=fields, bindings=slots,
                            references=refs, before_raw_equal_bytes=sum(a == b for a, b in zip(original, target)),
                            wrong_per_reference=controls, wrong_binding_mismatches=sum(controls),
                            source_corruptions=len(original), section=s[2], source_candidates=len(aliases[v]),
                            unwind=prior["profile"](image, frames[v], t, s, links),
                            new=row["new"], start_evidence=dict(
                                method="Wave 5 map entries",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(original)
    # Reconcile the independent external-slot packet only after both
    # complete compiler bodies and bindings have been reconstructed.
    ext = base / "RE-002-node115-thinlto-external-slots-link"
    log, data = (ext / "linked-comparison.json").read_bytes(), (ext / "linked-code.bin").read_bytes()
    require(digest(log) == "ebfa03a959d9bf31eb5b3004c84bdbec13d8de3650bcf5c1a914fb238b24de51"
            and digest(data) == "c5c6a286fc3986fe0bcd1b4c12646a603a7099b5b8bf33955bb92a252474ee43", "external slots")
    older = json.loads(log)
    require(older["target_sha256"] == TARGET, "slot target")
    previous = {}
    for row in older["records"]:
        v = row["start"]
        if v not in methods:
            continue
        obj, s, src, fields, slots, complete = methods[v]
        i = row["source_offset"]
        partial = data[i:i+len(complete)]
        retain = row["placed"]
        require(row["id"] == seeds[v]["id"] and row["end"] == v+len(complete)
                and digest(src) == row["unlinked_sha256"] and digest(partial) == row["source_body_sha256"]
                and digest(complete) == row["target_body_sha256"], "external slot body")
        require([p for p, k, a, n in fields if p not in retain] == [r["offset"] for r in row["relocations"]],
                "remaining slot geometry")
        independent = bytearray(src)
        for p in retain:
            independent[p:p+4] = complete[p:p+4]
        require(partial == independent and sum(x == y for x, y in zip(partial, complete)) == row["after"],
                "previous slots agree")
        previous[v] = dict(before=row["before"], after=row["after"], placed=retain, sha256=digest(partial))
    require(sorted(r["placed"] for r in previous.values()) == [[226], [236]],
            "earlier panic placements")
    proof = dict(compiler_candidates=aliases, prior=saved, placements=placement, prior_slots=previous)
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
    for wave, name, sha in PROJECTS:
        require(digest((project(base, wave, name) / "Cargo.lock").read_bytes()) == sha, "locked project")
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

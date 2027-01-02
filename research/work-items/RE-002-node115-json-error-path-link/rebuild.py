"""Link serde_path_to_error and serde formatting helpers in Linux x86-64 node #115."""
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
LOCK = "b1aaa7e1ddb363fae33e63e4f2045a2d4c84d111fb97eaa6a89b14790806f60c"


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
        path, = sorted(root.glob(pattern))
        return prior["NAME"]["Object"](path.read_bytes())

    def cgu(name):
        return unit(directory, "json_path_check-*."+name+"-*-cgu.0.rcgu.o.rcgu.o")
    path, serde, runtime = (cgu(name) for name in ("serde_path_to_error", "serde", "core"))
    units = {"p": path, "serde": serde}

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

    # One contiguous FDE sequence has these compiler lengths.
    # Two disjoint code bodies inside that sequence check the alignment.
    order = (4, 13, 11, 9, 15, 17, 19, 21, 23, 25)
    lengths = {j: method(path, j)[4] for j in order}
    chains = []
    for start, f in frames.items():
        if f["end"]-start != lengths[4]:
            continue
        cursor = start
        layout = {}
        for j in order:
            if cursor not in frames or frames[cursor]["end"]-cursor != lengths[j]:
                break
            layout[j] = cursor
            cursor = aligned(cursor)
        else:
            chains.append(layout)
    starts, = chains
    witness(path, 11, lambda xs: starts[11])
    witness(path, 21, lambda xs: starts[21])
    pad = witness(runtime, 45)
    write = witness(runtime, 54)
    earlier("ordered-value", "Value$GT$11deserialize")
    numeric = earlier("error-adapters", "JsonUnexpected")
    point = witness(serde, 16)
    decimal = evidence[-1]
    string = witness(serde, 4)
    char, = [links[p+8] for p, q in links.items() if q == string and p+8 in links]
    require(aligned(char) == string and sorted([char]+[v for j, v in starts.items() if j not in (11, 21)])
            == sorted(seeds), "all measured starts")

    # All nine compiler-relative jump targets and two adjacent
    # punctuation sections must agree in one read-only data range.
    targets = []
    for i, (p, k, a, r) in enumerate(path.rels(6)):
        require((p, k, r[2]) == (4*i, 2, 4) and 0 <= a-p < lengths[4], "jump table entry")
        targets.append(starts[4]+a-p)
    require(path.section(6) == bytes(36) and len(targets) == 9 and
            path.section(27)+path.section(29) == b".?", "jump table extent")
    positions = []
    for p in range((-ro) % 4, len(data)-37, 4):
        if struct.unpack_from("<i", data, p)[0] + p+ro == targets[0]:
            blob = b"".join(struct.pack("<i", t-p-ro) for t in targets)
            if blob+path.section(27)+path.section(29) == data[p:p+38]:
                positions.append(ro+p)
    table, = positions

    # Two copies of the bracketed number template exist. Only one
    # immediately follows JsonUnexpected's floating-point template.
    number = next(q for (p, k, a, n), q in zip(numeric["fields"], numeric["bindings"]) if p == 254)
    sample = b"\x10floating point `\xc0\x01`\0"
    require(at(number, len(sample)) == sample, "JsonUnexpected template")
    bracket = number+len(sample)
    data_section = path.section(28)
    require(at(bracket, 6) == data_section[2:] and data.count(data_section[2:]) == 2, "bracket template")
    template, = {q for (p, k, a, n), q in zip(decimal["fields"], decimal["bindings"])
                 if k == 2 and at(q, 2) == data_section[:2]}
    require(decimal["start"] == point, "decimal template witness")
    bracket_aliases = [ro+data.find(data_section[2:]), ro+data.rfind(data_section[2:])]
    pointers = {j: starts[j] for j in (9, 11, 13, 15, 17, 21, 23)}
    pointers.update({6: table, 27: table+36, 29: table+37})

    def resolve(v, t, field, ref):
        p, k, a, n = field
        require(t is path and k in (2, 4, 9) and a == -4, "path references")
        if k == 9 and ref[2] == 19:
            return slot(starts[19]), "grow_one GOT"
        if k in (2, 4):
            if ref[2] == 28:
                require(ref[3] in (0, 2), "template offset")
                return (template, "decimal formatter") if not ref[3] else (bracket, "adjacent brackets")
            if ref[2] in pointers:
                return pointers[ref[2]], "ordered path data and code"
        if k == 9 and n in (sym(runtime, 45), sym(runtime, 54)):
            return slot(pad if n == sym(runtime, 45) else write), "unique core formatter slot"
        require(sites[k, n], "missing "+n)
        return single(k, n), "disjoint compiler binding"

    groups, aliases = [], defaultdict(list)
    methods, kinds = {}, {}
    choices = defaultdict(set)
    choices[2].update(bracket_aliases)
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
    require([len(aliases[v]) for v in sorted(seeds)] == [1]*9, "source alias counts")
    # Intermediate bodies are checked after all placements have
    # already been selected from independent data and callees.
    grow = starts[19]
    obj, s, raw, fields, slots, final = methods[grow]
    old = (base / "RE-002-node115-sysroot-residual-census/bodies.bin").read_bytes()[843478:843516]
    mid = (base / "RE-002-node115-sysroot-peer-relocations/placed.bin").read_bytes()[1345114:1345152]
    require(digest(old) == "5da4c21cd72c827beb3cc8eb40e132a2d2e5b95c43dc5ffdca76e37c5e46f124"
            and old == raw, "original sysroot body")
    require(digest(mid) == "2f0b08b063a3443eb6035f98ae2f432a33f48f5a0a6c456ea2772121d0c0a475"
            and mid == link(grow, raw, fields[1:], slots[1:]), "partial sysroot placement")
    require(link(grow, mid, fields[:1], slots[:1]) == final, "remaining grow_amortized call")
    peer = dict(v=grow, old_sha256=digest(old), peer_sha256=digest(mid),
                peer_equal=sum(a == b for a, b in zip(mid, final)), final_sha256=digest(final))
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
                                method="write_str vtable" if v == char else "unique ten-FDE sequence",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(original)
    proof = dict(compiler_candidates=aliases, prior=saved, starts=starts,
                 char=char, writer=string, table=table, dispatch=targets, template=template,
                 number=number, bracket=bracket, bracket_candidates=bracket_aliases, peer=peer)
    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(sources),
                  linked_sha256=digest(linked), bytes=len(linked), lock_sha256=LOCK,
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  reference_groups=groups, witnesses={x["start"]: x for x in evidence}, aliases={},
                  placement_evidence=proof)
    return {"source-code.bin": sources, "linked-code.bin": linked,
            "linked-comparison.json": (json.dumps(report, indent=2)+"\n").encode()}


def main():
    require(digest((PROJECT / "Cargo.lock").read_bytes()) == LOCK, "JSON path probe")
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

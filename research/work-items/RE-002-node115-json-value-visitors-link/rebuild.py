"""Link serde_json Value visitor and error paths in Linux x86-64 node #115."""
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
        path, = sorted(root.glob(pattern))
        return prior["NAME"]["Object"](path.read_bytes())

    units = {
        "http": unit(directory, "thinlto_w5_serde_http-*.thinlto_w5_serde_http.*-cgu.13.rcgu.o"),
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
    require(len(seeds) == 7, "visitor group")
    for v, seed in seeds.items():
        o = units[seed["unit"]]
        s = method(o, seed["section"])
        if seed["new"]:
            require(v not in rows and seed["section"] == 228, "separate invalid_type")
            continue
        r, code = rows[v]
        i = r["source_offset"]
        require(s[0] == r["symbol"] and r["end"]-v == s[4] and code[i:i+s[4]] == o.symbol_bytes(s)
                and [(x["offset"], x["kind"], x["addend"]) for x in r["relocations"]] ==
                [(p, k, a) for p, k, a, n in relocations(o, s)], "prior compiler evidence")


    http = units["http"]
    decoded = {}

    def decode(v):
        if v not in decoded:
            b = at(v, frames[v]["end"]-v)
            evidence.append(dict(start=v, length=len(b), credited=False, sha256=digest(b)))
            decoded[v] = {i.address-v: i for i in prior["MD"].disasm(b, v)}
        return decoded[v]

    def rip(op):
        require("rip" in op.op_str and op.disp_size == 4, "RIP-relative instruction")
        return op.address+op.size+op.disp

    def call(ops, p):
        i = ops[p]
        require(i.mnemonic == "call" and i.bytes[0] == 0xe8, "direct call")
        return i.operands[0].imm

    # Verify three previously placed serde_json methods and recover
    # each unique GOT slot from its entire disjoint body.
    def helper(folder, sha, offset, length):
        code = (base / ("RE-002-node115-json-"+folder+"-link") / "linked-code.bin").read_bytes()
        require(digest(code) == sha, "independent helper")
        raw = code[offset:offset+length]
        v, = [q for q in by_size[length] if at(q, length) == raw]
        evidence.append(dict(start=v, length=length, sha256=digest(raw), credited=False,
                             source_offset=offset, packet=folder, packet_sha256=sha))
        return slot(v)

    previous = "9bb49cefbc26156b20623dd6082030921a778ee8c16961d0687c6c239495374c"
    unexpected = helper("error-tables", previous, 0, 142)
    invalid_type = helper("error-tables", previous, 2975, 94)
    invalid_value = helper("numeric", "67e58637fd07f9de777a1a11e5cc6318e60dd3a8e034b1404dcbd974fdbea118", 2954, 94)
    require(invalid_type+8 == unexpected == invalid_value-8, "three adjacent slots")
    for addr, msg in ((invalid_type, b"invalid type: "), (invalid_value, b"invalid value: ")):
        v = links[addr]
        op, = [i for i in prior["MD"].disasm(at(v, 94), v) if i.address-v == 72]
        require(at(rip(op), 1+len(msg)) == bytes([len(msg)])+msg, "error literal")

    # Match each candidate vtable to the exact compiler layout including
    # its dynamic function pointer. The formatter names the expected type.
    for j in (752, 754):
        (p, k, a, ref), = http.rels(j)
        require((p, k, a) == (24, 1, 0) and "Expected$GT$3fmt" in symbol(http, ref)
                and len(http.section(j)) == 32, "Expected trait layout")
    expected = {}
    rel, region = section(b".data.rel.ro")

    def size(table):
        f = links.get(table+24)
        if f not in frames or not rel <= table <= rel+len(region)-32:
            return None
        n = frames[f]["end"]-f
        if n in (25, 51) and at(table, 24) == http.section(752 if n == 25 else 754)[:24]:
            return n
        return None

    def label(table):
        n = size(table)
        if not n:
            return None
        v = links[table+24]
        ops = decode(v)
        if n == 51:
            if 28 not in ops or "rip" not in ops[28].op_str:
                return None
            lit = rip(ops[28])
            return "hex" if b"hex string or byte array" in at(lit, 65) else None
        if 11 not in ops or ops[11].mnemonic != "lea" or 18 not in ops or ops[18].mnemonic != "mov":
            return None
        length = ops[18].operands[1].imm
        if length not in (3, 5):
            return None
        name = at(rip(ops[11]), length)
        return name.decode() if name in (b"u64", b"usize") else None

    def run(table):
        first, last = table, table
        while size(first-32):
            first -= 32
        while size(last+32):
            last += 32
        return first, last, 1+(last-first)//32

    def copies(function):
        return sorted(t-24 for t, u in links.items() if u == function and size(t-24))

    def require_table(table, j):
        require(size(table) == (25 if j == 752 else 51), "matching table")
        require(at(table, 32) == http.section(j), "pre-relocation vtable image")
        rebuilt = http.section(j)[:24]+struct.pack("<Q", links[table+24])
        expected[table] = dict(section=j, function=links[table+24], label=label(table), run=run(table),
                               relocated_sha256=digest(rebuilt))

    def numbers(first, tags):
        # The Value cluster has both integer formatters in the five
        # neighboring slots. Locate every other copy of the exact thunk.
        pair = {}
        for tag in tags:
            near, = [q for q in range(first-160, first+161, 32) if label(q) == tag]
            function = links[near+24]
            candidates = copies(function)
            # The isolated u64/usize pair supplies invalid_value. The
            # longest run of other visitor thunks supplies the imported
            # Expected reference. Record all competing table addresses.
            isolated, = [q for q in candidates if run(q)[2] == 2 and label(run(q)[0]) == "u64"
                         and label(run(q)[1]) == "usize"]
            lengths = {q: run(q)[2] for q in candidates}
            longest, = [q for q, n in lengths.items() if n == max(lengths.values())]
            require(len({near, longest, isolated}) == 3, "distinct vtable runs")
            for q in candidates:
                require_table(q, 752)
            pair[tag] = dict(local=near, imported=longest, isolated=isolated, lengths=lengths)
        return pair

    placements = {}
    choices = defaultdict(set)
    groups_by_anchor = {}
    for neighbor, consumer, other, extra in ((0x14ff280, 0x157af30, 0x158f890, True),
                                            (0x4d518c0, 0x4e27560, 0x4ed3cb0, False)):
        # These three external functions identify the error path,
        # visitor, Value drop, deallocator, unwind and cleanup references.
        n, c, h = [decode(v) for v in (neighbor, consumer, other)]
        invalid, drop = call(n, 186), call(n, 151)
        unwind, cleanup = call(n, 234), rip(n[239])
        free = rip(h[283])
        require(seeds[invalid]["length"] == 57 and drop == call(n, 226) == call(c, 1298 if extra else 1233)
                and frames[drop]["end"]-drop in (417, 529) and unwind == call(h, 435)
                and free == rip(h[426]) == rip(c[107]) == rip(c[555])
                and cleanup == rip(c[4030 if extra else 3880]), "cleanup and deallocation")
        require(at(unwind, 2) == b"\xff\x25" and links[cleanup] in by_size[20]
                and links[free] in by_size[165], "common external operands")
        visitor = call(h, 259)
        ops = decode(visitor)
        require(visitor in by_size[264] and links[rip(ops[135])] in by_size[496]
                and call(ops, 207) in by_size[82], "hex visitor")
        hex_table = rip(ops[191])
        require(label(hex_table) == "hex", "hex Expected")
        tables = copies(links[hex_table+24])
        anchor = rip(n[171])
        distance = min(abs(t-anchor) for t in tables)
        first, = [t for t in tables if abs(t-anchor) == distance]
        require(distance <= 256, "neighboring Expected table")
        for table in tables:
            require_table(table, 754)
        roles = numbers(first, ("u64", "usize") if extra else ("u64",))
        text, u = [call(c, p) for p in ((817, 1885) if extra else (820, 1754))]
        require(text == call(c, 1131 if extra else 1136) == call(c, 1529 if extra else 1467)
                and u == call(c, 1975 if extra else 1847) == call(c, 2065 if extra else 1940)
                and text == invalid+64 and u == text+192, "visitor family")
        assignments = {invalid: "invalid", text: "hex", u: "u64"}
        if extra:
            alias = call(c, 1794)
            require(alias == u+224, "second unsigned form")
            assignments[alias] = "usize"
        saved_group = dict(neighbor=neighbor, caller=consumer, hex_caller=other, initial_table=anchor,
                           expected=first, visitor_table=hex_table, visitor=visitor, unsigned=roles,
                           invalid=invalid, drop=drop, free=free, unwind=unwind, cleanup=cleanup,
                           assignments=assignments)
        groups_by_anchor[neighbor] = saved_group
        for dst, tag in assignments.items():
            placements[dst] = neighbor, tag
    require(placements.keys() == seeds.keys(), "all visitor assignments")
    choices[2].update(expected)
    choices[9].update((unexpected, invalid_type, invalid_value))

    def resolve(v, obj, field, r):
        p, k, a, name = field
        require(a == -4, "PC addend")
        key, tag = placements[v]
        cohort = groups_by_anchor[key]
        if k == 9:
            if "10unexpected" in name:
                return unexpected, "Value::unexpected"
            if "12invalid_type" in name:
                return invalid_type, "invalid type message"
            if "13invalid_value" in name:
                return invalid_value, "invalid value message"
            if "panic_in_cleanup" in name:
                return cohort["cleanup"], "two cleanup sites"
            require(name == "_rjem_sdallocx", "deallocator")
            return cohort["free"], "four deallocation sites"
        if k == 4:
            if r[2] == 228:
                return cohort["invalid"], "neighboring invalid_type"
            if r[2] == 500:
                return cohort["drop"], "three drop calls"
            if "9visit_str" in name:
                return cohort["visitor"], "hex visitor call"
            require(name == "_Unwind_Resume", "Unwind resume")
            return cohort["unwind"], "shared unwind"
        require(k == 2, "vtable")
        if r[2] == 754:
            return cohort["expected"], "nearest equivalent visitor vtable"
        require((p, r[2]) in ((69, 0), (108, 752), (165, 752)), "unsigned vtable site")
        style = {69: "imported", 108: "local", 165: "isolated"}[p]
        return cohort["unsigned"][tag][style], "Expected per-use "+style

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
                    require([(p, k, a, n.split("17h")[0]) for p, k, a, n in candidate_fields] ==
                            [(p, k, a, n.split("17h")[0]) for p, k, a, n in fields], "alias field roles")
                    aliases[v].append(dict(unit=name, section=candidate[2], symbol=candidate[0],
                                           same_fields=relocations(o, candidate) == fields))
    require([len(aliases[v]) for v in sorted(seeds)] == [1]*7, "source alias counts")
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
                                method="Wave 5 Value visitors and neighboring calls",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(original)
    # Reconcile the independent external-slot packet only after all seven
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
    require(sorted(r["placed"] for r in previous.values()) == [[84, 155, 177, 185]]*2+[[202, 208]]*3,
            "earlier external placements")
    folded = {}
    for v, row in seeds.items():
        if row["section"] != 336:
            continue
        obj, s, src, fields, slots, complete = methods[v]
        a, b = [next(i for i, item in enumerate(fields) if item[0] == p) for p in (108, 165)]
        require(fields[a][3] == fields[b][3] and slots[a] != slots[b]
                and links[slots[a]+24] == links[slots[b]+24], "two equivalent vtable copies")
        rejected = []
        for i, j in ((a, b), (b, a)):
            fixed = slots.copy()
            fixed[i] = fixed[j]
            diffs = sum(x != y for x, y in zip(link(v, src, fields, fixed), complete))
            require(diffs, "coalesced copy must differ")
            rejected.append(diffs)
        folded[v] = dict(sites=[108, 165], compiler_symbol=fields[a][3],
                         target_copies=[slots[a], slots[b]], coalesced_differences=rejected)
    require(len(folded) == 3, "vtable controls")
    proof = dict(compiler_candidates=aliases, prior=saved, prior_slots=previous, groups=groups_by_anchor,
                 assignments=placements, visitor_tables=expected, split_symbols=folded, unexpected=unexpected,
                 invalid_type=invalid_type, invalid_value=invalid_value)
    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(sources),
                  linked_sha256=digest(linked), bytes=len(linked), locks=PROJECTS,
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  reference_groups=groups, witnesses=evidence, aliases={},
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

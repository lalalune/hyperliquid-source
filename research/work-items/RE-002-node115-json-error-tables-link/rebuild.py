"""Rebuild node #115 serde_json error records, dispatch tables and helpers."""
import argparse
from collections import defaultdict
import json
import mmap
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
PROBE = HERE.parent / "RE-002-node115-json-randomstate-drop-link"
build = runpy.run_path(str(PROBE / "rebuild.py"))["build"]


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
        path, = sorted(directory.glob("thinlto_w5_serde_http-*.serde_json-*-cgu."+key+".rcgu.o.rcgu.o"))
        return path, prior["NAME"]["Object"](path.read_bytes())

    units = {str(i).zfill(2): unit(str(i).zfill(2))[1] for i in range(12)}

    def method(obj, i):
        s, = [s for s in obj.syms if s[1] == 2 and s[2] == i]
        return s

    evidence = []
    sites = defaultdict(list)
    decoder = L["cs"].Cs(L["cs"].CS_ARCH_X86, L["cs"].CS_MODE_64)

    def witness(unit, index, expected=None):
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

    # Disjoint exact #115 packets supply the imports and shared Rust
    # slots. Check source and linked slices before taking each role.
    def anchor(label, addr):
        folder = base / ("RE-002-node115-clap-"+label+"-link")
        report = json.loads((folder / "linked-comparison.json").read_bytes())
        require(report["target_sha256"] == TARGET, "anchor digest")
        row, = [r for r in report["records"] if r["start"] == addr]
        n, off = row["length"], row["offset"]
        start = row.get("source_offset", off)
        src = (folder / "source-code.bin").read_bytes()[start:start+n]
        code = (folder / "linked-code.bin").read_bytes()[off:off+n]
        require(digest(src) == row["source_sha256"] and digest(code) == row["sha256"] and
                code == body(addr) == apply(addr, src, row["fields"], row["bindings"]), "anchor")
        evidence.append(dict(packet=folder.name, start=addr, id=row["id"], length=n,
                             source_sha256=digest(src), sha256=digest(code), credited=False))
        for (p, k, a, name), q in zip(row["fields"], row["bindings"], strict=True):
            if k == 9:
                sites[k, name].append((addr, p, q))

    for label, addr in (("parser-bindings", 0x164b9b0), ("default-errors", 0x165b410),
                        ("usage", 0x1660990), ("usage", 0x16635b0), ("drop-and-btree", 0x1640b80)):
        anchor(label, addr)

    def sysroot(name):
        path, = sorted(directory.glob("thinlto_w5_serde_http-*."+name+"-*.rcgu.o"))
        return prior["NAME"]["Object"](path.read_bytes())

    std, core = sysroot("std"), sysroot("core")
    obj = units["02"]
    usize = witness(std, 574)
    io = witness(std, 653)
    debug = witness(core, 189)
    impl = witness(obj, 22)
    error_code_pc, = [v for v,r in seeds.items() if r["section"] == 34]
    custom = witness(obj, 32, error_code_pc-((method(obj, 32)[4]+15) & ~15))
    unexpected = witness(obj, 38)
    number = witness(units["01"], 3)

    def single(k, name):
        q, = {q for _, _, q in sites[k, name]}
        return q

    def aligned(v):
        return (frames[v]["end"]+15) & ~15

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

    # One merged run of 27 compiler literals. The table before it
    # has a second, independent check using all 25 PC32 relocations.
    literals = [40, 41, 45, 69, *range(82, 105)]
    text = b"".join(obj.section(i) for i in literals)
    string_base = locate(text)
    addresses = {}
    cursor = string_base
    for i in literals:
        addresses[i] = cursor
        cursor += len(obj.section(i))

    def jump_table(unit, section_id, start):
        raw = unit.section(section_id)
        records = unit.rels(section_id)
        require(len(records)*4 == len(raw) and raw == bytes(len(raw)), "jump table")
        values = []
        bounds = {i.address for i in decoder.disasm(
            unit.symbol_bytes(method(unit, records[0][3][2])), 0)}
        for p, k, a, ref in records:
            require(p == len(values)*4 and k == 2 and a-p in bounds and
                    method(unit, ref[2])[0] == seeds[start]["source_symbol"], "branch target")
            values.append(start+a-p)
        # Look for the first relative value equal to the compiler-derived
        # destination minus this table address. Then require all entries.
        choices = []
        for i, (x,) in enumerate(struct.iter_unpack("<i", data)):
            here = ro+i*4
            if here+x == values[0]:
                code = b"".join(struct.pack("<i", v-here) for v in values)
                if data[i*4:i*4+len(code)] == code:
                    choices.append((here, code))
        (q, code), = choices
        require(code != at(q+4, len(code)), "shifted table")
        for i in range(len(values)):
            wrong = bytearray(code)
            struct.pack_into("<i", wrong, i*4, values[i]+1-q)
            require(wrong != at(q, len(raw)), "altered branch target")
        return dict(address=q, sha256=digest(code), length=len(code), targets=values)

    value_start, debug_start, char_start, string_debug, make_error, string_drop, \
        fmt_debug, fmt_display, invalid, error_code, other_char, other_drop = sorted(seeds)
    tables = {value_start: jump_table(units["00"], 5, value_start),
              error_code: jump_table(obj, 36, error_code)}
    require(tables[error_code]["address"]+100 == string_base, "error table and literals")

    # Match the compiler's consecutive panic Locations. Path prefixes
    # differ between the Cargo cache and the captured vendor directory.
    layout = {}
    cursor = 0
    for j in range(43, 81):
        if not obj.secs[j]["name"].startswith(".data.rel.ro."):
            continue
        payload = obj.section(j)
        layout[j] = dict(offset=cursor, size=len(payload))
        if len(payload) == 24:
            (p, k, a, f), = obj.rels(j)
            path = obj.section(f[2])[a:].split(b"\0", 1)[0]
            require((p, k, len(path)) == (0, 1, int.from_bytes(payload[8:16], "little")),
                    "Location input")
            if path.endswith(b"/serde_json-1.0.154/src/error.rs"):
                path = b"/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/error.rs"
            else:
                require(path.startswith(b"/rustc/"), "sysroot path")
            layout[j].update(path=path.decode(), position=payload[16:].hex())
        else:
            require(j in (67, 80) and len(payload) in (48, 32), "vtable layout")
        cursor += len(payload)

    def positions(start):
        for j, rec in layout.items():
            if "path" not in rec:
                continue
            q = start+rec["offset"]
            path = rec["path"].encode()
            if (q not in links or at(links[q], len(path)+1) != path+b"\0" or
                    at(q+8, 16) != struct.pack("<Q", len(path))+bytes.fromhex(rec["position"])):
                return False
        return True

    # Enumerate matching line/column pairs in data.rel.ro only.
    sample = bytes.fromhex(layout[46]["position"])
    pos, candidates = -1, []
    while (pos := relro.find(sample, pos+1)) != -1:
        q = base_rel+pos-16-layout[46]["offset"]
        if positions(q):
            candidates.append(q)
    origin, = candidates
    require(not positions(origin+24), "misaligned locations")
    for j, rec in layout.items():
        addresses[j] = origin+rec["offset"]

    def vtable(j, obj=obj):
        raw = obj.section(j)
        q = addresses[j]
        targets = []
        rels = obj.rels(j)
        for p, k, a, f in rels:
            require((k, a) == (1, 0) and raw[p:p+8] == bytes(8), "locally bound vtable")
            targets.append(links[q+p])
        require(at(q, len(raw)) == raw, "vtable data")
        return targets

    drop, write_str, write_char, write_fmt = vtable(67)
    error_debug, = vtable(80)
    require((drop, write_char, error_debug) == (string_drop, char_start, debug_start) and
            [f[2] for p, k, a, f in obj.rels(67)] == [20, 7, 5, 0] and
            obj.rels(80)[0][3][2] == 3 and
            obj.rels(67)[-1][3][0] == method(units["03"], 7)[0], "vtable roles")
    require(aligned(debug_start) == char_start and aligned(char_start) == write_str and
            aligned(write_str) == string_debug and aligned(string_debug) == make_error,
            "Debug and Write order")
    require(aligned(write_fmt) == other_drop,
            "other drop after write_fmt")
    witness(obj, 7, write_str)
    witness(units["03"], 5, aligned(other_char))
    witness(units["03"], 7, write_fmt)
    require(aligned(custom) == error_code and
            single(9, method(obj, 11)[0]) == slot(make_error), "custom and make_error")
    expected = [string_drop, aligned(char_start), char_start, write_fmt, debug_start]
    actual = vtable(67)+vtable(80)
    require(actual == expected, "all five vtable slots")
    for i in range(len(actual)):
        for j in range(i):
            exchanged = actual.copy()
            exchanged[i], exchanged[j] = exchanged[j], exchanged[i]
            require(exchanged != expected, "exchanged vtable slots")
    dispatcher = obj.rels(30)[1][3]
    require(links[single(9, method(obj, 30)[0])] == invalid, "ParserNumber invalid_type")
    fmt_addr = aligned(single(2, obj.rels(38)[6][3][0]))
    fmt = method(units["06"], 3)
    require(dispatcher[0] == fmt[0] and body(fmt_addr) == units["06"].symbol_bytes(fmt),
            "adjacent Display adapter")
    evidence.append(dict(start=fmt_addr, symbol=fmt[0], length=len(body(fmt_addr)),
                         sha256=digest(body(fmt_addr)), credited=False))
    definitions = {method(obj, 22)[0]: impl, method(obj, 32)[0]: custom,
                   method(obj, 9)[0]: string_debug, fmt[0]: fmt_addr}
    via_got = {method(obj, 34)[0]: error_code, method(obj, 38)[0]: unexpected,
               method(std, 653)[0]: io, method(core, 189)[0]: debug}

    def resolve(v, unit, field, ref):
        p, kind, addend, name = field
        if kind == 2 and name in definitions:
            return definitions[name], "aligned local definition"
        if kind == 4 and name in definitions:
            return definitions[name], "disjoint definition"
        if kind == 9 and name in via_got:
            return slot(via_got[name]), "unique GOT slot"
        if kind == 2:
            j, x, size = ref[2:]
            if j in (5, 36) and v in tables:
                return tables[v]["address"], "PC32 branch table"
            if j == 42:
                require(size > 0, "format extent")
                return locate(unit.section(j)[x:x+size]), "unique format literal"
            require(j in addresses and x == 0, "data role")
            return addresses[j], "ordered data"
        require((kind, name) in sites, "missing symbol " + name)
        return single(kind, name), "disjoint compiler fields"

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
    alternatives[4].add(0x5c415c0)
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
    require([len(aliases[v]) for v in sorted(methods)] == [1, 2, 2, 1, 1, 4, 1, 1, 1, 1, 2, 4],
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
                 data_layout=layout, data_origin=origin, data_roles=addresses, tables=tables,
                 literal_sha256=digest(text), literal_length=len(text),
                 vtables={67: vtable(67), 80: vtable(80)})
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

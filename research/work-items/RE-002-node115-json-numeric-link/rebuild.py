"""Rebuild node #115 serde_json numeric parsing and invalid_value."""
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
        path, = sorted(directory.glob("serde_json-*-cgu."+key+".rcgu.o"))
        return path, prior["NAME"]["Object"](path.read_bytes())

    units = {str(i).zfill(2): unit(str(i).zfill(2))[1] for i in (2, 3)}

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

    dec, integer, exponent, long, dec_over, exp_over, invalid = sorted(seeds)
    obj, err = units["03"], units["02"]

    def aligned(v):
        return (frames[v]["end"]+15) & ~15

    def entry_symbol(t, i):
        return method(t, i)[0]

    def single(k, name):
        q, = {q for _, _, q in sites[k, name]}
        return q

    def location_path(j):
        payload = obj.section(j)
        (p, k, a, f), = obj.rels(j)
        path = obj.section(f[2])[f[3]+a:].split(b"\0", 1)[0]
        require((p, k, len(path)) == (0, 1, int.from_bytes(payload[8:16], "little")),
                "Location structure")
        suffix = path.split(b"/serde_json-1.0.140/src/")[-1]
        require(suffix in (b"de.rs", b"read.rs"), "path suffix")
        return b"/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/"+suffix

    order = (62, 64, 66, 68, 70, 72, 74, 77)
    paths = {j: location_path(j) for j in order}

    def locations(origin):
        for i, j in enumerate(order):
            q = origin+24*i
            path = paths[j]
            if (q not in links or at(links[q], len(path)+1) != path+b"\0" or
                    at(q+8, 16) != struct.pack("<Q", len(path))+obj.section(j)[16:]):
                return False
        return True

    def occurrences(blob, sample, base):
        pos = -1
        while (pos := blob.find(sample, pos+1)) >= 0:
            yield base+pos

    origin, = [q-16 for q in occurrences(relro, obj.section(order[0])[16:], base_rel)
               if locations(q-16)]
    addresses = {j: origin+24*i for i, j in enumerate(order)}
    require(not locations(origin+24), "shifted Locations")
    # serde_json 1.0.154 compiled the same parse_exponent code, but
    # its read.rs increment is line 597 rather than line 570.
    require(at(addresses[77]+16, 8) != struct.pack("<II", 597, 9),
            "alternate read.rs coordinates")

    # The non-mergeable powers array has a second copy of 1e308 in
    # its final entry. LLVM uses a separate mergeable .rodata.cst8.
    powers = obj.section(76)
    require(len(powers) == 309*8 and obj.secs[76]["flags"] == 2, "POW10")
    first = locate(powers)
    pow_sym, = [s[0] for s in obj.syms if s[1] == 1 and s[2] == 76 and "5POW10" in s[0]]
    # Same raw 167-byte method at a separate non-measured address.
    overflow_copy = witness(obj, 26)
    neg_field, = [f for f in relocations(obj, method(obj, 26)) if f[1] == 2]
    neg_slot = single(2, neg_field[3])
    constants = {}

    def constant(t, f):
        j, x = f[2:4]
        require(j in (11, 12) and t.secs[j]["flags"] == 18, "mergeable literal")
        width = 16 if j == 11 else 8
        require(t.secs[j]["name"] == f".rodata.cst{width}" and x % width == 0, "constant class")
        raw = t.section(j)[x:x+width]
        if raw.hex() in constants:
            return constants[raw.hex()]["address"]
        choices = [q for q in occurrences(data, raw, ro) if q % width == 0]
        if width == 16:
            q, = choices
        elif raw == powers[-8:]:
            require(first+len(powers)-8 in choices and len(choices) == 2, "last power")
            q, = [p for p in choices if not first <= p < first+len(powers)]
        else:
            require(raw == struct.pack("<d", -0.0) and neg_slot in choices and len(choices) == 11,
                    "negative zero witness")
            q = neg_slot
        constants[raw.hex()] = dict(address=q, choices=choices)
        return q

    # Place core panic helpers by their own unlinked code and messages.
    sys = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "target-libdir"], text=True).strip())
    archive, = sorted(sys.glob("libcore-*.rlib"))
    core_sha = digest(archive.read_bytes())
    require(core_sha == "ab33e4effb345047ed8302d2d278518b04ab70d53f21cc9924066394bfc8d4e2", "libcore")
    unit, = [s for s in subprocess.check_output(["ar", "t", archive], text=True).splitlines() if s.endswith(".o")]
    core = prior["NAME"]["Object"](subprocess.check_output(["ar", "p", archive, unit]))
    panic = {}
    for j in (376, 380, 390):
        s = method(core, j)
        raw = core.symbol_bytes(s)
        fields = relocations(core, s)
        message = core.section(core.rels(j)[0][3][2])
        require(len(raw) == 25 and [(p, k, a) for p, k, a, n in fields] == [(10, 2, -4), (21, 9, -4)],
                "panic fields")
        matches = []
        for v, h in frames.items():
            if v in seeds or h["end"]-v != len(raw):
                continue
            b = body(v)
            addr = v+14+struct.unpack_from("<i", b, 10)[0]
            if ro <= addr < ro+len(data) and at(addr, len(message)) == message:
                dispatch = v+25+struct.unpack_from("<i", b, 21)[0]
                if apply(v, raw, fields, [addr, dispatch]) == b:
                    matches.append((v, addr, dispatch))
        (v, addr, dispatch), = matches
        panic[s[0]] = v
        evidence.append(dict(start=v, symbol=s[0], length=len(raw), source_sha256=digest(raw),
                             sha256=digest(body(v)), message=message.decode(), message_address=addr,
                             dispatch=dispatch, credited=False))
    require(len({e["dispatch"] for e in evidence if "dispatch" in e}) == 1, "panic_fmt slot")

    # The disjoint ParserNumber identifies invalid_type, which is
    # immediately followed by the same-sized invalid_value method.
    number = witness(obj, 6)
    invalid_type = links[single(9, entry_symbol(err, 41))]
    require(aligned(invalid_type) == invalid, "error pair")
    witness(err, 41, invalid_type)
    old = method(err, 41)
    new = method(err, 43)
    a, b = relocations(err, old), relocations(err, new)
    require(err.symbol_bytes(old) == err.symbol_bytes(new) and a[:2]+a[3:] == b[:2]+b[3:] and
            a[2][3] != b[2][3], "two distinct Error templates")
    old_template = single(2, a[2][3])
    f = err.rels(43)[2][3]
    new_template = locate(err.section(f[2])[f[3]:f[3]+f[4]])
    require(old_template != new_template and at(new_template+1, 14) == b"invalid value:", "template role")

    # The historical wrapper census is used as a pool only. The same
    # position call, syntax slot, drop and ordered code layout identify
    # both wrappers without a nearest-candidate trial.
    packet = base / "RE-002-node115-serde-json-helper-link"
    anchors = json.loads((packet / "linked-comparison.json").read_bytes())
    require(anchors["target_sha256"] == TARGET, "wrapper census")
    info = anchors["error_anchors"]
    peek, error = aligned(number), aligned(exp_over)
    require(aligned(peek) == dec, "ParserNumber, peek_error, parse_decimal")
    wrappers = {}
    for v, label, index in ((peek, "peek_error", 8), (error, "error", 28)):
        row, = [r for r in info["wrappers"] if r["address"] == v and r["role"] == label]
        data_in = body(v)
        calls = []
        for ins in decoder.disasm(data_in, v):
            if ins.mnemonic not in ("call", "jmp"):
                continue
            if ins.bytes[0] == 0xe8:
                dest = ins.address+5+struct.unpack_from("<i", ins.bytes, 1)[0]
            else:
                require(ins.bytes[:2] in (b"\xff\x25", b"\xff\x15"), "RIP-relative call")
                dest = ins.address+6+struct.unpack_from("<i", ins.bytes, 2)[0]
            calls.append(dest)
        require(len(data_in) == row["length"] and
                calls[:2] == [info["position"], info["syntax_slot"]] and
                calls[-3] == row["drop_code"] and calls[-1] == info["cleanup_slot"],
                "error wrapper branches")
        wrappers[entry_symbol(obj, index)] = v
        evidence.append(dict(start=v, length=len(data_in), sha256=digest(data_in), calls=calls,
                             role=label, credited=False))
    require(evidence[-1]["calls"][-3:] == evidence[-2]["calls"][-3:], "same cleanup")
    numeric = {seeds[v]["source_symbol"]: v for v in (dec, integer, exponent, long, dec_over, exp_over)}

    def resolve(v, t, field, ref):
        p, k, a, n = field
        if v == invalid:
            if p == 75:
                return new_template, "invalid_value literal"
            return single(k, n), "shared invalid_type role"
        if k == 2:
            if ref[2] in addresses:
                return addresses[ref[2]], "ordered Locations"
            return constant(t, ref), "mergeable constant"
        if k == 4 and n in wrappers:
            return wrappers[n], "adjacent error wrapper"
        if k == 4 and n in numeric:
            return numeric[n], "registered method"
        if k == 9 and n in numeric:
            return slot(numeric[n]), "method GOT"
        if k == 9 and n in panic:
            return slot(panic[n]), "libcore overflow panic"
        require(k == 9 and n == pow_sym, "unknown numeric field "+n)
        return slot(first), "POW10 GOT"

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
    alternatives[2].add(old_template)
    for rec in constants.values():
        alternatives[2].update(rec["choices"])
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
    require([len(aliases[v]) for v in sorted(methods)] == [1, 1, 1, 1, 1, 1, 2],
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
                 core_sha256=core_sha, data_roles=addresses, constants=constants,
                 powers_sha256=digest(powers), powers_address=first, negative_zero_witness=overflow_copy,
                 templates=dict(invalid_type=old_template, invalid_value=new_template))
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

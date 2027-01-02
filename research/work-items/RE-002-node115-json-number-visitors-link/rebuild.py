"""Link serde_json unsigned integer visitors in Linux x86-64 node #115."""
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
        "reader": unit(directory, "thinlto_w5_serde_http-*.thinlto_w5_serde_http.*-cgu.01.rcgu.o"),
    }

    formatters = unit(directory, "thinlto_w5_serde_http-*.thinlto_w5_serde_http.*-cgu.04.rcgu.o")
    core = unit(directory, "thinlto_w5_serde_http-*.serde_core-*.serde_core.*-cgu.0.rcgu.o.rcgu.o")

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
        linked_proofs[folder] = dict(file=file, sha256=sha)
        return blob

    w13 = artifact("RE-002-node115-rmp-serde-json-monomorph-census", "bodies.bin",
                   "b3a97a0f77a8103d15e5209fb5cf58b43e99dd4f6e7b1493bf7c5cdc12d3fd67")
    def witness(v, key, section_id):
        obj = units[key]
        func = method(obj, section_id)
        original = obj.symbol_bytes(func)
        require(v in by_size[len(original)], "disjoint witness extent "+hex(v))
        raw = at(v, len(original))
        decoded = decode(v)
        fields = relocations(obj, func)
        refs = {}
        for p, k, a, n in fields:
            i, = [i for off, i in decoded.items() if off+i.size == p+4]
            require(a == -4 and k in (2, 4, 9), "external field")
            if k == 4:
                require(i.mnemonic in ("call", "jmp") and i.bytes[0] in (0xe8, 0xe9), "branch")
                q = i.operands[0].imm
            else:
                require("rip" in i.op_str and i.disp_offset+4 == i.size, "RIP-relative data")
                q = i.address+i.size+i.disp
            refs[p] = q
            sites[k, n].append((v, p, q))
        require(link(v, original, fields, list(refs.values())) == raw, "external compiler form "+hex(v))
        evidence[-1].update(source_symbol=func[0], source_sha256=digest(original), fields=fields,
                            bindings=list(refs.values()))
        return refs

    def helper(folder, sha, offset, length):
        blob = artifact("RE-002-node115-"+folder+"-link", "linked-code.bin", sha)
        b = blob[offset:offset+length]
        v, = [q for q in by_size[length] if at(q, length) == b]
        evidence.append(dict(start=v, length=length, credited=False, sha256=digest(b),
                             packet=folder, source_offset=offset))
        return slot(v)

    string = helper("serde-json-reserve", "b1fa1df3912efffd17903e01547d6a451a83ed95eaf6ac134052506330bde53b",
                    1470, 619)
    invalid = helper("json-error-tables", "9bb49cefbc26156b20623dd6082030921a778ee8c16961d0687c6c239495374c",
                     2975, 94)
    bad_value = helper("json-numeric", "67e58637fd07f9de777a1a11e5cc6318e60dd3a8e034b1404dcbd974fdbea118",
                       2954, 94)
    reader = units["reader"]
    per_name = {}
    layout = struct.pack("<4Q", 0, 0, 1, 0)
    for idx, expected in ((475, b"u64"), (479, b"usize")):
        f = method(reader, idx)
        require(reader.symbol_bytes(f) == w13[16791:17180], "prior Wave 13 visitor")
        refs = {p: r for p, k, a, r in reader.rels(idx)}
        require(refs[305] == refs[354] and refs[268][2] == 0 and
                reader.section(refs[305][2]) == layout and refs[318][2] == 462, "two compiler tables")
        external, = [s for s in formatters.syms if s[0] == refs[268][0] and s[4] == 32]
        require(formatters.symbol_bytes(external) == layout, "external compiler vtable")
        (p, k, a, loc), = reader.rels(refs[305][2])
        (p2, k2, a2, fmt), = formatters.rels(external[2])
        require((p, k, a) == (p2, k2, a2) == (24, 1, 0) and loc[0] == fmt[0] and fmt[4] == 25,
                "common formatter")
        (p, k, a, sym), = formatters.rels(fmt[2])
        text, = [s for s in core.syms if s[0] == sym[0] and s[4]]
        require((p, k, a) == (14, 2, -4) and core.symbol_bytes(text) == expected, "type description")
        per_name[expected] = (idx, fmt)

    options = defaultdict(list)
    typed = {}
    for pointer, f in sorted(links.items()):
        if f not in by_size[25] or at(pointer-24, 32) != layout:
            continue
        raw = at(f, 25)
        q = f+18+struct.unpack_from("<i", raw, 14)[0]
        if not ro <= q < ro+len(data)-5:
            continue
        for name, (idx, func) in per_name.items():
            if at(q, len(name)) != name:
                continue
            original = formatters.symbol_bytes(func)
            if raw != link(f, original, relocations(formatters, func), [q]):
                continue
            require(all(pointer-j not in links for j in (8, 16, 24)), "plain vtable prefix")
            options[f].append(pointer-24)
            typed[f] = (name, idx, q, func)
    by_table = {t: f for f, tables in options.items() for t in tables}
    # An external invalid-type formatter, when present, identifies the
    # second vtable independently of the cluster around the JSON parser.
    invalid_type = b"\x0einvalid type: \xc0\x0b, expected \xc0\0"
    users = defaultdict(list)
    for u in by_size[105]:
        raw = at(u, 105)
        table = u+30+struct.unpack_from("<i", raw, 26)[0]
        if table not in by_table:
            continue
        ops = {i.address-u: i for i in prior["MD"].disasm(raw, u)}
        if 23 not in ops or 79 not in ops or ops[23].mnemonic != "lea" or ops[79].mnemonic != "lea":
            continue
        if rip(ops[23]) != table or at(rip(ops[79]), len(invalid_type)) != invalid_type:
            continue
        users[table].append(u)

    groups_by_reader = defaultdict(list)
    for v in sorted(seeds):
        look, = [f for f in by_size[775] if abs(f-v) < 24576]
        groups_by_reader[look].append(v)
    require(len(groups_by_reader) == 5, "reader neighborhoods")
    placements = {}
    choices = defaultdict(set)
    choices[2].update(by_table)
    for look, group in groups_by_reader.items():
        peeks = witness(look, "reader", 462)
        require(peeks[274] == string and peeks[540] == invalid and peeks[606] == peeks[710] and
                peeks[743] in by_size[102] and peeks[754] in by_size[85], "lookahead roles")
        integer = peeks[606]
        size = frames[integer]["end"]-integer
        require(size in (390, 391), "integer method")
        ops = decode(integer)
        number_at, peek_at, error_at = (282, 90, 316) if size == 390 else (280, 91, 323)
        number = ops[number_at].operands[0].imm
        require(ops[number_at].mnemonic in ("call", "jmp") and
                ops[peek_at].operands[0].imm == peeks[743] and
                ops[error_at].operands[0].imm == peeks[561], "integer error pair")
        num = witness(number, "reader", 438)
        require(num[69] == num[402] and num[678] == peeks[743] and num[776] == peeks[561],
                "decimal method")
        exp = witness(num[69], "reader", 452)
        require(exp[510] == exp[551] == peeks[561] and exp[631] == exp[644] == num[817],
                "sharing exponent helper")
        de, read = exp[612], exp[638]
        for t, text, line, col in ((de, b"de.rs", 611, 19), (read, b"read.rs", 570, 9)):
            length, l, c = struct.unpack("<QII", at(t+8, 16))
            require((l, c) == (line, col) and at(links[t], length).endswith(b"/serde_json/src/"+text),
                    "source location")
        local = sorted(q for q in by_table if de < q < de+640)
        for v, q in zip(group, local, strict=True):
            target = by_table[q]
            name, idx, literal, func = typed[target]
            require(seeds[v]["section"] == idx, "compiler section by table order")
            alternatives = [t for t in options[target] if t != q]
            if len(alternatives) == 1:
                external, = alternatives
            else:
                external, = [t for t in alternatives if users[t]]
                for t in sorted(users[external]):
                    decode(t)
            require(external != q and by_table[external] == target, "same type formatter")
            evidence.append(dict(start=target, length=25, sha256=digest(at(target, 25)),
                                 source_symbol=func[0], source_sha256=digest(formatters.symbol_bytes(func)),
                                 credited=False, literal=literal, value=name.decode()))
            placements[v] = dict(visitor=name.decode(), internal=q, external=external,
                                 alternatives=alternatives, witnesses=sorted(users[external]),
                                 formatter=target, parser=look, integer=integer, decimal=number,
                                 integer_size=size, peek=peeks[743], fix=peeks[754], read=read,
                                 add=exp[644], de=de)

    def resolve(v, obj, field, ref):
        p, k, a, n = field
        row = placements[v]
        require(a == -4, "PC addend")
        if k == 4:
            role, = [role for token, role in (("10peek_error", "peek"), ("parse_integer", "integer"),
                                               ("peek_invalid_type", "parser"), ("fix_position", "fix"))
                     if token in n]
            return row[role], "lookahead group "+role
        if k == 9:
            if "invalid_value" in n:
                return bad_value, "invalid value"
            if "invalid_type" in n:
                return invalid, "invalid type"
            require("panic_const_add_overflow" in n, "overflow role")
            return row["add"], "shared exponent panic"
        require(k == 2, "relative datum")
        if ref[2] == 0:
            return row["external"], "external Expected vtable"
        if len(obj.section(ref[2])) == 32:
            return row["internal"], "local Expected vtable"
        line, col = struct.unpack_from("<II", obj.section(ref[2]), 16)
        require((line, col) == (597, 9), "compiler read.rs line")
        return row["read"], "shared read.rs location"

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
    require([len(aliases[v]) for v in sorted(seeds)] == [3]*8, "source alias counts")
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
                            unwind=unwind(v, t, s),
                            new=row["new"], start_evidence=dict(
                                method="Wave 13 FDE and ordered visitor tables",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(original)
    proof = dict(compiler_candidates=aliases, prior=linked_proofs, placements=placements,
                 formatter_tables=options)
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

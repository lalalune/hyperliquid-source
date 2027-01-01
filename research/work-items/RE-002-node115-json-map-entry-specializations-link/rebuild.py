"""Link JSON map-entry serializers in Linux x86-64 node #115."""
import argparse
from bisect import bisect_right
from collections import Counter, defaultdict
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
    (20, "b", "686293e8b0f462122ffcc2a4ea90d6411f7555b7bda1874997776ee1847afc75"),
]


def project(base, wave, name):
    return base / f"RE-005-node115-wave{wave}-serde-json-{name}-census" / "harness"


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
    selected = sorted(seeds)

    def at(v, size):
        i = bisect_right(selected, v+size-1)
        if i:
            start = selected[i-1]
            require(start+seeds[start]["length"] <= v, "measured interval in placement")
        return prior["read_va"](image, v, size)

    def unit(root, pattern):
        path, = root.glob(pattern)
        return prior["NAME"]["Object"](path.read_bytes())

    units = {
        "reader": unit(directory, "hl_node115_sjb_bin-*.hl_node115_sjb_bin.*-cgu.02.rcgu.o"),
    }

    def method(obj, i):
        s, = [s for s in obj.syms if s[1] == 2 and s[2] == i]
        return s

    evidence = []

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
                "linked unwind bytes "+hex(start))
        return report

    def rip(op):
        require("rip" in op.op_str and op.disp_offset+4 == op.size and
                struct.unpack("<i", op.bytes[-4:])[0] == op.disp, "RIP-relative instruction")
        return op.address+op.size+op.disp

    linked_proofs = {}

    def artifact(folder, file, sha):
        blob = (base / folder / file).read_bytes()
        require(digest(blob) == sha, "prior "+folder)
        linked_proofs[folder+'/'+file] = dict(file=file, sha256=sha)
        return blob

    reader = units["reader"]
    prior_rows = defaultdict(list)
    for suffix, wsha, bsha in (
            ("a", "0482c6670754d1b89682e7799ea31470248007445e75c71771612a73d467a740",
             "9936c861aff993bf39954d32aed1bc117733de3535cc8cf446b6915e3684424e"),
            ("b", "af56dd62f2003662a126b555f2cd4a7e2d96fdf715f3d3552f09c1de4f6d903f",
             "5d6ee26e1680d616f9b84373b1e68d5e0b8159f8ccd1a3651ae61b335d58b5d0")):
        prefix = f"RE-005-node115-wave20-serde-json-{suffix}-census"
        table = json.loads(artifact(prefix, "windows.json", wsha))
        inputs = artifact(prefix, "bodies.bin", bsha)
        for row in table["windows"]:
            v = row["start"]
            if v not in seeds:
                continue
            seed = seeds[v]
            idx = seed["section"]
            start = row["source"]["offset"]
            func = method(reader, idx)
            original = reader.symbol_bytes(func)
            require(row["end"] == v+len(original) and inputs[start:start+len(original)] == original and
                    digest(original) == row["source"]["body_sha256"], "prior "+prefix)
            fields = table
            for key in row["relocations"]["pointer"]:
                fields = fields[key]
            require(fields == [dict(offset=p, width=4, kind=k, addend=a) for p, k, a, n in
                               relocations(reader, func)], "prior relocation geometry")
            prior_rows[v].append(dict(id=row["id"], source_offset=start, fields=fields))
    require(sum(map(len, prior_rows.values())) == 111 and all(prior_rows[v][0]["id"] == seed["id"]
            for v, seed in seeds.items()), "both source records and canonical IDs")
    contents, keys, context = {}, {}, {}
    for prefix, hcode, hreport in (
            ("string", "f5628cd09c1eca617a25af53fd89e7811dfcf258505b1528cc72037032fc8567",
             "f19a733705f34aed93af11ef21ddba4bc80b32e489a7aa99677ec225d0c5f188"),
            ("compound", "c41c7fc72c128e05d601a9a722780d011cd00919bdb437008a5c0c8c0c7cc2db",
             "f0f5f554d241c1895e46935c61c4928f175300769bbfe5fefea3e8309b184a45")):
        folder = f"RE-002-node115-json-{prefix}-writers-link"
        code = artifact(folder, "linked-code.bin", hcode)
        records = json.loads(artifact(folder, "linked-comparison.json", hreport))["records"]
        for row in records:
            v, n, offset = row["start"], row["length"], row["offset"]
            if n not in (520, 552):
                continue
            require(frames[v]["end"] == v+n and at(v, n) == code[offset:offset+n], "prior writer")
            refs = row["bindings"]
            if n == 552:
                reserve, = set(refs[i] for i, f in enumerate(row["fields"]) if "do_reserve_and_handle" in f[3])
                contents[v] = reserve
            else:
                reserve, writer, literal, location, panic = refs[1:6]
                require(contents[writer] == reserve, "same reserve")
                keys[v] = reserve
                context[reserve] = dict(witness=v, message=literal, location=location, panic=panic)
            decode(v)
    for t, msg, src, pc in ((0x2ebb830, 194, 201, 213), (0x4777cc0, 938, 945, 957)):
        ops = decode(t)
        calls = [op.operands[0].imm for op in ops.values() if op.size == 5 and op.bytes[0] == 0xe8]
        reserve, = [q for q in contents.values() if calls.count(q) >= 4]
        require(reserve not in context and ops[msg].mnemonic == ops[src].mnemonic == "lea" and
                ops[pc].mnemonic == "call", "disjoint panic sequence")
        context[reserve] = dict(witness=t, message=rip(ops[msg]), location=rip(ops[src]),
                                panic=rip(ops[pc]), offsets=[msg, src, pc])
    require(len(contents) == len(context) == 6 and len(keys) == 4, "writer families")
    panic, = {r["panic"] for r in context.values()}
    require(links[panic] in frames, "panic function")
    for r in context.values():
        require(at(r["message"], 40) == reader.section(14347), "compiler literal")
        position = r["location"]
        length, line, column = struct.unpack("<QII", at(position+8, 16))
        require((line, column) == (641, 42) and at(links[position], length).endswith(b"/serde_json/src/ser.rs"),
                "map key position")

    # External direct occurrences first, then instruction-boundary checks.
    # Do not read any measured FDE while deriving the candidate sets.
    def offsets(raw, t, opcode, destination):
        pos = 0
        while (pos := raw.find(opcode, pos)) >= 0:
            field = pos+len(opcode)
            if field+4 <= len(raw):
                target = t+field+4+struct.unpack_from("<i", raw, field)[0]
                if target == destination:
                    yield pos
            pos += len(opcode)

    callers = {}
    for v, seed in seeds.items():
        caller = seed["caller"]
        raw = at(caller, frames[caller]["end"]-caller)
        positions = set(offsets(raw, caller, b"\xe8", v)) | set(offsets(raw, caller, b"\xe9", v))
        refs = [(addr-caller, mn) for addr, size, mn, op in prior["MD"].disasm_lite(raw, caller)
                if addr-caller in positions and size == 5 and mn in ("call", "jmp")]
        require(refs, "external reference "+hex(v))
        callers[v] = dict(start=caller, length=len(raw), sha256=digest(raw), refs=refs)

    def edges(raw, address, destinations):
        for opcode in (b"\xe8", b"\xe9"):
            p = 0
            while (p := raw.find(opcode, p)) >= 0 and p+5 <= len(raw):
                q = address+p+5+struct.unpack_from("<i", raw, p+1)[0]
                if q in destinations:
                    yield p, q
                p += 1

    def checked_edges(raw, address, destinations):
        possible = dict(edges(raw, address, destinations))
        if not possible:
            return []
        return [(a-address, possible[a-address]) for a, n, mnemonic, op in prior["MD"].disasm_lite(raw, address)
                if n == 5 and mnemonic in ("call", "jmp") and a-address in possible]

    # Use direct calls to a verified reserve method to bound the payload
    # sets. For short adapters and long dispatchers allow one extra edge.
    pools = {r: set() for r in context}
    proofs = {}
    nested = []
    scanned = Counter()
    for t, frame in sorted(frames.items()):
        n = frame["end"]-t
        if not 192 <= n <= 12288 or t in seeds:
            continue
        scanned["frames"] += 1
        raw = at(t, n)
        direct = checked_edges(raw, t, context)
        if direct:
            proofs[t] = dict(start=t, length=n, sha256=digest(raw), credited=False, direct=direct)
            for p, reserve in direct:
                pools[reserve].add(t)
        elif n in (204, 219) or n >= 8192:
            nested.append(t)
    direct_targets = set(proofs)
    for t in nested:
        raw = at(t, frames[t]["end"]-t)
        calls = checked_edges(raw, t, direct_targets)
        if calls:
            proofs[t] = dict(start=t, length=len(raw), sha256=digest(raw), credited=False, nested=calls)
            for pos, q in calls:
                for p, reserve in proofs[q]["direct"]:
                    pools[reserve].add(t)
    scanned.update(direct=len(direct_targets), nested=len(proofs)-len(direct_targets))
    evidence.extend(proofs.values())
    pools = {q: sorted(vs) for q, vs in pools.items()}

    external = json.loads(artifact("RE-002-node115-thinlto-external-slots-link", "bindings.json",
                                   "a06bacc4b8558da113cd5064008d689a829fc734f54fb8b80cf37119d49ebb2c"))
    externals = {(k, name): value for k, name, value in external["bindings"]}
    locations = defaultdict(list)
    paths = {links[entry["location"]] for entry in context.values()}
    for p, t in sorted(links.items()):
        if t not in paths:
            continue
        length, line, col = struct.unpack("<QII", at(p+8, 16))
        if (line, col) in ((1979, 9), (1989, 9)) and length == 59:
            locations[t, line].append(p)

    def placement(v, s, fields):
        string = "format_escaped_str_contents" in fields[0][3]
        if string:
            writer, = [q for q in contents if abs(q-v) < 0x40000]
            reserve = contents[writer]
        else:
            require("serialize_key" in fields[0][3], "map key writer")
            writer, = [q for q in keys if abs(q-v) < 0x100000]
            reserve = keys[writer]
        ctx = context[reserve]
        loc = ctx["location"]
        slots, payload, relations = [], [], []
        for i, ((pos, k, a, name), (_, _, _, ref)) in enumerate(zip(fields, reader.rels(s[2]), strict=True)):
            if i == 0:
                q = writer
            elif k == 4 and "do_reserve_and_handle" in name:
                q = reserve
            elif k == 4 and "format_escaped_str_contents" in name:
                q, = [t for t, b in contents.items() if b == reserve]
            elif k == 4 and "9serialize" in name:
                payload.append(i)
                q = None
            elif k == 9 and "5panic" in name:
                q = panic
            elif k == 9:
                q = externals[k, name]
            elif k == 2 and ref[2] == 14347:
                q = ctx["message"]
            elif k == 2:
                section = reader.section(ref[2])
                line, col = struct.unpack_from("<II", section, 16)
                if (line, col) == (641, 42):
                    q = loc
                elif (line, col) == (664, 42):
                    q = loc+24
                else:
                    require((line, col) in ((1979, 9), (1989, 9)), "overflow source position")
                    candidates = [p for p in locations[links[loc], line] if p < loc]
                    q = max(candidates)
                    relations.append(dict(line=line, sites=candidates, choice=q))
                require(links[q] == links[loc] and at(q+8, 8) == at(loc+8, 8)
                        and at(q+16, 8) == section[16:24], "compiler position")
            else:
                raise ValueError("unhandled field")
            slots.append(q)
        require(len({fields[i][3] for i in payload}) <= 1, "same payload symbol")
        require(len(payload) == (0 if s[4] == 322 else 2 if s[4] == 648 else 1), "payload references")
        return slots, reserve, payload, relations

    choices = defaultdict(set)
    trials = {}
    for v, seed in seeds.items():
        s = method(reader, seed["section"])
        raw = reader.symbol_bytes(s)
        fields = relocations(reader, s)
        slots, reserve, payload, relations = placement(v, s, fields)
        trials[v] = slots, reserve, fields, raw, payload, relations

    placements = {}
    for v, (slots, reserve, fields, raw, payload, relations) in trials.items():
        target = prior["read_va"](image, v, len(raw))
        diffs = bytearray()
        for q in pools[reserve] if payload else [None]:
            for i in payload:
                slots[i] = q
            linked = link(v, raw, fields, slots)
            diffs.append(sum(a != b for a, b in zip(linked, target, strict=True)))
        require(diffs.count(0) == 1, "unique map-entry payload "+hex(v))
        index = diffs.index(0)
        for i in payload:
            slots[i] = pools[reserve][index]
        placements[v] = dict(reserve=reserve, slots=slots, index=index, mismatches_hex=diffs.hex(),
                             caller=callers[v], payload=payload, relations=relations,
                             direct=pools[reserve][index] in direct_targets if payload else None)
    anchors = dict(contents=contents, keys=keys, context=context)

    def resolve(v, obj, field, ref):
        idx, = [i for i, r in enumerate(prior_rows[v][0]["fields"]) if r["offset"] == field[0]]
        chosen = idx in placements[v]["payload"]
        kind = "whole-body payload selection" if chosen else "disjoint writer evidence"
        return placements[v]["slots"][idx], kind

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
        if s[0] in aliases:
            continue
        for name, o in sorted(units.items()):
            for candidate in o.syms:
                if candidate[1] == 2 and candidate[2] and candidate[4] == len(original) and o.symbol_bytes(candidate) == original:
                    candidate_fields = relocations(o, candidate)
                    require([(p, k, a) for p, k, a, n in candidate_fields] ==
                            [(p, k, a) for p, k, a, n in fields], "alias geometry")
                    aliases[s[0]].append(dict(unit=name, section=candidate[2], symbol=candidate[0],
                                           fields=candidate_fields, same_fields=candidate_fields == fields))
    require(all(aliases.values()) and len(aliases) == 26, "source aliases")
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
                               sites=[(v, p)]))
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
                            source_corruptions=len(original), section=s[2], source_candidates=len(aliases[s[0]]),
                            unwind=unwind(v, t, s),
                            new=row["new"], start_evidence=dict(
                                method="Wave 20 FDE, external caller and writer helpers",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(original)
    proof = dict(compiler_candidates=aliases, prior=linked_proofs, placements=placements,
                 pools=pools, scanned=scanned, anchors=anchors, prior_rows=prior_rows)
    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(sources),
                  linked_sha256=digest(linked), bytes=len(linked), locks=PROJECTS,
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  reference_groups=groups, witnesses=evidence, aliases={},
                  placement_evidence=proof)
    return {"source-code.bin": sources, "linked-code.bin": linked,
            "linked-comparison.json": (json.dumps(report, separators=(",", ":"), sort_keys=True)+"\n").encode()}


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

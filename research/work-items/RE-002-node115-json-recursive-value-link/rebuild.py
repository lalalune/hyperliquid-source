"""Link serde_json recursive Value deserializers in Linux x86-64 node #115."""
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
        linked_proofs[folder+"/"+file] = dict(file=file, sha256=sha)
        return blob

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
    growth = helper("vecdeque-growth", "5424654f80cd6de3e754dfdcb9edd65bbab95189ca61071fce22d3b55f3e621b",
                    6600, 100)
    slot_dir = "RE-002-node115-thinlto-external-slots-link"
    catalog = json.loads(artifact(slot_dir, "bindings.json",
                                  "a06bacc4b8558da113cd5064008d689a829fc734f54fb8b80cf37119d49ebb2c"))
    bindings = {(k, n): q for k, n, q in catalog["bindings"]}
    reader = units["reader"]
    fn = method(reader, 532)
    original = reader.symbol_bytes(fn)
    fields = relocations(reader, fn)
    prefix = "RE-002-node115-thinlto-wave5-census"
    table = json.loads(artifact(prefix, "census.json",
                                "0de4e72f8d17d30fb6ec964e2b24b36417ee81dd0fc2f6dfc2be05a336433f0b"))
    inputs = artifact(prefix, "bodies.bin", "20e3f60076cbb65eb5865876baddaa6ac937238d5cb2a11fccbeff0489430a54")
    prior_rows = {}
    for row in table["records"]:
        v = row["start"]
        if v not in seeds:
            continue
        start = row["source_offset"]
        require(row["symbol"] == fn[0] and row["end"] == v+len(original) and
                inputs[start:start+len(original)] == original and digest(original) == row["source_body_sha256"],
                "Wave 5 compiler body")
        require(row["relocations"] == [dict(offset=p, width=4, kind=k, addend=a) for p, k, a, n in fields],
                "Wave 5 relocation geometry")
        prior_rows[v] = row
    require(len(prior_rows) == 2, "Wave 5 identities")

    def called(f, p, q):
        return at(f+p-1, 5) == b"\xe8"+struct.pack("<i", q-f-p-4)

    def direct(v, off):
        i = decode(v)[off]
        require(i.mnemonic == "call" and i.size == 5 and i.bytes[0] == 0xe8, "direct edge")
        return i.operands[0].imm

    def jump_table(v):
        rows = reader.rels(534)
        expected = bytearray(reader.section(534))
        require(not any(expected) and len(expected) == 132 and len(rows) == 33, "compiler jump table")
        for pos, (p, k, a, ref) in enumerate(rows):
            require(p == pos*4 and k == 2 and ref[2] == fn[2] and 0 <= a-p < len(original),
                    "table relocation")
        # For a given candidate table, its address participates in
        # all 33 displacements. Test every aligned start in .rodata.
        candidates = []
        first = v+rows[0][2]
        for index, (value,) in enumerate(struct.iter_unpack("<i", data[:len(data)//4*4])):
            table = ro+4*index
            if table+value != first:
                continue
            for p, k, a, ref in rows:
                struct.pack_into("<i", expected, p, v+a-p-table)
            if data[4*index:4*index+len(expected)] == expected:
                candidates.append((table, digest(expected)))
        (table, sha), = candidates
        rendered = b"".join(struct.pack("<i", v+a-p-table) for p, k, a, ref in rows)
        require(digest(rendered) == sha and all(at(table+shift, len(rendered)) != rendered
                                                for shift in (-4, 4)), "jump table controls")
        return dict(start=table, sha256=sha, entries=[a-p for p, k, a, ref in rows],
                    table_hex=rendered.hex(), rejected_shifts=[-4, 4])

    def location(read, section_id):
        source = reader.section(section_id)
        line, column = struct.unpack_from("<II", source, 16)
        q, = [q for q in links if read < q <= read+512 and at(q+16, 8) == source[16:24]]
        length, = struct.unpack("<Q", at(q+8, 8))
        require(column == 17 and line in (1434, 1445) and
                at(links[q], length).endswith(b"/serde_json/src/de.rs"), "depth location")
        return q

    def call_candidates(length, p, dest):
        return [q for q in by_size[length] if called(q, p, dest)]

    def displacement(v, p):
        return v+p+4+struct.unpack("<i", at(v+p, 4))[0]

    placements = {}
    choices = defaultdict(set)
    for v in seeds:
        look, = [q for q in by_size[775] if 0 < v-q < 8192]
        peeks = witness(look, "reader", 462)
        peek, integer, error = peeks[743], peeks[606], peeks[561]
        require(peeks[274] == string and peeks[540] == invalid and peeks[710] == integer and
                peek in by_size[102] and peeks[754] in by_size[85] and
                integer in by_size[390] and error in by_size[71], "lookahead roles")
        drop_error = direct(peek, 83)
        require(direct(error, 52) == drop_error and direct(error, 22) == direct(peek, 38),
                "shared position and cleanup")
        witness(drop_error, "reader", 651)
        end_map, = call_candidates(179, 87, peek)
        end_seq, = call_candidates(256, 90, peek)
        last_map = witness(end_map, "reader", 511)
        last_seq = witness(end_seq, "reader", 515)
        read, panic = last_map[169], last_map[175]
        length, line, column = struct.unpack("<QII", at(read+8, 16))
        require((line, column) == (570, 9) and
                at(links[read], length).endswith(b"/serde_json/src/read.rs"), "read.rs location")
        require(last_map[87] == last_map[114] == last_map[157] == last_seq[90] ==
                last_seq[213] == last_seq[234] == peek and last_seq[246] == read and
                last_seq[252] == panic == rip(decode(peek)[69]), "map and sequence boundaries")
        sequence, = call_candidates(303, 104, peek)
        next_seq = witness(sequence, "reader", 762)
        require(next_seq[293] == read and next_seq[299] == panic, "sequence lookahead")
        map_start, = call_candidates(355, 107, peek)
        start_map = decode(map_start)
        require(direct(map_start, 106) == peek and rip(start_map[342]) == read and
                rip(start_map[349]) == panic, "map lookahead")
        visit, = [q for n in (1861, 2242) for q in call_candidates(n, 40, map_start)]
        calls = [p for p, i in decode(visit).items() if i.bytes[0] == 0xe8 and i.size == 5 and
                 i.operands[0].imm == v]
        require(direct(visit, 39) == map_start and direct(visit, 248) == peek and
                direct(visit, 641) in by_size[352] and len(calls) == 2,
                "map visitor calling the measured FDE twice")

        drops = {}
        for result in call_candidates(93, 27, drop_error):
            val = displacement(result, 62)
            if val not in by_size[417] or at(result+61, 1) != b"\xe9":
                continue
            ext = displacement(val, 114)
            if ext in frames and called(val, 114, ext) and called(val, 366, ext):
                drops[result] = (val, ext)
        (result, (value, external)), = drops.items()
        refs = witness(result, "reader", 539)
        require(refs[27] == drop_error and refs[62] == value and
                direct(value, 113) == direct(value, 365) == external, "result and Value destructors")
        vectors = [q for q in call_candidates(192, 46, external) if called(q, 142, external)]
        vector, = [q for q in vectors if abs(q-v) < 0x100000]
        drop_vec = witness(vector, "reader", 663)
        require(drop_vec[46] == drop_vec[142] == external and drop_vec[92] == refs[50] and
                drop_vec[182] == refs[89], "vector and result cleanup")
        table = jump_table(v)
        array, obj = location(read, 1326), location(read, 1328)
        require(obj == array+24 and links[obj] == links[array], "paired recursion sites")
        placements[v] = dict(look=look, peek=peek, integer=integer, error=error,
                             fix=peeks[754], read=read, panic=panic, end_map=end_map,
                             end_seq=end_seq, sequence=sequence, map=map_start, visitor=visit,
                             incoming=calls, table=table, array_depth=array, object_depth=obj,
                             drop_error=drop_error, drop_result=result, drop_value=value,
                             external_drop=external, drop_vector=vector, vector_candidates=vectors)

    def resolve(v, obj, field, ref):
        p, k, a, n = field
        require(a == -4, "PC32 addend")
        row = placements[v]
        if (k, n) in bindings:
            return bindings[k, n], "published external bindings"
        if k == 9:
            if "grow_one" in n:
                return growth, "linked RawVec::grow_one"
            require("parse_str" in n, "string slot")
            return string, "shared parse_str"
        if k == 2 and ref[2] == 534:
            return row["table"]["start"], "complete jump table"
        if k == 4 and ref[2] == 532:
            return v, "recursive self call"
        roles = {414: "peek", 762: "sequence", 446: "integer", 511: "end_map", 651: "drop_error",
                 501: "error", 515: "end_seq", 640: "drop_value", 539: "drop_result",
                 663: "drop_vector", 1322: "read", 1326: "array_depth", 1328: "object_depth"}
        if not ref[2]:
            role, = [r for token, r in (("visit_map", "visitor"), ("fix_position", "fix"),
                                        ("drop_in_place", "external_drop")) if token in n]
        else:
            role = roles[ref[2]]
        return row[role], "independent "+role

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
    require([len(aliases[v]) for v in sorted(seeds)] == [1]*2, "source alias counts")
    prior_slots = json.loads(artifact(slot_dir, "linked-comparison.json",
                                      "ebfa03a959d9bf31eb5b3004c84bdbec13d8de3650bcf5c1a914fb238b24de51"))
    prior_bytes = artifact(slot_dir, "linked-code.bin",
                           "c5c6a286fc3986fe0bcd1b4c12646a603a7099b5b8bf33955bb92a252474ee43")
    partials = {}
    for row in prior_slots["records"]:
        v = row["start"]
        if v not in methods:
            continue
        obj, func, raw, fields, slots, code = methods[v]
        kept = [(f, q) for f, q in zip(fields, slots, strict=True) if f[0] in row["placed"]]
        require(len(kept) == len(row["placed"]) == 20 and
                all(bindings[k, n] == q for (p, k, a, n), q in kept), "all prior externals")
        partial = link(v, raw, [f for f, q in kept], [q for f, q in kept])
        off = row["source_offset"]
        require(row["id"] == seeds[v]["id"] and row["unlinked_sha256"] == digest(raw) and
                prior_bytes[off:off+len(code)] == partial and digest(partial) == row["source_body_sha256"],
                "preserve prior partial")
        require(sum(a == b for a, b in zip(partial, code)) == row["after"] and
                sum(a == b for a, b in zip(raw, code)) == row["before"], "partial counts")
        partials[v] = row
    require(len(partials) == 2, "both external partials")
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
                                method="Wave 5 FDE, jump table and recursive caller",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(original)
    proof = dict(compiler_candidates=aliases, prior=linked_proofs, placements=placements,
                 prior_partials=partials, prior_rows=prior_rows)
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

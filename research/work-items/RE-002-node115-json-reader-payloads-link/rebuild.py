"""Link Wave 20 A JSON reader payloads in Linux x86-64 node #115."""
import argparse
from bisect import bisect_right
from collections import Counter, defaultdict
import json
import mmap
import os
import re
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
    (20, "a", "aaebff4a36571d91375785c830b7bcd00037b7fa5657696b110949b7ed4f2ed6"),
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
        "bin00": unit(directory, "hl_node115_w20_sja_bin-*.hl_node115_w20_sja_bin.*-cgu.00.rcgu.o"),
        "bin12": unit(directory, "hl_node115_w20_sja_bin-*.hl_node115_w20_sja_bin.*-cgu.12.rcgu.o"),
    }

    def method(obj, i, name):
        s, = [s for s in obj.syms if s[1] == 2 and s[2] == i and s[0] == name]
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

    prior_rows = defaultdict(list)
    for suffix, wsha, bsha in (
            ("a", "0482c6670754d1b89682e7799ea31470248007445e75c71771612a73d467a740",
             "9936c861aff993bf39954d32aed1bc117733de3535cc8cf446b6915e3684424e"),
    ):
        prefix = f"RE-005-node115-wave20-serde-json-{suffix}-census"
        table = json.loads(artifact(prefix, "windows.json", wsha))
        inputs = artifact(prefix, "bodies.bin", bsha)
        for i, row in enumerate(table["windows"]):
            v = row["start"]
            if v not in seeds:
                continue
            seed = seeds[v]
            idx = seed["section"]
            reader = units[seed["unit"]]
            detail = table["records"][i]
            require(seed["source_symbol"].split(".llvm.")[0] == detail["symbol"] and detail["start"] == v,
                    "Wave 20 symbol with compiler suffix removed")
            start = row["source"]["offset"]
            func = method(reader, idx, seed["source_symbol"])
            original = reader.symbol_bytes(func)
            require(row["end"] == v+len(original) and inputs[start:start+len(original)] == original and
                    digest(original) == row["source"]["body_sha256"], "prior "+prefix)
            fields = table
            for key in row["relocations"]["pointer"]:
                fields = fields[key]
            require(fields == [dict(offset=p, width=4, kind=k, addend=a) for p, k, a, n in
                               relocations(reader, func)], "prior relocation geometry")
            prior_rows[v].append(dict(id=row["id"], source_offset=start, fields=fields))
    require(sum(map(len, prior_rows.values())) == 11 and all(prior_rows[v][0]["id"] == seed["id"]
            for v, seed in seeds.items()), "Wave 20 source records and canonical IDs")
    anchors = {}
    checked = {}
    for prefix, code_sha, record_sha in (
            ("json-container-lookahead", "d2a5d679294f00f4748a92ac309ccdc90f904149a92c8924af7c2899b19b4a0c",
             "0d8f266ba029c76226f4b3bd1187ebf9ca10766ceaa65084ad68715caffafb1a"),
            ("json-reader-error-copies", "238568713a184dc0d44a33bad72ee2466f62146f0f70ddcec6e8a87729255689",
             "f20d020d4878ae314a0aaf7e9dfaa98a583e2c130c9cf98b62cbd2a4d80902e2")):
        folder = f"RE-002-node115-{prefix}-link"
        code = artifact(folder, "linked-code.bin", code_sha)
        records = json.loads(artifact(folder, "linked-comparison.json", record_sha))["records"]
        for r in records:
            t, n, off = r["start"], r["length"], r["offset"]
            if t not in (0x1dbe700, 0x1d75420, 0x1d77b20):
                continue
            require(frames[t]["end"] == t+n and at(t, n) == code[off:off+n], "earlier visitor helper")
            checked[t] = r
    for look in (0x1dbe700,):
        ops = decode(look)
        peek = ops[103].operands[0].imm
        source = rip(ops[290])
        panic = rip(ops[297])
        require(ops[103].mnemonic == "call" and checked[peek]["length"] == 102 and
                [peek, source, panic] == checked[look]["bindings"], "lookahead bindings")
        length, line, column = struct.unpack("<QII", at(source+8, 16))
        require((line, column) == (570, 9) and at(links[source], length).endswith(b"/serde_json/src/read.rs"),
                "checked reader location")
        anchors[look] = dict(peek=peek, location=source, panic=panic, source_file=links[source],
                             look_id=checked[look]["id"], peek_id=checked[peek]["id"])
        decode(peek)
    panic, = {r["panic"] for r in anchors.values()}
    require(links[panic] in frames, "panic slot")


    # Independent option parser with no role in the measured set.
    t = 0x22a2da0
    ops = decode(t)
    error = ops[417].operands[0].imm
    position = rip(ops[438])
    require(ops[417].mnemonic == "call" and checked[error]["length"] == 71 and
            ops[438].mnemonic == "lea" and ops[445].mnemonic == "call" and rip(ops[445]) == panic and
            checked[peek]["bindings"][4] == checked[error]["bindings"][2] and
            links[position] == links[source] and at(position+8, 16) == at(source+8, 16), "option sequence")
    anchors[t] = dict(error=error, location=position, panic=panic, error_id=checked[error]["id"],
                      offsets=[417, 438, 445])
    decode(error)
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

    def external(opcodes, raw, t, opcode, destination):
        return [off for off in offsets(raw, t, opcode, destination)
                if opcodes.get(off) == (len(opcode)+4, "call")]

    callers = {}
    for v, seed in seeds.items():
        caller = seed["caller"]
        raw = at(caller, frames[caller]["end"]-caller)
        positions = set(offsets(raw, caller, b"\xe8", v)) | set(offsets(raw, caller, b"\xe9", v))
        refs = [(addr-caller, mn) for addr, size, mn, op in prior["MD"].disasm_lite(raw, caller)
                if addr-caller in positions and size == 5 and mn in ("call", "jmp")]
        require(refs, "external reference "+hex(v))
        callers[v] = dict(start=caller, length=len(raw), sha256=digest(raw), refs=refs)


    scanned = Counter()
    direct = set()
    nested = []
    excluded = {r["start"] for r in table["windows"]}
    for t, frame in sorted(frames.items()):
        n = frame["end"]-t
        if t in excluded:
            continue
        if n == 203:
            nested.append(t)
        if not 400 <= n <= 12288:
            continue
        scanned["bounded_frames"] += 1
        raw = at(t, n)
        if not list(offsets(raw, t, b"\xff\x15", panic)) or not list(offsets(raw, t, b"\xe8", peek)):
            continue
        ops = {a-t: (size, mn) for a, size, mn, arg in prior["MD"].disasm_lite(raw, t)}
        panic_sites = external(ops, raw, t, b"\xff\x15", panic)
        peek_sites = external(ops, raw, t, b"\xe8", peek)
        if panic_sites and peek_sites:
            direct.add(t)
            evidence.append(dict(start=t, length=n, sha256=digest(raw), credited=False,
                                 panic=panic_sites, peek=peek_sites))
    adapters = set()
    for t in nested:
        raw = at(t, 203)
        hits = [(a-t, a+5+struct.unpack_from("<i", raw, a-t+1)[0])
                for a, size, mn, arg in prior["MD"].disasm_lite(raw, t)
                if size == 5 and mn == "call" and a+5+struct.unpack_from("<i", raw, a-t+1)[0] in direct]
        if hits:
            adapters.add(t)
            evidence.append(dict(start=t, length=203, sha256=digest(raw), credited=False, nested=hits))
    scanned.update(direct=len(direct), short=len(nested), nested=len(adapters))
    pools = dict(readers=sorted(direct | adapters))

    choices = defaultdict(set)
    trials = {}
    for v, seed in seeds.items():
        obj = units[seed["unit"]]
        s = method(obj, seed["section"], seed["source_symbol"])
        raw = obj.symbol_bytes(s)
        fields = relocations(obj, s)
        require([f[1] for f in fields] == [4, 4, 2, 9] and
                "panic_const_add_overflow" in fields[3][3], "reader fields")
        ref = obj.rels(s[2])[2][3]
        compiler = struct.unpack_from("<QII", obj.section(ref[2]), ref[3]+8)
        observed = struct.unpack("<QII", at(source+8, 16))
        require(ref[2] and compiler[1:] == (597, 9) and observed == (60, 570, 9),
                "preserved reader position difference")
        anchors["position_difference"] = dict(compiler=compiler[1:], target=observed[1:], data_equal=False)
        if "next_value_seed" in s[0]:
            require("10peek_error" in fields[0][3], "map peek")
            slots = [peek, None, source, panic]
            index = 1
        else:
            require("Option" in s[0] and "5error" in fields[1][3], "option error")
            slots = [None, error, position, panic]
            index = 0
        trials[v] = slots, index, fields, raw

    placements = {}
    for v, (slots, index, fields, raw) in trials.items():
        target = prior["read_va"](image, v, len(raw))
        diffs = bytearray()
        for q in pools["readers"]:
            slots[index] = q
            code = link(v, raw, fields, slots)
            diffs.append(sum(a != b for a, b in zip(code, target, strict=True)))
        require(diffs.count(0) == 1, "unique reader payload "+hex(v))
        winner = diffs.index(0)
        slots[index] = pools["readers"][winner]
        placements[v] = dict(slots=slots, index=winner, mismatches_hex=diffs.hex(), field=index,
                             caller=callers[v], direct=slots[index] in direct)

    def resolve(v, obj, field, ref):
        idx, = [i for i, r in enumerate(prior_rows[v][0]["fields"]) if r["offset"] == field[0]]
        kind = "whole-body payload selection" if idx == placements[v]["field"] else "disjoint reader evidence"
        return placements[v]["slots"][idx], kind
    methods, groups, kinds, aliases = {}, [], {}, defaultdict(list)
    for v, seed in seeds.items():
        t = units[seed["unit"]]
        s = method(t, seed["section"], seed["source_symbol"])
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
    require(all(aliases.values()) and len(aliases) == 6, "source aliases")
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
                                method="Wave 20 FDE, external caller and reader helpers",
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

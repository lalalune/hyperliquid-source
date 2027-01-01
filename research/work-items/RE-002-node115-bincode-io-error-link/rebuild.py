"""Link the bincode CGU standard I/O error destructor in Linux x86-64 node #115."""
import argparse
from collections import defaultdict
import inspect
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


def compile_bincode(base, out):
    verifier = base / "RE-005-node115-bincode-fork-cgu-100pct-identity/verify.py"
    recipe = runpy.run_path(str(verifier))
    compile_fn = recipe["compile_thinlto_jemalloc"]
    for text, sha in (
            (recipe["BINCODE_CGU_LIB_RS"], "d4476aaa656cb420483239bca8afc8215d05c79d555c978318389514492cd422"),
            (recipe["APP_MAIN_RS"], "ae1e01cad64d7e23a1eeea2111a91941a6d91f0c60e91e53917206e29b8a4370"),
            (inspect.getsource(compile_fn), "a868c352eaadedc13cc1b12a6dd2920307006609cbc3cae5e3202138182b21b9")):
        require(digest(text.encode()) == sha, "original bincode compiler recipe")
    compile_fn(target_dir=out)
    return out / "release/deps"


def generate(base, directory, bincode, image):
    require(digest(image) == TARGET, "node #115 target")
    prior = runpy.run_path(str(base / "RE-001-node115-l1map-pairs/rebuild.py"))
    frames = {r["start"]: r for r in prior["PREV"]["fde_extents"](image)[1] if r["section"] == ".text"}
    seeds = {r["start"]: r for r in json.loads((HERE / "windows.json").read_bytes())}
    links = prior["PREV"]["relative_relocations"](image)
    omitted = {v: r["length"] for v, r in seeds.items()}
    by_size = defaultdict(list)
    for v, fr in frames.items():
        if all(fr["end"] <= t or v >= t+n for t, n in omitted.items()):
            by_size[fr["end"]-v].append(v)

    def at(v, size):
        require(all(v+size <= t or v >= t+n for t, n in omitted.items()),
                "measured interval in placement")
        return prior["read_va"](image, v, size)

    def unit(root, pattern):
        path, = root.glob(pattern)
        return prior["NAME"]["Object"](path.read_bytes())

    units = {
        f"cgu{i:02d}": unit(directory, f"thinlto_w5_serde_http-*.thinlto_w5_serde_http.*-cgu.{i:02d}.rcgu.o")
        for i in (7, 15)
    }

    units["bincode"] = unit(bincode, "app-*.bincode_cgu_lib-*.bincode_cgu_lib.*-cgu.0.rcgu.o.rcgu.o")

    def method(obj, i):
        s, = [s for s in obj.syms if s[1] == 2 and s[2] == i]
        return s

    evidence = []
    sites = defaultdict(list)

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

    linked_proofs = {}

    def artifact(folder, file, sha):
        blob = (base / folder / file).read_bytes()
        require(digest(blob) == sha, "prior "+folder)
        linked_proofs[folder+"/"+file] = dict(file=file, sha256=sha)
        return blob

    bindings = json.loads(artifact("RE-002-node115-thinlto-external-slots-link", "bindings.json",
                                   "a06bacc4b8558da113cd5064008d689a829fc734f54fb8b80cf37119d49ebb2c"))
    externals = {(k, n): q for k, n, q in bindings["bindings"]}

    wave = "RE-001-node115-first-party-wave4-consolidation"
    original = "RE-005-node115-bincode-fork-cgu-100pct-identity"
    context = "RE-005-node115-bincode-fork-cgu-thinlto-matches"
    consolidated = json.loads(artifact(wave, "census.json",
                                      "bb4c62a9dcc19b3f4e9f694f5b5e5362182fb02c92b37e002390aa91faf28f93"))
    pool = artifact(wave, "bodies.bin", "f02fbb196456efaff48bc67de2e6410b5758ebbcfbccdff6ee74d9e3e63c06d2")
    history = json.loads(artifact(original, "records.json",
                                 "98b7a88bc0536e553d6154e0852afbf12548e462d546274f859c2e67108cdacf"))
    old = artifact(original, "bodies.bin", "d500d4a327a1bceb16cc0cf736eb065fcb2ac0e6e4c424391e2f0892b06b228e")
    formatter = json.loads(artifact(context, "records.json",
                                   "fd529dfb739f3565d333e800dcb436a1036d2137ad59ebc8634192b783fbf87f"))
    fmt_source = artifact(context, "main.rs", "5e211fcc3cbc765c78ccf0e73cd8d670816f8767caed841ed0da91f886a1fb8a")
    require(b"Io {\n        inner: std::io::Error,\n        additional: usize," in fmt_source,
            "DecodeError::Io context")

    def wave_row(v):
        row, = [x for x in consolidated["records"] if x["start"] == v]
        raw = pool[row["source_offset"]:row["source_offset"]+row["bytes"]]
        require(row["component"] == "serialization" and row["end"] == frames[v]["end"] and
                digest(raw) == row["source_body_sha256"], "Wave 4 record")
        return row, raw

    caller = 0x16087a0
    fmt, fmt_input = wave_row(caller)
    owner, = [x for x in formatter["windows"] if int(x["start_va"], 16) == caller]
    raw = at(caller, len(fmt_input))
    require(fmt["source_packet"] == context and owner["label"] == fmt["label"] and
            digest(raw) == fmt["target_body_sha256"] and
            sum(a == b for a, b in zip(raw, fmt_input)) == owner["expected_raw_equal"] and
            frames[caller]["end"] == caller+owner["size_bytes"], "uncredited formatter")
    offsets = {b for field in fmt["relocations"] for b in range(field["offset"], field["offset"]+field["width"])}
    require(len(offsets) == 87*4 and all(fmt_input[p] == 0 for p in offsets) and
            all(x == y or p in offsets for p, (x, y) in enumerate(zip(raw, fmt_input))), "formatter fields")
    ops = decode(caller)

    def lea(p):
        i = ops[p]
        require(i.mnemonic == "lea" and "rip" in i.op_str and i.disp_offset+4 == i.size and
                p+i.disp_offset in offsets, "formatter RIP reference")
        return i.address+i.size+i.disp

    require(at(lea(728), 5) == b"inner" and at(lea(768), 10) == b"additional" and
            ops[754].operands[1].imm == 5 and ops[787].operands[1].imm == 10,
            "I/O variant debug field names and lengths")
    table = lea(735)
    v = links[table]
    require(struct.unpack("<QQ", at(table+8, 16)) == (8, 8) and links[table+24] in frames and
            [q for q, t in links.items() if t == v] == [table] and list(seeds) == [v] and
            table == int(history["cgu_100pct_audit"]["data_tables"]["vtable_sdallocx_drop_va"], 16),
            "unique indirect vtable drop slot")
    seed = seeds[v]
    prior_row, initial = wave_row(v)
    old_trial, = history["windows"]
    obj = units[seed["unit"]]
    fn = method(obj, seed["section"])
    fields = relocations(obj, fn)
    require(seed["id"] == f"node115-fp-w4-{v:x}" and seed["dependency"] == "rust-core" and
            prior_row["source_packet"] == original and old_trial["attribution"] == "cgu_sdallocx_drop_glue" and
            int(old_trial["start"], 16) == v and int(old_trial["end"], 16) == frames[v]["end"] and
            old_trial["symbol"] == prior_row["symbol"] and old_trial["symbol"].split("17h")[0] == fn[0].split("17h")[0]
            and "std..io..error..Error" in fn[0] and old == initial == obj.symbol_bytes(fn) and
            digest(old) == old_trial["compiled_body_sha256"] and
            prior_row["relocations"] == old_trial["relocations"] ==
            [dict(offset=p, width=4, type=k, addend=a) for p, k, a, n in fields], "original compiler evidence")
    require(fn[0] == prior_row["symbol"], "original compiler symbol")
    cross_checks = {}
    for unit, section in (("cgu07", 482), ("cgu15", 405)):
        obj2 = units[unit]
        s2 = method(obj2, section)
        require(obj2.symbol_bytes(s2) == old and relocations(obj2, s2) == fields, "independent W5 compiler")
        rec = prior["profile"](image, frames[v], obj2, s2, links)
        require(len(bytes.fromhex(rec["source_fde"])) == 84 and len(bytes.fromhex(rec["target_fde"])) == 88,
                "Wave 5 FDE length difference")
        cross_checks[unit] = dict(section=section, symbol=s2[0], linked_unwind_equal=False, unwind=rec)
    require([name for p, k, a, name in fields] == ["_rjem_sdallocx"]*4+["_Unwind_Resume"],
            "four deallocations and unwind")
    slots = [externals[k, n] for p, k, a, n in fields]
    require(links[slots[0]] == 0x635de30, "external deallocator slot")
    copies = [q for q in by_size[len(old)] if link(q, old, fields, slots) == at(q, len(old))]
    require(len(copies) == 33, "other equivalent destructors")
    for q in copies:
        decode(q)
    choices = defaultdict(set)
    choices[4].update(copies)
    choices[9].add(externals[9, "_rjem_malloc"])

    def resolve(v, obj, field, ref):
        p, k, a, n = field
        require(a == -4, "PC-relative field")
        return externals[k, n], "external binding"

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
    require(sorted(len(aliases[v]) for v in seeds) == [3], "source alias counts")
    records = []
    linked, sources = bytearray(), bytearray()
    for v, (t, s, original, fields, slots, code) in sorted(methods.items()):
        target = prior["read_va"](image, v, len(code))
        require(code == target and prior["read_va"](image, v+1, len(code)) != code, "raw body "+hex(v))

        require(digest(code) == old_trial["target_body_sha256"] == prior_row["target_body_sha256"] and
                sum(x == y for x, y in zip(old, target)) == old_trial["raw_equal_bytes"] and
                old_trial["relocation_qualified"] and old_trial["relocation_bytes"] == len(fields)*4,
                "retain original comparison")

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
                                method="DecodeError Debug vtable drop slot and complete FDE",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(original)
    proof = dict(compiler_candidates=aliases, prior=linked_proofs, prior_rows=[prior_row, old_trial],
                 component_context=owner, vtable=table, formatter=links[table+24],
                 independent_copies=copies, first_party_credit=False, wave5_checks=cross_checks)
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
    parser.add_argument("--bincode", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    base = args.evidence_root.resolve()
    for wave, name, sha in PROJECTS:
        require(digest((project(base, wave, name) / "Cargo.lock").read_bytes()) == sha, "locked project")
    target = base.parents[1] / "artifacts/node/115/hl-node"
    with tempfile.TemporaryDirectory() as tmp, target.open("rb") as fh:
        require(bool(args.objects) == bool(args.bincode), "supply both compiler directories")
        out = (args.build_dir or Path(tmp)).resolve()
        directory = args.objects or build(base, out)
        bincode = args.bincode or compile_bincode(base, out / "bincode")
        with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as image:
            outputs = generate(base, directory.resolve(), bincode.resolve(), image)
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

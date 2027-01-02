"""Link Error::cause and description for serde_json::Error in Linux x86-64 node #115."""
import argparse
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
    omitted = {v: r["length"] for v, r in seeds.items()}
    def at(v, size):
        require(all(v+size <= t or v >= t+n for t, n in omitted.items()),
                "measured interval in placement")
        return prior["read_va"](image, v, size)

    # The original W5 binary consumes this exact rlib. Use its target
    # dependencies and the matching host proc macros from the same build.
    library = directory / "libserde_json-5e19877a84b10fbf.rlib"
    host = directory.parents[2] / "release/deps"
    require(library.is_file() and host.is_dir(), "W5 serde_json and proc macros")
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu",
                        "--edition=2021", "--crate-name", "json_error_table", "--crate-type", "cdylib",
                        "-C", "lto=thin", "-C", "save-temps=yes", "--emit=link", "-C", "opt-level=3",
                        "-C", "overflow-checks=yes", "-C", "codegen-units=1",
                        "--extern", "serde_json="+str(library), "-L", "dependency="+str(directory),
                        "-L", "dependency="+str(host), "--out-dir", tmp, "probe.rs"], cwd=HERE, check=True)
        file, = sorted(Path(tmp).glob("json_error_table.json_error_table.*-cgu.0.rcgu.o"))
        obj = file.read_bytes()
    table = prior["NAME"]["Object"](obj)
    units = {"table": table}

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

    (entry,) = [s for s in table.syms if s[0] == "as_error"]
    (_, _, _, vt), = table.rels(entry[2])
    vtable = table.section(vt[2])
    require(len(vtable) == 88, "Error vtable size")
    vtrefs = {p: ref for p, k, a, ref in table.rels(vt[2]) if k == 1 and a == 0}
    require(sorted(vtrefs) == [0, 24, 32, 40, 48, 56, 64, 72, 80], "vtable slots")
    for p, marker in [(24, "Debug$GT$3fmt"), (32, "Display$GT$3fmt"), (48, "Error$GT$6source")]:
        require("serde_json..error..Error" in vtrefs[p][0] and marker in vtrefs[p][0], "vtable anchors")
    names = {}
    for p, suffix in [(56, "7type_id"), (64, "11description"), (72, "5cause"), (80, "7provide")]:
        fn = method(table, vtrefs[p][2])
        require("core5error5Error"+suffix in fn[0], "core Error role")
        names[p] = fn[0]

    anchors = {
        24: (0x5c549d0, "62682616f507738a5e30ca0e93a338fc80b335d9ce75df14742d8b9dbe21abc3"),
        32: (0x5c54b60, "36054b3a2b794b1b1db53c3c75cc4628f71c150425f2c3716f225662692db3e3"),
        48: (0x5c54b20, "53c75456bc8eab74d143fc604d9d586a2801b6567dc6d3ac16466be762344b6c")
    }
    for v, expected in anchors.values():
        decode(v)
        require(digest(at(v, frames[v]["end"]-v)) == expected, "Debug, Display and source anchors")
    starts = sorted(q-48 for q, t in links.items() if t == anchors[48][0] and
                    all(links.get(q-48+p) == addr for p, (addr, _) in anchors.items()))
    require(len(starts) == 3, "three serde_json Error vtables")
    targets = {links[q+p]: (q, p) for q in starts for p in (64, 72)}
    require(set(targets) == set(seeds), "all description and cause methods")
    (op, kind, addend, literal), = table.rels(vtrefs[64][2])
    text = table.section(literal[2])
    require((op, kind, addend, len(text)) == (3, 2, -4, 40), "description data")
    choices = defaultdict(set)
    ro = at(0x430400, 0x76e640)
    pos = ro.find(text)
    while pos >= 0:
        choices[2].add(0x430400+pos)
        pos = ro.find(text, pos+1)
    require(len(choices[2]) == 31, "literal census")
    placements = {}
    controls = {}
    for q in starts:
        require(at(q, 88) == vtable and links[q+40] == q-32 and links[q-32] == links[q]
                and links[q-8] == links[q+32], "Error and Display tables")
        description, cause = (links[q+p] for p in (64, 72))
        require(seeds[description]["section"] == vtrefs[64][2] and seeds[cause]["section"] == vtrefs[72][2],
                "compiler methods by table slot")
        previous = description-16
        witness = decode(previous)
        lea = witness[0]
        require(lea.mnemonic == "lea" and "rip" in lea.op_str, "adjacent description address")
        address = lea.address+lea.size+lea.disp
        raw = table.section(vtrefs[64][2])
        fields = relocations(table, method(table, vtrefs[64][2]))
        require(frames[previous]["end"] == previous+len(raw) and address in choices[2] and
                link(previous, raw, fields, [address]) == at(previous, len(raw)), "complete adjacent description")
        placements[description] = dict(table=q, offset=64, sibling=previous, literal=address)
        placements[cause] = dict(table=q, offset=72, inlined_source=links[q+48])
        require(table.section(vtrefs[72][2]) == at(links[q+48], 53), "compiler cause inlines source")

        # These two methods remain uncredited. Preserve the incompatible
        # TypeId object even though the code shape agrees.
        provide, type_id = links[q+80], links[q+56]
        decode(provide)
        require(frames[provide]["end"] == provide+1 and at(provide, 1) == table.section(vtrefs[80][2]),
                "one-byte provide")
        mov = decode(type_id)[3]
        require(mov.mnemonic == "movups" and "rip" in mov.op_str, "TypeId address")
        addr = mov.address+mov.size+mov.disp
        (_, _, _, ref), = table.rels(vtrefs[56][2])
        before, actual = table.section(ref[2]), at(addr, 16)
        require(len(before) == 16 and before != actual, "preserve TypeId mismatch")
        controls[q] = dict(credited=False, provide=provide, type_id=type_id, address=addr,
                           compiler=before.hex(), target=actual.hex(),
                           mismatches=sum(a != b for a, b in zip(before, actual)))
    proof_table = dict(object_sha256=digest(obj), compiler=vtable.hex(), entries=names,
                       tables=starts, anchors=anchors, description_literal=text.hex(), controls=controls)

    def resolve(v, obj, field, ref):
        p, k, a, n = field
        require((p, k, a) == (3, 2, -4) and ref[2] == literal[2], "description operand")
        return placements[v]["literal"], "complete adjacent description"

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
        key = seed["source_symbol"]
        if key in aliases:
            continue
        for name, o in sorted(units.items()):
            for candidate in o.syms:
                if candidate[1] == 2 and candidate[2] and candidate[4] == len(original) and o.symbol_bytes(candidate) == original:
                    candidate_fields = relocations(o, candidate)
                    require([(p, k, a) for p, k, a, n in candidate_fields] ==
                            [(p, k, a) for p, k, a, n in fields], "alias geometry")
                    aliases[key].append(dict(unit=name, section=candidate[2], symbol=candidate[0],
                                           fields=candidate_fields, same_fields=candidate_fields == fields))
    require(Counter(len(aliases[s["source_symbol"]]) for s in seeds.values()) ==
            {1: 6}, "source alias counts")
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
                            source_corruptions=len(original), section=s[2], source_candidates=len(aliases[s[0]]),
                            unwind=unwind(v, t, s),
                            new=row["new"], start_evidence=dict(
                                method="complete FDE, compiler section and external Error vtable",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(original)
    proof = dict(compiler_candidates=aliases, placements=placements, vtables=proof_table)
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

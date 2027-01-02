"""Link the 189-byte Wave 14 MapAccess::next_value_seed methods for node #115."""
import argparse
from collections import defaultdict
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
P = runpy.run_path(str(HERE.parent / "RE-002-node115-clap-alloc-roles-link/rebuild.py"))
TARGET, digest, require, relocations, link = [P[k] for k in
    ("TARGET", "digest", "require", "relocations", "apply")]
CENSUS = "RE-002-node115-ser-encode-wave14-census"
LOCK = "daa6d8f1e844641c5b1c5c681524b143b868fd65dead9ee9ea9bf94a48035315"


def prepare(base, image, prior, archive, excluded):
    frames = {r["start"]: r for r in prior["PREV"]["fde_extents"](image)[1] if r["section"] == ".text"}
    links = prior["PREV"]["relative_relocations"](image)
    sys.path.insert(0, str(base.parents[1] / "tools"))
    from elf_index import sections
    text, = [s for s in sections(image) if s["name"] == ".text"]
    delta = text["offset"] - text["address"]

    def body(v):
        require(v not in excluded, "measured FDE used as a witness")
        return image[v+delta:frames[v]["end"]+delta]

    anchors = {}
    for name, code_hash, report_hash in (
        ("json-container-lookahead", "d2a5d679294f00f4748a92ac309ccdc90f904149a92c8924af7c2899b19b4a0c",
         "0d8f266ba029c76226f4b3bd1187ebf9ca10766ceaa65084ad68715caffafb1a"),
        ("json-reader-error-copies", "238568713a184dc0d44a33bad72ee2466f62146f0f70ddcec6e8a87729255689",
         "f20d020d4878ae314a0aaf7e9dfaa98a583e2c130c9cf98b62cbd2a4d80902e2")):
        directory = base / f"RE-002-node115-{name}-link"
        data = archive(directory / "linked-code.bin", code_hash)
        report = json.loads(archive(directory / "linked-comparison.json", report_hash))
        require(report["target_sha256"] == TARGET, "earlier reader checks")
        for row in report["records"]:
            v, n, i = row["start"], row["length"], row["offset"]
            if n in (102, 303, 355):
                require(body(v) == data[i:i+n] and digest(data[i:i+n]) == row["sha256"], "reader anchor")
                anchors[v] = row
    return frames, links, body, anchors


def compare(a, b):
    return sum(x != y for x, y in zip(a, b, strict=True))


def score(prior, image, frames, links, callers, choices, proof):
    records, groups, source, linked = [], [], bytearray(), bytearray()
    for v, (w, obj, func) in sorted(callers.items()):
        raw = obj.symbol_bytes(func)
        fields = relocations(obj, func)
        require(len(raw) == len(obj.section(func[2])) == frames[v]["end"]-v == w["end"]-v and
                digest(raw) == w["source_body_sha256"] and func[0] == w["source_symbol"], "compiler section")
        require([dict(offset=p, width=4, type=k, addend=a) for p, k, a, name in fields] ==
                w["relocations"], "unaltered input RELA")
        occupied = [i for p, k, a, name in fields for i in range(p, p+4)]
        require(len(set(occupied)) == len(occupied) and min(occupied) >= 0 and
                max(occupied) < len(raw), "disjoint operands")
        target = prior["read_va"](image, v, len(raw))
        require(len(raw)-compare(raw, target) == w["raw_equal_bytes"], "authenticated target")
        pool = choices[v]
        require(pool and len(pool) == len(set(pool)), "distinct candidates")
        scores = [compare(link(v, raw, fields, proposal), target) for proposal in pool]
        require(scores.count(0) == 1, "unique whole-body selection "+hex(v))
        chosen = scores.index(0)
        slots = pool[chosen]
        code = link(v, raw, fields, slots)
        require(code == target, "exact FDE")
        refs, controls = [], []
        for i, (p, k, a, n) in enumerate(fields):
            shifted = list(slots)
            shifted[i] += 8
            controls.append(compare(link(v, raw, fields, shifted), target))
            refs.append(dict(method="whole-body trial", index=len(groups)))
            groups.append(dict(kind=k, name=n, address=slots[i], sites=[(v, p)]))
        require(all(controls) and all(prior["read_va"](image, v+i, len(raw)) != code
                                      for i in (-1, 1)), "binding and boundary controls")
        for i in range(len(raw)):
            bad = bytearray(raw)
            bad[i] ^= 1
            try:
                result = link(v, bad, fields, slots)
            except ValueError as error:
                require(str(error) == "nonzero relocation", "source corruption guard")
            else:
                require(compare(result, target) == 1, "compiler-byte control")
        report = prior["profile"](image, frames[v], obj, func, links)
        fde = bytearray.fromhex(report["source_fde"])
        cie = bytearray.fromhex(report["source_cie"])
        f, c = (int(report[x], 16) for x in ("fde_va", "cie_va"))
        struct.pack_into("<Ii", fde, 4, f+4-c, v-f-8)
        if report["lsda"]:
            slot, = [q for q, target in links.items() if target == 0x5cad7b0]
            require(slot == report["personality_slot"], "unique personality slot")
            struct.pack_into("<i", cie, 19, slot-c-19)
            struct.pack_into("<i", fde, 17, int(report["lsda"], 16)-f-17)
        require(cie.hex() == report["target_cie"] and fde.hex() == report["target_fde"], "linked unwind")
        records.append(dict(id=w["id"], start=v, end=w["end"], length=len(raw), new=False,
                            dependency="vendored-crates", offset=len(linked), source_offset=len(source),
                            source_symbol=func[0], section=func[2], fields=fields, bindings=slots,
                            references=refs, source_sha256=digest(raw), sha256=digest(code),
                            before_raw_equal_bytes=w["raw_equal_bytes"], wrong_per_reference=controls,
                            wrong_binding_mismatches=sum(controls), source_corruptions=len(raw), unwind=report,
                            selected=chosen, candidates=pool, mismatch_bytes=scores))
        source.extend(raw)
        linked.extend(code)

    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(source),
                  linked_sha256=digest(linked), bytes=len(linked), records=records,
                  raw_equal_before=sum(w["before_raw_equal_bytes"] for w in records),
                  reference_groups=groups, placement_evidence=proof)
    return {"source-code.bin": source, "linked-code.bin": linked,
            "linked-comparison.json": (json.dumps(report, separators=(",", ":"))+"\n").encode()}


def generate(base, directory, image):
    prior = runpy.run_path(str(base / "RE-001-node115-l1map-pairs/rebuild.py"))
    inputs = {}

    def archive(path, expected):
        raw = path.read_bytes()
        require(digest(raw) == expected, "prior "+path.name)
        inputs[str(path.relative_to(base))] = expected
        return raw

    items = json.loads(archive(base / CENSUS / "census.json",
        "b62eb0a708af665d7f19bc552e79e8200507af32b43c03fad17f3baf22fac58b"))["windows"]
    original = archive(base / CENSUS / "bodies.bin",
        "71ea2fbe0c237b6e8d1366ed290ac63827b7a2324106fc396292f67cfac6a87c")
    selected = {w["start"]: w for w in items if w["crate"] == "serde_json" and
                "15next_value_seed" in w["source_symbol"] and w["bytes"] == 189}
    require(len(selected) == 16, "Wave 14 cohort")
    frames, links, body, anchors = prepare(base, image, prior, archive, selected)
    path, = sorted(directory.glob("hl_node115_ser_w14_bin-*.hl_node115_ser_w14_lib-*-cgu.05.rcgu.o.rcgu.o"))
    obj = prior["NAME"]["Object"](path.read_bytes())
    func, = [s for s in obj.syms if s[2] == 489 and s[1] == 2]
    raw = obj.symbol_bytes(func)
    aliases = [dict(symbol=s[0], section=s[2], fields=relocations(obj, s)) for s in obj.syms
               if s[1] == 2 and s[2] and s[4] == 189 and obj.symbol_bytes(s) == raw]
    require(len(aliases) == 2, "compiler aliases")
    fields = relocations(obj, func)
    require("10peek_error" in fields[0][3] and "18deserialize_string" in fields[1][3]
            and "24panic_const_add_overflow" in fields[3][3], "probe reference roles")
    for w in selected.values():
        i = w["source_body_offset"]
        require(original[i:i+189] == raw, "original Wave 14 bytes")
    # Derive joint reader groups from independent key and element checks.
    families = defaultdict(dict)
    for v, r in anchors.items():
        if r["length"] != 102:
            families[tuple(r["bindings"])][r["length"]] = v
    readers = {}
    for (peek, loc, panic), pair in sorted(families.items()):
        if 303 not in pair or 355 not in pair or peek not in anchors:
            continue
        n, line, column = struct.unpack("<QII", prior["read_va"](image, loc+8, 16))
        require(anchors[peek]["length"] == 102 and (line, column) == (570, 9)
                and prior["read_va"](image, links[loc], n).endswith(b"/serde_json/src/read.rs")
                and links[panic] in frames, "external lookahead references")
        readers[peek] = dict(key=pair[355], element=pair[303], location=loc, panic=panic)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    candidates = {}
    inspected = 0
    for t in frames:
        if t in selected:
            continue
        block = body(t)
        i = block.find(b"\xe8")
        while 0 <= i <= len(block)-5:
            call = t+i+5+struct.unpack_from("<i", block, i+1)[0]
            if call in readers:
                break
            i = block.find(b"\xe8", i+1)
        else:
            continue
        inspected += 1
        direct, indirect = {}, {}
        for op in md.disasm(block, t):
            if op.mnemonic != "call":
                continue
            arg = op.operands[0]
            if arg.type == 2:
                direct.setdefault(arg.imm, op.address)
            if arg.type == 3 and arg.mem.base == capstone.x86.X86_REG_RIP:
                indirect.setdefault(op.address+op.size+op.disp, op.address)
        for peek, r in readers.items():
            keys = (peek, r["key"], r["element"])
            if all(k in direct for k in keys) and r["panic"] in indirect:
                proposal = peek, t, r["location"], r["panic"]
                candidates[proposal] = dict(start=t, length=len(block), sha256=digest(block),
                                            sites=[direct[k] for k in keys]+[indirect[r["panic"]]])
    pool = sorted(candidates)
    proof = dict(inputs=inputs, lock=LOCK, cgu=path.name, object_sha256=digest(obj.raw), aliases=aliases,
                 readers=readers, inspected=inspected, external=[candidates[k] for k in pool])
    return score(prior, image, frames, links, {t: (w, obj, func) for t, w in selected.items()},
                 {v: pool for v in selected}, proof)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--objects", type=Path)
    mode.add_argument("--build-dir", type=Path)
    parser.add_argument("--evidence-root", type=Path, default=HERE.parent)
    parser.add_argument("--registry", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    base = args.evidence_root.resolve()
    harness = base / CENSUS / "harness"
    require(digest((harness / "Cargo.lock").read_bytes()) == LOCK, "locked probe")
    image = (base.parents[1] / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == TARGET, "node #115")
    with tempfile.TemporaryDirectory() as tmp:
        directory = args.objects
        if not directory:
            out = (args.build_dir or Path(tmp)).resolve()
            subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "-j1", "--release",
                            "--manifest-path", harness / "Cargo.toml", "--target", "x86_64-unknown-linux-gnu",
                            "--target-dir", out], check=True, env=dict(os.environ, RUSTFLAGS="-C save-temps"))
            directory = out / "x86_64-unknown-linux-gnu/release/deps"
        results = generate(base, directory, image)
    from byte_progress import load_registry
    path = (args.registry or base.parent / "byte-windows.json").resolve()
    output = json.loads(results["linked-comparison.json"])
    windows = load_registry(path.parents[1], path)["windows"]
    for r in output["records"]:
        row, = [w for w in windows if w["target"] == "node115" and
                r["start"] < w["end"] and w["start"] < r["end"]]
        require(all(row[k] == r[k] for k in ("id", "start", "end", "dependency")) and
                r["sha256"] == row["target_body_sha256"], "registry identity")
    print("node #115", TARGET)
    print(len(output["records"]), "FDEs,", output["raw_equal_before"], "before,", output["bytes"], "after")
    print(sum(len(r["candidates"]) for r in output["records"]), "trials,",
          len(output["reference_groups"]), "references,",
          sum(r["wrong_binding_mismatches"] for r in output["records"]), "shifted operand differences")
    for name, blob in results.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(blob)
        else:
            require((HERE / name).read_bytes() == blob, "replay "+name)
        print(digest(blob), name)


if __name__ == "__main__":
    main()

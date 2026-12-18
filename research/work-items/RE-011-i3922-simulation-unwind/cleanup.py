"""RE-011 #3922. Simulation body unwind ownership. MIT, compile only."""
import argparse
import io
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
CALL = HERE.parent / "RE-011-i3922-call-result"
GAS = HERE.parent / "RE-011-i3922-estimate-cancellation"
CANCEL = HERE.parent / "RE-011-i3922-call-cancellation"
sys.path[:0] = [str(CALL), str(CANCEL)]
import check_result as result
import cancel
from stages import bind, byte_progress, digest, measure, name, readers, registry, require, rpc, unwind

BIN, DOC = HERE / "cleanup.bin", HERE / "records.json"
TWINS = (0x29e7280, 0x29e9de0, 0x29ec000)
INPUT, MAP, TX, OVERRIDE = 0x29ebee0, 0x29e9670, 0x29f27a0, 0x29ef890
OUTCOME, API, EXEC, STATE = 0x29e2fc0, 0x29ef330, 0x29f0370, 0x29e7050
CALL_BODY, GAS_BODY = 0x2a4dc20, 0x2a52d40
DROP = "core::ptr::drop_in_place::"
KEYS = {TWINS[0]: "6ResultNt", OUTCOME: "7OutcomeE", API: "3ApiE", EXEC: "9ExecutionE",
        STATE: "7HashMapAhj14_", result.ACCOUNT: "7AccountE", result.LOG: "3LogE"}
ESTIMATE = {INPUT: DROP+"<model::estimate::Inputs>", TX: DROP+"<model::estimate::Tx>",
            OVERRIDE: "<model::estimate::Account as core::ops::drop::Drop>::drop",
            MAP: DROP+"<core::option::Option<std::collections::hash::map::HashMap"
            "<[u8; 20], model::estimate::Account, model::estimate::Seed>>>"}


def compile_objects(gas=False, threshold=300, negative=False):
    stage = (result.PREV / "stage.rs").read_text()
    if gas:
        alloc = (CANCEL / "app.rs").read_text().split("// Compile-only external allocator")[1]
        source = "mod estimate;\n// Compile-only external allocator" + alloc.replace(
            "    entry()", "    estimate::entry()")
        inputs = {"estimate.rs": (GAS / "harness.rs").read_bytes()}
        flags = cancel.FLAGS
        if negative:
            flags = [*flags, "--cfg", "smaller"]
    else:
        source = stage[:stage.index("struct Hook")].replace("mod jobs;", "").replace("task::Waker,", "")
        source += (CALL / "output.rs").read_text()
        source += stage[stage.index("enum Api"):stage.index("#[cfg(estimate)]\ntype Job")]
        source += (HERE / "roots.rs").read_text()
        if negative:
            source = source.replace("enum Execution {", "enum Execution { Empty,")
        inputs = {}
        flags = [arg.replace("threshold=400", f"threshold={threshold}") for arg in result.ARGS]
    inputs["probe.rs"] = source.encode()
    selected, elfs = {}, {}
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        for path, data in inputs.items():
            (Path(tmp) / path).write_bytes(data)
        subprocess.run([*flags, "probe.rs"], cwd=tmp, check=True)
        for path in sorted(Path(tmp).glob("*.o")):
            data = path.read_bytes()
            obj = unwind.Object(data)
            elf = rpc.ELFFile(io.BytesIO(data))
            for f in obj.functions():
                sym = f[0][0]
                if gas:
                    matches = [a for a, k in ESTIMATE.items() if name(sym) == k]
                else:
                    matches = [a for a, k in KEYS.items() if "drop_in_place" in sym and k in sym
                               and (a != result.LOG or "3Vec" not in sym)
                               and (a != OUTCOME or "6Result" not in sym)
                               and (a != API or "6Result" not in sym)
                               and (a != result.ACCOUNT or "HashMap" not in sym)]
                for a in matches:
                    require(a not in selected, f"ambiguous {a:#x} {sym}")
                    selected[a], elfs[a] = (obj, *f), elf
    require(set(selected) == set(ESTIMATE if gas else KEYS), f"missing symbol {selected.keys()}")
    if not gas:
        for a in TWINS[1:]:
            selected[a], elfs[a] = selected[TWINS[0]], elfs[TWINS[0]]
    return selected, elfs, dict(command=[*flags, "probe.rs"],
                                inputs={k: digest(v) for k, v in inputs.items()})


def body_of(func):
    obj, _, sec, pos, n = func
    return obj.body(sec, pos, n)[0]


def compare(image, target):
    rows, witnesses, controls, builds, gaps = [], [], {}, {}, []
    blob = bytearray()
    for family, args, addresses in [
            ("call", {}, [*TWINS, OUTCOME, STATE]),
            ("execution", dict(threshold=350), [EXEC, result.LOG]),
            ("estimate", dict(gas=True), [INPUT, MAP])]:
        funcs, elfs, builds[family] = compile_objects(**args)
        for a in addresses:
            row, body, code = measure(funcs[a], a, image, target)
            row["build"] = family
            bind(image, funcs, row, code)
            fields = row["relocations"]
            placed = bytearray(body)
            for f in fields:
                off = f["offset"]
                require(placed[off:off+4] == bytes(4), "RELA field")
                struct.pack_into("<i", placed, off, f["reference"]+f["addend"]-a-off)
            require(placed == code, "placement")
            if row["sites"]:
                table = elfs[a].get_section_by_name(".gcc_except_table."+funcs[a][1][0]).data()
                require(image.read(row["lsda"], len(table), ".gcc_except_table") == table, "LSDA")
                row["lsda_hex"] = table.hex()
            if a not in (*TWINS, INPUT):
                row.pop("source_offset")
                witnesses.append(row)
                continue
            require(not byte_progress.compare(body, code, fields[1:])["relocation_qualified"], "field")
            off = fields[0]["offset"]
            bad = bytearray(code)
            struct.pack_into("<i", bad, off, (OUTCOME if a in TWINS else MAP)-a-off-4)
            require(byte_progress.compare(body, bad, fields)["relocation_qualified"], "masked swap")
            try:
                bind(image, funcs, row, bad)
            except ValueError as exc:
                require(str(exc) == "local callee", "unexpected rejection")
            else:
                raise ValueError("wrong drop accepted")
            if a in TWINS[1:]:
                require(blob == body, "result twin")
            else:
                row["source_offset"] = len(blob)
                blob.extend(body)
                alt, _, builds[family+"_negative"] = compile_objects(**args, negative=True)
                changed = body_of(alt[a])
                require(len(changed) == len(body), "control extent")
                stats = byte_progress.compare(changed, code, fields)
                require(not stats["relocation_qualified"], "layout control")
                controls[family] = dict(sha256=digest(changed), length=len(changed),
                                        delta=stats["non_relocation_difference_offsets"])
            rows.append(row)
        missing = {"call": [API, EXEC], "estimate": [TX, OVERRIDE], "execution": [TWINS[0]]}
        for a in missing[family]:
            code = image.read(a, image.fdes[a]-a, ".text")
            candidate = body_of(funcs[a])
            require(len(candidate) != len(code), "recheck helper")
            gaps.append(dict(build=family, start=a, target_length=len(code), length=len(candidate),
                             source_sha256=digest(candidate), target_sha256=digest(code)))
    return dict(records=rows, witnesses=witnesses, controls=controls, builds=builds, gaps=gaps), bytes(blob)


def incoming(image, target):
    # Scan first, then require instruction alignment within the asserted FDE.
    callers = {0x29effc0: {INPUT: 3}, 0x29f32d0: {INPUT: 2}, 0x2a225c0: {INPUT: 2},
               0x29c87b0: {INPUT: 1, GAS_BODY: 2}, 0x29c1ee0: {CALL_BODY: 2},
               CALL_BODY: dict(zip(TWINS, (2, 1, 1))), GAS_BODY: {INPUT: 2},
               0x2a07040: {TWINS[0]: 4}}
    elf = rpc.ELFFile(io.BytesIO(image.data))
    text = elf.get_section_by_name(".text")
    data, base = text.data(), text["sh_addr"]
    wanted = {*TWINS, INPUT, CALL_BODY, GAS_BODY}
    candidates = {}
    for match in re.finditer(b"[\xe8\xe9]", data[:-4]):
        off = match.start()
        dest = base+off+5+struct.unpack_from("<i", data, off+1)[0]
        if dest in wanted:
            candidates[base+off] = dest
    require(not wanted.intersection(image.relative.values()), "additional RELATIVE reference")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    records = []
    for a, counts in callers.items():
        code = image.read(a, image.fdes[a]-a, ".text")
        frame = target.frame(a)
        hits = []
        for va, size, op, args in md.disasm_lite(code, a):
            if va not in candidates:
                continue
            dest = candidates.pop(va)
            require(op in ("call", "jmp") and size == 5 and int(args, 16) == dest, "rel32")
            hits.append(dict(site=va, op=op, destination=dest,
                             raw=code[va-a:va-a+size].hex()))
        require({h["destination"]: sum(e["destination"] == h["destination"] for e in hits)
                 for h in hits} == counts, "caller multiplicity")
        records.append(dict(start=a, end=image.fdes[a], sha256=digest(code), fde=frame["fde"],
                            lsda=frame["lsda_va"], hits=hits))
    require(not candidates, "additional possible incoming references")
    return records


# Pair the selected calls and cleanup pads in the two worker bodies.
# Columns: protected call, landing pad, cleanup call, stack offset, destination.
PADS = {
    CALL_BODY: [(0x2a4df20, 0x2a4e2a1, 0x2a4e2ac, 0x270, TWINS[2]),
                (0x2a4df8c, 0x2a4e2bc, 0x2a4e2c7, 0x80, TWINS[0]),
                (0x2a4e0e4, 0x2a4e2d7, 0x2a4e2e2, 0x130, TWINS[0]),
                (0x2a4de2e, 0x2a4e2f1, 0x2a4e2fc, 0x80, TWINS[1])],
    GAS_BODY: [(0x2a530c7, 0x2a5351c, 0x2a53535, 0x1b0, API),
               (0x2a53175, 0x2a53545, 0x2a53558, 0x30, API),
               (0x2a53330, 0x2a53568, 0x2a5357d, 0xa0, API),
               (0x2a52f84, 0x2a5358c, 0x2a5359b, 0x30, API)]}


def pads(image, target):
    rows = []
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for a, entries in PADS.items():
        frame = target.frame(a)
        code = image.read(a, image.fdes[a]-a, ".text")
        ops = {va: (op, args, size) for va, size, op, args in md.disasm_lite(code, a)}
        for site, pad, drop, offset, dest in entries:
            region, = [s for s in frame["sites"] if s[0] <= site-a < s[0]+s[1]]
            require(ops[site][0] == "call" and a+region[2] == pad and region[3] == 0,
                    "exception region")
            raw = code[pad-a:drop-a+5]
            seq = list(md.disasm_lite(raw, pad))
            require(seq[0][2:] == ("mov", "rbx, rax") and seq[-1][0] == drop
                    and seq[-1][2:] == ("call", hex(dest)), "landing pad")
            require(seq[-2][2:] == ("lea", f"rdi, [rsp + {offset:#x}]"), "payload")
            if a == GAS_BODY:
                require(len(seq) == 5 and seq[1][2:] == ("cmp", f"byte ptr [rsp + {offset:#x}], 0x25")
                        and seq[2][2:] == ("je", hex(0x2a53582 if offset == 0xa0 else 0x2a53612)),
                        "estimate tag")
            else:
                require(len(seq) == 3, "unconditional result cleanup")
            failure, = [s for s in frame["sites"] if s[0] <= drop-a < s[0]+s[1]]
            panic = a+failure[2]
            p = code[panic-a:panic-a+6]
            require(p[:2] == b"\xff\x15" and panic+6+struct.unpack_from("<i", p, 2)[0]
                    == result.PANIC and image.relative[result.PANIC] == 0x1680cab, "double unwind")
            rows.append(dict(caller=a, site=site, region=region, pad=pad, offset=offset, raw=raw.hex(),
                             cleanup=drop, destination=dest, secondary_region=failure, panic=panic))
    return rows


def register(rows):
    source, proof = [str(p.relative_to(Path.cwd())) for p in (BIN, DOC)]
    windows = []
    current = registry.load()["windows"]
    for j, row in enumerate(rows):
        a = row["start"]
        ident = f"node115-i3922-simulation-unwind-{a:x}"
        label = "estimate input cleanup" if a == INPUT else "simulation result cleanup"
        for w in current:
            if w["target"] == "node115" and a < w["end"] and w["start"] < row["end"]:
                require(w["id"] == ident and w["source"]["body_sha256"] == row["source_body_sha256"],
                        f"overlap {w['id']}")
        windows.append(dict(
            id=ident, component="evm-rpc", target="node115", start=a, end=row["end"],
            dependency="vendored-crates" if a == INPUT else "rust-core",
            label=f"{label} ({a:#x})", target_body_sha256=row["target_body_sha256"],
            source=dict(path=source, encoding="binary", offset=row["source_offset"],
                        body_sha256=row["source_body_sha256"]),
            source_kind="Unplaced Rust compiler drop glue, simulation ownership models",
            boundary_basis="Whole #115 FDE, unwind and direct references in cleanup.py",
            evidence=proof, relocations=dict(path=proof, pointer=["records", j, "relocations"])))
    registry.upsert_windows(windows, shard="research/byte-windows/fp-evm-rpc.json",
                            evidence={p: digest(Path(p).read_bytes()) for p in (source, proof)})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    image, target = readers.Image(), unwind.load_target()
    doc, blob = compare(image, target)
    require((doc, blob) == compare(image, target), "build drift")
    doc.update(target_sha256=readers.SHA, callers=incoming(image, target),
               pads=pads(image, target), resume=result.check_plt(image))
    data = (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode()
    if args.write:
        BIN.write_bytes(blob)
        DOC.write_bytes(data)
    require(BIN.read_bytes() == blob and DOC.read_bytes() == data, "packet drift")
    print("RE-011 #3922 node #115", readers.SHA)
    for key, item in doc["builds"].items():
        print(key, *item["command"])
    print("ELF start end length raw outside fields sites offset")
    for role in ("records", "witnesses"):
        for r in doc[role]:
            print(role, hex(r["start"]), hex(r["end"]), r["end"]-r["start"], r["raw_equal_bytes"],
                  r["equal_non_relocation_bytes"], len(r["relocations"]), len(r["sites"] or []),
                  r.get("source_offset", "-"))
    for r in doc["pads"]:
        print("site pad cleanup destination panic", *(hex(r[k]) for k in
              ("site", "pad", "cleanup", "destination", "panic")))
    for r in doc["gaps"]:
        print("unmatched", r["build"], hex(r["start"]), r["length"], "/", r["target_length"])
    print("control first differences", {k: v["delta"][0] for k, v in doc["controls"].items()})
    print("two builds agree, short frame, opcode, missing field, wrong cleanup rejected")
    print("compiler bodies", len(blob), digest(blob))
    if args.register:
        register(doc["records"])

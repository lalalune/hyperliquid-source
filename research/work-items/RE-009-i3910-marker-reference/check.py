"""RE-009 #3910. Compare one real checkpoint link to the original storage reference audit."""
from collections import Counter
from copy import deepcopy
from pathlib import Path
import argparse
import json
import struct
import sys
import tempfile

import capstone as cs

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
REFERENCE = HERE.parent / "RE-009-i3910-storage-reference-check"
BASELINE_DIR = REFERENCE.parent / 'RE-009-i3910-storage-integration/baseline'
sys.path.insert(0, str(REFERENCE))
import verify
from verify import refs
from refs import require, uc
from linked import digest, export, frame, post_lto
from predict import CREATE, EVM, HUB, SIZES, SYMS, WRITE, compile_fields, hidden, predict, roots

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
AUDIT = {
    "refs.py": "2d7c70993f0045805ba31866d258618438f5004a213172433ae9e03b2006d1c1",
    "verify.py": "3f7bc06d241b05aacefb0b24b4294b2104e4fd35ac65ee9cb5c02f152129401a",
    "records.json": "90a4b20ea87220510c25e02d5b68985dbca5bd79a864c5224c66967359447342",
    "differences.tsv": "5ff215fab755a7788b1933e68a9d3f70a34a94004a37248257cf1814255633f5",
}
POSITIONS = {
    (HUB, 0x1E9): ("base/src/fu.rs", 256, 23),
    (HUB, 0x24A): ("db/src/db_hub.rs", 62, 41),
    (HUB, 0x276): ("db/src/db_hub.rs", 68, 14),
    (HUB, 0x2CF): ("db/src/db_hub.rs", 66, 14),
    (WRITE, 0x24): ("base/src/fu.rs", 256, 23),
}


def write(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def accepted(rows):
    return sum(f["class"] in refs.SAME for row in rows for f in row["fields"])


def prior(target):
    require(Path(verify.__file__).resolve() == (REFERENCE / "verify.py").resolve() and
            Path(refs.__file__).resolve() == (REFERENCE / "refs.py").resolve(), "classifier import")
    require(uc.SHA256 == TARGET, "target")
    for path, sha in AUDIT.items():
        require(digest(((BASELINE_DIR if path in ('records.json', 'differences.tsv') else REFERENCE) / path).read_bytes()) == sha, path)
    old = [r for r in load(BASELINE_DIR / "records.json") if int(r["start"], 16) in SIZES]
    require([int(r["start"], 16) for r in old] == list(SIZES), "prior windows")
    for row in old:
        verify.check(target, row)
    require(accepted(old) == 44, "prior count")
    return old


def capture(target, binary, folder, mode):
    """Write only to an explicitly supplied scratch directory."""
    binary = binary.resolve()
    files = post_lto(binary)
    library = refs.placer.library()
    report = dict(target=TARGET, image_sha256=digest(binary.read_bytes()), mode=mode)
    if mode == "natural":
        sanitized = hidden(target.elf)
        pre = compile_fields(sanitized, files, library)
        report["prediction"] = predict(sanitized, pre)
        # Persist the disjoint predictions before loading the full-image classifier.
        write(folder / "predictions.json", report["prediction"])
        del sanitized
    if mode == "untracked":
        raw = {}
        for s, (obj, sec, off, n) in roots(map(lambda f: uc.Object(f.read_bytes()), files)).items():
            body, mask = obj.body(sec, off, n)
            raw[hex(s)] = dict(body=body.hex(), offsets=[at for at, width in mask if width == 4])
        report["mutant"] = raw
    with tempfile.TemporaryDirectory(dir=folder) as stage:
        for p in files:
            (Path(stage) / p.name).symlink_to(p)
        rows = refs.windows(stage, target, SIZES, library)
    rows.sort(key=lambda r: int(r["start"], 16))
    for row in rows:
        verify.check(target, row)
        # The upstream helper also fills some fields with observed displacements.
        # Never use that body in the independent layout comparison.
        del row["body"]
    links, cell = export(binary, rows, target, files)
    if mode == "natural":
        for row, live in zip(rows, links, strict=True):
            source = pre[row["start"]]
            require(source["object"] == live["object"], "object drift")
            for field, before in zip(row["fields"], source["fields"], strict=True):
                require(all(field[k] == before[k] for k in ("kind", "offset", "compiled", "delta")),
                        "compiled operand drift")
                field.update(addend=before["addend"], candidates=before["candidates"])
    report.update(records=rows, links=links, cell=cell)
    print(mode, report["image_sha256"], len(files), "linked post-ThinLTO objects")
    print(verify.summary(rows))
    return report


def root(target, row, live, cell):
    start = int(row["start"], 16)
    verify.check(target, row)
    n = SIZES[start]
    require(row["bytes"] == n == live["size"] and row["start"] == live["start"], "interval")
    require(refs.plain(live["name"]) == row["symbol"] == SYMS[start], "caller")
    require(live["frame"] == "equal" and frame(target.elf.frame(start)) == live["unwind"], "unwind")
    linked, source = bytes.fromhex(live["linked"]), bytes.fromhex(live["object"])
    require(len(linked) == len(source) == n and digest(source) == row["sha256"], "object bytes")
    mask = [(f["offset"], 4) for f in row["fields"]]
    require(all(source[i:i + 4] == bytes(4) for i, _ in mask), "unfilled compiler operands")
    require(uc.same_code(source, mask, linked), "unexpected linked change")
    raw = target.elf.body(start, n)
    for data, key in ((source, "raw_equal"), (linked, "linked_equal")):
        require(live[key] == sum(a == b for a, b in zip(data, raw, strict=True)), key)
    for f, edge in zip(row["fields"], live["edges"], strict=True):
        at = f["offset"]
        require(edge["offset"] == at and linked[at:at + 4].hex() == edge["operand"], "linked operand")
        disp = struct.unpack_from("<i", linked, at)[0]
        require(int(live["source"], 16) + at + 4 + disp - f["delta"] == int(edge["slot"], 16),
                "linked displacement")
        ref = f["compiled"]
        if "function" in ref or "undefined" in ref:
            require((ref.get("function") or ref.get("undefined")) == edge["symbol"], "linked symbol")
        if "function" in ref:
            require(edge["referent"] == ref["sha256"] and edge["bytes"] == ref["size"], "linked callee")
        if "location" in ref:
            require(ref["location"] == edge["location"], "linked Location")
        if "cell" in ref:
            delta = int(f["to"], 16) - 0x64F01C0
            require(edge["section"] == ".data" and delta in (0, 24) and
                    int(edge["to"], 16) == int(cell["base"], 16) + delta, "Once addressing")
            require(ref["cell"].endswith("10BUILD_MODE"), "static symbol")
        if "data" in ref:
            mask = [(off, 8) for off in ref["pointers"]]
            masked = refs.raw_equal.closure.masked
            require(masked(bytes.fromhex(edge["data"]), mask) == masked(bytes.fromhex(ref["data"]), mask),
                    "linked data")
            require([i for i, _ in edge["pointers"]] == ref["pointers"], "linked data slots")


def compare(target, rows, report):
    require(report["target"] == TARGET, "digest")
    cell = report["cell"]
    require(bytes.fromhex(cell["data"]) == target.read(0x64F01C0, 32) == bytes(24) + struct.pack("<Q", 3),
            "initial writable bytes")
    require([i for i in range(32) if 0x64F01C0 + i in target.node.pointer] == [0] and
            target.node.pointer[0x64F01C0] == 0x1568DE0, "initializer")
    for baseline, row, live in zip(rows, report["records"], report["links"], strict=True):
        root(target, row, live, cell)
        require(baseline["start"] == row["start"] and baseline["sha256"] == row["sha256"], "body drift")
        for prev, now in zip(baseline["fields"], row["fields"], strict=True):
            require(all(prev[k] == now[k] for k in ("offset", "to", "kind", "delta")), "changed target")
    return Counter(f["class"] for r in report["records"] for f in r["fields"])


def verify_natural(target, old, report):
    counts = compare(target, old, report)
    require(counts == Counter(code=34, symbol=19, data=11, location=2, cell=6, position=5), "class totals")
    evidence = {}
    for row, live in zip(report["records"], report["links"], strict=True):
        evidence[row["start"]] = dict(object=live["object"], fields=row["fields"])
        for f in row["fields"]:
            expected = POSITIONS.get((int(row["start"], 16), f["offset"]))
            require((f["class"] == "position") == bool(expected), "position set")
            if expected:
                require(f["compiled"]["location"][0] == expected[0] and
                        target.location(int(f["to"], 16)) == list(expected), "position witness")
            require(f["addend"] in (-4, 20), "RELA addend")
    prediction = predict(hidden(target.elf), evidence)
    require(prediction == report["prediction"], "prediction replay")
    rules = Counter()
    for a, r in prediction["roots"].items():
        s = int(a, 16)
        require(bytes.fromhex(r["placed"]) == target.elf.body(s, SIZES[s]), "placement")
        rules.update(f["rule"] for f in r["fields"])
    require(rules["unique"] == 52 and sum(rules.values()) == 77, "candidate counts")
    return rules


def verify_calibrated(target, natural, control):
    counts = compare(target, natural["records"], control)
    require(counts == Counter(code=34, symbol=19, data=11, location=7, cell=6), "calibration")
    changed = set()
    for a, b in zip(natural["records"], control["records"], strict=True):
        for field, trial in zip(a["fields"], b["fields"], strict=True):
            before = {k: v for k, v in field.items() if k not in ("candidates", "addend")}
            if before == trial:
                continue
            where = (int(a["start"], 16), field["offset"])
            require(field["class"] == "position" and trial["class"] == "location" and
                    trial["compiled"]["location"] == list(POSITIONS[where]), "unexpected change")
            changed.add(where)
    require(changed == set(POSITIONS), "five position changes")


def instructions(body, omit=None):
    """Compare all other instructions after allowing only intra-body branch displacements to move."""
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    records = []
    for ins in decoder.disasm(body, 0):
        if ins.address == omit:
            require(ins.bytes == b"\x48\x8d\x15" + bytes(4), "expected LEA rdx")
            continue
        if ins.group(cs.CS_GRP_JUMP) and ins.imm_size:
            at = ins.operands[0].imm
            require(0 <= at < len(body), "non-local branch")
            records.append((ins.mnemonic, at - (7 if omit is not None and at > omit else 0)))
        else:
            records.append(ins.bytes.hex())
    return records


def verify_untracked(target, natural, control):
    survivors = [r for r in natural["records"] if int(r["start"], 16) in (EVM, CREATE)]
    counts = compare(target, survivors, control)
    require(counts["other"] == 1, "negative classification")
    bad = [f for r in control["records"] for f in r["fields"] if f["class"] == "other"]
    require(bad[0]["offset"] == 0x15F and bad[0]["to"] == hex(HUB) and
            bad[0]["compiled"]["size"] == 834, "parent callee changed")
    for row, link in zip(natural["records"], natural["links"], strict=True):
        name = row["start"]
        altered = control["mutant"][name]
        normal, bad = bytes.fromhex(link["object"]), bytes.fromhex(altered["body"])
        loc = {HUB: 0x1E9, WRITE: 0x24}.get(int(name, 16))
        if loc is None:
            require(bad == normal, "unrelated body changed")
        else:
            require(len(bad) == len(normal) - 7 and instructions(normal, loc - 3) == instructions(bad),
                    "not the expected Location removal")
            offsets = [f["offset"] - (7 if f["offset"] > loc else 0) for f in row["fields"]
                       if f["offset"] != loc]
            require(offsets == altered["offsets"], "untracked masks")


def exterior(target):
    """Follow the outer collection and the Rust-to-C boundary in other FDEs."""
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    for start, delta, expected, name in (
        (0x16941E0, 0x13, 0x169B4A0, None),
        (0x16941E0, 0xB8, 0x1691E20, None),
        (0x16941E0, 0x144, 0x1698E30, None),
        (0x1697060, 0x1F, 0x5D341D0, "rocksdb_checkpoint_object_create"),
        (0x1696E00, 0x111, 0x5D342B0, "rocksdb_checkpoint_create"),
    ):
        length = target.elf.fdes[start]["end"] - start
        pc = start + delta
        ins, = (i for i in decoder.disasm(target.elf.body(start, length), start) if i.address == pc)
        require(ins.mnemonic == "call" and ins.bytes[0] in (0xe8, 0xff), "external call")
        dest = pc + ins.size + struct.unpack("<i", ins.bytes[-4:])[0]
        via = ""
        if ins.bytes[0] == 0xff:
            require(ins.bytes[:2] == b"\xff\x15", "indirect call")
            via, dest = f"via {dest:#x} ", target.node.pointer[dest]
        require(dest == expected and dest in target.elf.fdes, "external destination")
        if name:
            require(target.native[dest] == name, "registered RocksDB function")
        print(f"Outside {pc:#x} {ins.bytes.hex()} {via}-> {dest:#x} {name or ''}".rstrip())


def diagnostic(target):
    trial = load(HERE / "diagnostic.json")
    f = trial["field"]
    ref = f["compiled"]
    live = bytes.fromhex(trial["linked"])
    require(trial["target"] == TARGET and f["to"] == "0x1500b90" and f["offset"] == 0x230,
            "diagnostic identity")
    require(refs.plain(trial["helper_name"]) == ref["function"], "diagnostic helper")
    mask = [(at, 4) for at in ref["fields"]]
    masked = refs.raw_equal.closure.masked
    prior = masked(live, mask)
    require(digest(prior) == ref["sha256"] and refs.judge(target, HUB, f) == "other",
            "diagnostic mismatch")
    have = masked(target.elf.body(0x1500B90, 115), mask)
    diff = [(i, a, b) for i, (a, b) in enumerate(zip(prior, have, strict=True)) if a != b]
    require(diff == [(0x46, 0x8B, 0x8D), (0x5C, 0x8B, 0x8D)], "earlier MOV vs LEA")
    print("Earlier fixture rejected the 115-byte helper at +0x46 and +0x5c outside all eight fields")


def controls(target, report):
    by_start = {int(row["start"], 16): (row, link)
                for row, link in zip(report["records"], report["links"], strict=True)}

    def reject(operation):
        try:
            operation()
        except ValueError:
            return
        raise ValueError("damaged record accepted")

    for s, (row, link) in by_start.items():
        for key in ("object", "linked"):
            broken = deepcopy(link)
            broken[key] = "00" + broken[key][2:]
            reject(lambda: root(target, row, broken, report["cell"]))
        for key in ("cie", "cfa", "lsda"):
            broken = deepcopy(link)
            broken["unwind"][key] = ""
            reject(lambda: root(target, row, broken, report["cell"]))
        for index, f in enumerate(row["fields"]):
            fake = deepcopy(row)
            fake["fields"][index]["to"] = "invalid"
            reject(lambda: root(target, fake, link, report["cell"]))
            broken = deepcopy(link)
            broken["edges"][index]["slot"] = "0x0"
            reject(lambda: root(target, row, broken, report["cell"]))
    print("Rejected 8 code edits, 12 unwind edits and all 154 shifted target and linked fields")
    # Distinct helper copies can pass the classifier and still place the wrong four bytes.
    for s, field in ((HUB, 0x11C), (EVM, 0x1C)):
        row, _ = by_start[s]
        f, = [f for f in row["fields"] if f["offset"] == field]
        compiled = bytearray.fromhex(report["prediction"]["roots"][hex(s)]["placed"])
        wrong = next(int(c, 16) for c in f["candidates"] if c != f["to"])
        struct.pack_into("<i", compiled, field, wrong - (s + field + 4))
        require(compiled != target.elf.body(s, len(compiled)), "wrong copy accepted")
        print(f"Rejected alternative {wrong:#x} at {s:#x}+{field:#x}")


def tabulate(old, report):
    lines = ["window\tfield\tkind\taddend\tbefore\tafter\tlink_destination\tnode_destination\t"
             "candidates\tplacement\tcompiled_reference"]
    for before, row, live in zip(old, report["records"], report["links"], strict=True):
        a = row["start"]
        placed = report["prediction"]["roots"][a]["fields"]
        for prev, f, linked, pick in zip(before["fields"], row["fields"], live["edges"], placed, strict=True):
            ref = f["compiled"]
            name = ref.get("function") or ref.get("undefined") or ref.get("cell") or ref.get("data")
            if "location" in ref:
                name = ":".join(map(str, ref["location"]))
            if "size" in ref:
                name += f' ({ref["size"]} B)'
            lines.append("\t".join(map(str, (a, hex(f["offset"]), f["kind"], f["addend"], prev["class"],
                                            f["class"], linked["to"], f["to"], len(f["candidates"]),
                                            pick["rule"], name))))
    return "\n".join(lines) + "\n"


def disassemble(target, report):
    dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    dis.detail = True
    lines = []
    for row in report["records"]:
        start, n = int(row["start"], 16), row["bytes"]
        lines.append(f'{row["start"]}  {row["symbol"]}  {n} bytes')
        operands, end = [], start
        for ins in dis.disasm(target.elf.body(start, n), start):
            if ins.disp_size == 4 and "rip" in ins.op_str:
                operands.append(ins.address - start + ins.disp_offset)
            if (ins.mnemonic in ("call", "jmp") and ins.imm_size == 4 and
                    not start <= ins.operands[0].imm < start + n):
                operands.append(ins.address - start + ins.imm_offset)
            lines.append(f"{ins.address:x} {ins.bytes.hex():26s} {ins.mnemonic} {ins.op_str}".rstrip())
            end = ins.address + ins.size
        require(end == start + n and operands == [f["offset"] for f in row["fields"]], "decoded fields")
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture", choices=("natural", "untracked", "calibrated"))
    parser.add_argument("--binary", type=Path)
    parser.add_argument("--folder", type=Path, default=HERE)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    folder = args.folder.resolve()
    target = refs.Target()
    old = prior(target)
    if args.capture:
        require(folder != HERE and args.binary is not None, "use --binary and a scratch --folder")
        folder.mkdir(exist_ok=True)
        result = capture(target, args.binary, folder, args.capture)
        if args.capture == "natural":
            verify_natural(target, old, result)
            (folder / "fields.tsv").write_text(tabulate(old, result), encoding="utf-8")
            (folder / "disassembly.log").write_text(disassemble(target, result), encoding="utf-8")
        elif args.capture == "untracked":
            verify_untracked(target, load(folder / "natural.json"), result)
        else:
            verify_calibrated(target, load(folder / "natural.json"), result)
        write(folder / (args.capture + ".json"), result)
        return
    report = load(folder / "natural.json")
    rules = verify_natural(target, old, report)
    require((folder / "fields.tsv").read_text(encoding="utf-8") == tabulate(old, report), "field table")
    require((folder / "disassembly.log").read_text(encoding="utf-8") == disassemble(target, report), "disassembly")
    print("Linux x86-64 #115", TARGET)
    print("Prior", verify.summary(old))
    print("Native probe", verify.summary(report["records"]))
    print("Root        bytes  object  linked  placed  fields  accepted  FDE/CIE/LSDA")
    for r, link in zip(report["records"], report["links"], strict=True):
        print(r["start"], r["bytes"], link["raw_equal"], link["linked_equal"], r["bytes"],
              len(r["fields"]), accepted([r]), link["frame"])
    print("Placement rules", dict(rules))
    print("Startup cell", report["cell"]["init_bytes"], "byte initializer vs",
          target.elf.fdes[0x1568DE0]["end"] - 0x1568DE0, "bytes in #115")
    natural = accepted(report["records"])
    print(f"Natural positions {natural}/77 accepted. No caller bytes added to the registry.")
    exterior(target)
    if args.self_test:
        diagnostic(target)
        verify_untracked(target, report, load(folder / "untracked.json"))
        verify_calibrated(target, report, load(folder / "calibrated.json"))
        print("Untracked control lost two 7-byte LEAs and the parent's shard callee")
        print("Position-informed control changed exactly 5 locations, 71/77 accepted")
        controls(target, report)


if __name__ == "__main__":
    main()

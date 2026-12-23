"""Check the two independent equality edges against node #115. No candidate registration."""
from collections import Counter
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
FRAMES = HERE.with_name("RE-005-node115-trailing-stop-frames")
spec = importlib.util.spec_from_file_location("trailing_frame_115", FRAMES/"verify.py")
f = importlib.util.module_from_spec(spec)
spec.loader.exec_module(f)
check = f.check
MODES = ("rustc", "control", "opening", "closing", "both")


def load():
    return json.loads((HERE/"comparison.json").read_bytes())


def displacements(mode, record, refs):
    """Check every mask source and destination before doing any byte comparison."""
    raw = bytes.fromhex(record["object"])
    linked = bytes.fromhex(record["linked"])
    check(len(linked) == len(raw), "link extent")
    code = f.decode(raw)
    uses = [i for i in code.values() if i.op == "call" or i.rip_at is not None]
    rels, operands = record["relocations"], record["operands"]
    check(len(uses) == len(rels) == len(operands) == len(refs) == 61, "operand count")
    # rustc emits GOTPCREL. The C API emits GOTPCRELX and REX_GOTPCRELX.
    # Diagnostic links use --no-relax. Check opcodes on either side of the link.
    kind = {"call": 4, "lea": 2, "mov": 42, "calli": 41}
    if mode == "rustc":
        kind.update(mov=9, calli=9)
    stops, fields, helpers, copies = set(), set(), {}, set()
    for ins, row, operand, ref in zip(uses, rels, operands, refs, strict=True):
        k = ins.next - 4
        check(k == operand["offset"] == row["offset"], "displacement position")
        check((row["width"], row["addend"], row["kind"]) == (4, -4, kind[ins.op]), "RELA form")
        check(raw[k:k+4] == bytes(4), "object displacement")
        fields.update(range(k, k+4))
        dst = record["frame"]["start"] + k + 4 + struct.unpack_from("<i", linked, k)[0]
        check(dst == operand["destination"], "linked reference")
        for key in ("helper", "external", "literal"):
            check(operand.get(key) == ref.get(key), "binding")
        if "helper" in ref:
            name = ref["helper"]
            check(name in row["symbol"], "helper symbol")
            function = operand["function"]
            if ins.op == "call":
                check(function == dst, "direct call")
            check(helpers.setdefault(name, function) == function, "helper identity")
            if name.startswith("panic"):
                stops.add(ins.va)
        elif "external" in ref:
            check(row["symbol"] == "memcpy", "external")
            copies.add(dst)
        else:
            check(ins.op == "lea", "data reference")
            if "line" in ref:
                check(operand["column"] > 0 and operand["line"] > 0, "location")
    check((len(helpers), len(stops), len(copies), len(fields)) == (11, 3, 1, 244), "coverage")
    check(all(a == b or i in fields for i, (a, b) in enumerate(zip(raw, linked, strict=True))),
          "link changed fixed byte")
    frame = record["frame"]
    cfi = f.frame_rows(bytes.fromhex(record["cie"]), bytes.fromhex(record["fde"]), frame, len(raw))
    states = f.stack(code, cfi, stops)
    check(Counter(states[k][0] for k, ins in code.items() if ins.op in f.CALL) == {128: 48}, "call CFA")
    return fields


def compare_opening(record, fields, target, target_fde, refs):
    raw, linked = (bytes.fromhex(record[k]) for k in ("object", "linked"))
    check(len(raw) == len(target) == 2667, "opening extent")
    check([r["offset"] for r in record["relocations"]] == [r["offset"] for r in refs],
          "no shared mask")
    fde = bytes.fromhex(record["fde"])
    check(fde[:4] + fde[12:] == target_fde[:4] + target_fde[12:], "FDE program")
    for name, body in (("object", raw), ("linked", linked)):
        diffs = {i for i, (a, b) in enumerate(zip(body, target, strict=True)) if a != b}
        check(diffs <= fields, "different instruction outside relocation")
        print(name, "raw equal", len(target)-len(diffs), "fixed equal", len(target)-len(fields))
    check(len(f.decode(raw)) == 634, "instruction count")


def main():
    records = load()
    earlier = json.loads((f.PRETTY/"census.json").read_bytes())
    check(records["target_sha256"] == earlier["target_sha256"] == f.SHA, "input digest")
    old, = earlier["records"]
    refs = old["target_operands"]
    image = f.x86.load_image(expected=f.SHA)
    _, frames = f.x86.eh_frame_records(image.blob, image.sections)
    frame, = [row for row in frames if row["start"] == f.VA]
    check(frame == old["target_frame"], "target frame")
    target = f.read(image, f.VA, frame["end"]-f.VA)
    check(sha256(target).hexdigest() == old["target_body_sha256"], "target body")
    check(f.x86.glob_dat_names(image).get(0x64df508) == "memcpy", "target import")
    f.target_refs(image, target, refs)
    cie = f.read(image, frame["cie"], 24)
    fde = f.read(image, frame["fde"], 80)
    print("Linux x86-64 node #115", f.SHA, hex(f.VA), hex(frame["end"]))
    f.compare("node", target, frame, cie, fde, old["object_relocations"], refs)
    baseline = (f.PRETTY/"bodies.bin").read_bytes()
    for mode, size, moves in zip(MODES, (2670, 2670, 2667, 2670, 2667), (18, 18, 0, 41, 29), strict=True):
        record = records[mode]
        raw = bytes.fromhex(record["object"])
        check(len(raw) == size, "extent")
        fields = displacements(mode, record, refs)
        shifted = sum(a["offset"] != b["offset"] for a, b in zip(record["relocations"], refs, strict=True))
        check(shifted == moves, "shifted reference count")
        print(mode, size, "bytes", shifted, "shifted fields", sha256(raw).hexdigest())
        if mode in ("rustc", "control"):
            check(raw == baseline, "unchanged control")
        elif mode == "opening":
            compare_opening(record, fields, target, fde, refs)
        elif mode == "both":
            n = sum(a != b for a, b in zip(raw, target, strict=True))
            check(n == 1179, "both-edge negative")
            print("both raw differences", n, "no shared mask")
    print("Diagnostic only. Ordinary Rust remains three bytes longer.")


if __name__ == "__main__":
    main()

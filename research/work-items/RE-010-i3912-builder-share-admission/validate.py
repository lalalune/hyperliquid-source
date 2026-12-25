"""RE-010 #3912. Check a complete Rust share-admission STT_FUNC against Linux node #115."""
import argparse
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-005-i3912-order-type-trigger"))
from replay import (Objects, ROOT, SHA, Target, call, check_unwind, compare, controls, digest, dump,
                    inspect_object, loads_evidence, object_name, require, resolve)

VA, END = 0x2D44B30, 0x2D44EEA
OBSERVED = [
    (138, 0x26DC590, "12insert_entry"),
    (198, 0x2DF6730, "errors..Error$GT$"),
    (365, 0x64DFB50, "memcmp"),
    (530, 0x26DC590, "12insert_entry"),
    (559, 0x2C6EB00, "10user_known"),
    (711, 0x2447F90, "10dying_next"),
    (887, 0x2447F90, "10dying_next"),
    (936, 0x246E3A0, "Drop$GT$4drop"),
    (944, 0x63F0A50, "_Unwind_Resume"),
    (950, 0x64DF4C0, "panic_in_cleanup"),
]
PATH = HERE / "comparison.json"
BODY = HERE / "shares.bin"


def edge_check(im, raw, masks, refs):
    fields = []
    for m, ref, (off, dest, term) in zip(masks, refs, OBSERVED, strict=True):
        kind = 9 if off in (365, 950) else 4
        opcode = b"\xff\x15" if kind == 9 else b"\xe8"
        require(m == dict(offset=off, width=4, kind=kind, addend=-4), "unexpected RELA")
        require(term in ref["symbol"] and raw[off-len(opcode):off] == opcode and
                resolve(VA, raw, off) == dest, f"call operand {off}")
        if off == 365:
            require(im.dynamic[dest] == (6, "memcmp"), "memcmp GOT")
        elif off == 950:
            require(im.dynamic[dest] == (8, 0x1680CAB), "panic GOT")
        elif off == 944:
            require(im.dynamic[0x64EE178] == (7, "_Unwind_Resume"), "unwind PLT")
        else:
            require(bool(im.body(dest)), "call to function start")
        fields.append(dict(destination=dest, **ref))
    require(refs[0] == refs[3] and refs[5] == refs[6], "repeated callee")
    return fields


def build(im, folder):
    code, row, profiles = None, None, []
    for count in (16, 4):
        fs = Objects(folder / f"cgu{count}")
        symbol = fs.find("validate_shares", END - VA)
        _, raw, refs = fs.fs[symbol]
        masks = [m for m, _ in refs]
        edges, unwind = inspect_object(fs, symbol, im, VA, True)
        current = dict(start=VA, end=END, size=len(raw), symbol=object_name(symbol),
                       source_offset=0, source_body_sha256=digest(raw),
                       target_body_sha256=digest(im.body(VA)), unwind=unwind,
                       relocations=masks, edges=edges)
        if code is not None:
            # CIE displacement can vary with the other functions in the object.
            require(code == raw and all(row[k] == current[k] for k in row if k != "unwind"),
                    "profile divergence")
        else:
            code, row = raw, current
        functions = []
        for i in (0, 1, 4, 5, 7):
            off, va, _ = OBSERVED[i]
            child = fs.child(symbol, off)
            _, text, operands = fs.fs[child]
            target = im.body(va)
            score = None
            if len(text) == len(target):
                score = compare(text, target, [m for m, _ in operands])
            functions.append(dict(start=va, name=object_name(child),
                                  target_size=len(target), source_size=len(text),
                                  source_sha256=digest(text), target_sha256=digest(target),
                                  source_fields=len(operands),
                                  non_relocation_differences=None if score is None else
                                  len(score["non_relocation_difference_offsets"])))
        profiles.append(dict(cgu=count, callees=functions))
    return code, row, profiles


def document(im, code, row, profiles):
    target = im.body(VA)
    require((row["start"], row["end"], row["size"], row["source_offset"]) ==
            (VA, END, END-VA, 0) and len(target) == len(code) == END-VA, "extent")
    require(row["source_body_sha256"] == digest(code) and
            row["target_body_sha256"] == digest(target), "body digest")
    require("validate_shares" in row["symbol"], "function name")
    masks = row["relocations"]
    fields = edge_check(im, target, masks, row["edges"])
    require(all(code[m["offset"]:m["offset"]+4] == bytes(4) for m in masks), "modified operand")
    score = compare(code, target, masks)
    require(score["relocation_qualified"] and score["non_relocation_bytes"] == 914, "body")
    check_unwind(im, row)
    checks = controls(row, code, target, dict(fields=fields))
    require([profile["cgu"] for profile in profiles] == [16, 4], "profiles")
    for profile in profiles:
        for helper, i in zip(profile["callees"], (0, 1, 4, 5, 7), strict=True):
            va = OBSERVED[i][1]
            require(helper["start"] == va and helper["name"] == row["edges"][i]["symbol"]
                    and helper["target_sha256"] == digest(im.body(va)), "child identity")
    callers = [call(im, 0x2D40AE0, 0x2D413F5, VA, 0xE8), call(im, 0x2D417C0, 0x2D41F54, VA, 0xE8)]
    return dict(target="node115", sha256=SHA, records=[row], fields=fields, fde=im.fdes[VA],
                comparison=score, callers=callers, controls=checks, profiles=profiles)


def candidate(row):
    base = str(HERE.relative_to(ROOT))
    path = base + "/" + PATH.name
    source = dict(path=base + "/" + BODY.name, encoding="binary",
                  offset=row["source_offset"], length=row["size"], body_sha256=row["source_body_sha256"])
    window = dict(id="node115-exchange-builder-shares-2d44b30", label="Validate order builder shares",
                  component="exchange", target="node115", start=VA, end=END,
                  source_kind="first-party clean-room rebuild",
                  boundary_basis="Complete #115 .text FDE, Rust 1.95.0 STT_FUNC, CFI, LSDA, both callers and ten call operands",
                  source=source, target_body_sha256=row["target_body_sha256"], evidence=path,
                  relocations=dict(path=path, pointer=["records", 0, "relocations"]))
    return dict(schema_version=1, windows=[window])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", type=Path)
    ap.add_argument("--capture", action="store_true")
    ap.add_argument("--candidate", type=Path)
    args = ap.parse_args()
    im = Target()
    if args.build:
        code, row, profiles = build(im, args.build)
    else:
        require(not args.capture, "capture requires fresh compiler output")
        data = loads_evidence(PATH.read_bytes())
        code, (row,), profiles = BODY.read_bytes(), data["records"], data["profiles"]
    result = document(im, code, row, profiles)
    if args.capture:
        BODY.write_bytes(code)
        PATH.write_bytes(dump(result))
    require(BODY.read_bytes() == code and PATH.read_bytes() == dump(result), "reproduction")
    if args.candidate:
        args.candidate.write_bytes(dump(candidate(row)))
    print(f"{SHA} {VA:#x}..{END:#x}: {result['comparison']['equal_non_relocation_bytes']} equal outside 10 RELAs")
    print(f"controls {result['controls']}")


if __name__ == "__main__":
    main()

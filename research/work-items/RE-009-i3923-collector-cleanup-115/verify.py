"""Bind the live ABCI collector's allocation unwind to its Zip destructor."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / "research/work-items"
sys.path[:0] = [str(ROOT / "tools"), str(ITEMS / "RE-009-i3923-apply-block-pair-115")]
import collector
import unwind_compare_115 as uc

JOIN, COLLECT, ROW, CLEANUP = 0x4e44ef0, 0x5b30c10, 0x5b232a0, 0x5b1a1c0
SLOTS = {0x64df498: 0x141e264, 0x64df480: 0x6355830, 0x64df4a0: 0x635de30}


def _strict_object_pairs_212_2034(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def check(ok, why):
    if not ok:
        raise ValueError(why)


def raw(model):
    return bytes.fromhex(model["body"])


def reference(image, address):
    return image.body(address, image.fdes[address]["end"] - address)


def decode(data):
    code = list(capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(data, 0))
    check(sum(i.size for i in code) == len(data), "decode")
    return [i for i in code if i.mnemonic == "call"]


def destination(insn, start):
    check(insn.bytes[:-4] in (b"\xe8", b"\xff\x15"), "call form")
    return start + insn.address + insn.size + int.from_bytes(insn.bytes[-4:], "little", signed=True)


def audit_fields(model):
    data = raw(model)
    fields = model["fields"]
    prev = 0
    for off, kind, add, _ in fields:
        check(off >= prev and kind in (2, 4, 9) and add == -4
              and data[off:off+4] == bytes(4), "field")
        prev = off+4
    return {off+i for off, *_ in fields for i in range(4)}


def compare(model, target):
    mask = audit_fields(model)
    check(len(raw(model)) == len(target), "extent")
    return [i for i, (x, y) in enumerate(zip(raw(model), target)) if x != y and i not in mask]


def bind_calls(image, model):
    target = reference(image, COLLECT)
    check(len(target) == 787 and len(raw(model)) == 772, "collector extent")
    audit_fields(model)
    expected = [0x64df498, 0x64df480, 0x64df4a0, ROW, 0x64df4a0, 0x64df4a0, CLEANUP, 0x63f0a50]
    labels = ["12handle_error", "_rjem_malloc", "_rjem_sdallocx", "drop_in_place$LT$core..result..Result",
              "_rjem_sdallocx", "_rjem_sdallocx", "drop_in_place$LT$core..iter..adapters..zip..Zip", "_Unwind_Resume"]
    roles, log = {}, []
    for a, b, ref, dest, label in zip(decode(target), decode(raw(model)), model["fields"], expected, labels, strict=True):
        pos, kind, _, name = ref
        check(pos == b.address+b.size-4 and kind == (9 if dest in SLOTS else 4)
              and label in name, "collector role")
        check(a.bytes[:-4] == b.bytes[:-4] and destination(a, COLLECT) == dest, "collector destination")
        if dest in SLOTS:
            check(image.slots[dest] == hex(SLOTS[dest]), "GOT")
        check(roles.setdefault(name, dest) == dest, "ambiguous symbol")
        log.append([a.address, b.address, hex(dest)])
    check(len(roles) == 6, "distinct roles")
    for code, sites in [(target, image.frame(COLLECT)["sites"]), (raw(model), model["sites"])]:
        calls = decode(code)
        landing = len(code)-19
        check([list(s) for s in sites] == [[134, 6, landing, 0], [140, len(code)-140, 0, 0]],
              "allocation exception region")
        check(calls[0].address == 134 and calls[6].address == landing+6
              and calls[7].address == landing+14, "landing pad calls")
    return roles, log


def place(model, roles):
    """No destination body or historical address list is an input to placement."""
    body = bytearray(raw(model))
    audit_fields(model)
    check([field[:2] for field in model["fields"]] == [[41, 9], [148, 4], [184, 9], [234, 9]], "cleanup fields")
    for off, kind, add, name in model["fields"]:
        check(name in roles and ((kind == 9 and name == "_rjem_sdallocx")
              or (kind == 4 and "drop_in_place$LT$core..result..Result" in name)), "cleanup role")
        struct.pack_into("<i", body, off, roles[name] + add - (CLEANUP+off))
    return bytes(body)


def report(image, three, four):
    join = reference(image, JOIN)
    check(not compare(four["join"], join) and len(join) == 224, "live join")
    call, = [i for i in decode(join) if i.address == 0x7e]
    check(destination(call, JOIN) == COLLECT and any(
        o == 0x7f and k == 4 and "16in_place_collect" in n for o, k, _, n in four["join"]["fields"]),
        "join target")
    compiled = four["collector"]
    roles, calls = bind_calls(image, compiled)
    traces = [collector.trace(b) for b in [reference(image, COLLECT), raw(compiled)]]
    check([r[1:] for r in traces[0]["stores"]] == [r[1:] for r in traces[1]["stores"]], "row store order")
    row, = [n for n, addr in roles.items() if addr == ROW]
    cleanup, = [n for n, addr in roles.items() if addr == CLEANUP]
    check(not compare(four["helpers"][row], reference(image, ROW)), "row drop")
    check(any(k == 4 and n == cleanup for _, k, _, n in three["collector"]["fields"]), "cleanup symbol")
    model = three["helpers"][cleanup]
    linked = place(model, roles)
    target = reference(image, CLEANUP)
    check(linked == target and len(target) == 253, "placed cleanup")
    check(image.frame(CLEANUP)["sites"] is None and model["sites"] is None, "cleanup LSDA")
    control = compare(four["helpers"][cleanup], target)
    check(len(control) == 123, "same-size control")
    return linked, dict(sha256=uc.SHA256, target=hex(CLEANUP), source_sha256=sha256(raw(model)).hexdigest(),
                        linked_sha256=sha256(linked).hexdigest(), raw_before=sum(x == y for x, y in zip(raw(model), target)),
                        raw_after=len(linked), four_unit_control_differences=control, collector_calls=calls, row_traces=traces)


def main():
    args = argparse.ArgumentParser()
    args.add_argument("--rebuild", action="store_true")
    options = args.parse_args()
    models = [json.loads((HERE / f"c{i}.json").read_bytes()) for i in (3, 4)]
    if options.rebuild:
        sys.path.insert(0, str(HERE))
        from build import compile_case
        for i, model in zip((3, 4), models):
            check(compile_case(ROOT, i) == model, "Rust objects")
    linked, rec = report(uc.load_target(), *models)
    check(linked == (HERE / "linked.bin").read_bytes(), "linked output")
    check(rec == json.loads((HERE / "records.json").read_bytes(), object_pairs_hook=_strict_object_pairs_212_2034), "report")
    print("Live Zip cleanup 242 -> 253/253, collector 772 vs 787 (unmatched)")


if __name__ == "__main__":
    main()

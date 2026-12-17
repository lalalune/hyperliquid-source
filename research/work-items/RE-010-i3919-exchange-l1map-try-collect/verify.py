"""RE-010. Rebuild node 115 0x50fa520 and 0x50fa820 (core try_process into Result<L1Map, E>).

Both are 766-byte core::iter::adapters::try_process instantiations reached from exchange code: they
collect Result<(String, value), E> items through a GenericShunt into a Vec (0x5ba6e50 or 0x5b7f730,
one per iterator type), call the String-keyed L1Map row builder 0x4dbf670, and on an error residual
(E tag != 0x1a2) drop the map inline. They are recorded with a rust-core dependency tag. The row
builder 0x4dbf670 is rebuilt by the same probe as an unclaimed control (its window belongs to
RE-010-i3919-exchange-l1map-from-string-rows).
"""
import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/exchange115/l1map-try-collect"
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-002-node115-std-census"),
                str(HERE.parent / "RE-001-node115-foundation-utc-time")]
from bole_rate115 import load_image
from byte_progress import compare, digest, load_registry, require
from census import object_functions
from compare import object_operands, payload
from elf_index import sections

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
GOT, PLT = 9, 4
CODE = {
    "collect_a": (0x5BA6E50, None),
    "collect_b": (0x5B7F730, None),
    "from_rows": (0x4DBF670, "node115-i3919-exchange-l1map-from-string-rows-4dbf670"),
    "_rjem_sdallocx": (0x635DE30, "node115-native-w3-tls-0320"),
    "dying_next": (0x51E4170, "node115-w20-sysroot-mono-51e4170"),
    "drop_err": (0x50F0280, None),
    "_Unwind_Resume": (0x63F0A50, None),
    "panic_in_cleanup": (0x1680CAB, "node115-std-1680cab"),
    "dedup_by": (0x5B2CD40, "node115-i3919-exchange-l1map-from-string-rows-dep-5b2cd40"),
    "btree_from_iter": (0x515DC90, "node115-coll-w12-515dc90"),
    "shrink_to": (0x5804820, "node115-w20-unattributed-b-5804820"),
    "insertion_sort": (0x53E7100, "node115-coll-w12-53e7100"),
    "driftsort_main": (0x4F3C480, "node115-coll-w12-4f3c480"),
    "drop_deque": (0x4DE8050, "node115-w20-unattributed-b-4de8050"),
    "drop_vec": (0x4DFD0B0, "node115-w20-unattributed-b-4dfd0b0"),
}
SYMBOL = {
    "collect_a": "spec_from_iter..SpecFromIter",
    "collect_b": "spec_from_iter..SpecFromIter",
    "from_rows": "L1Map$LT$K$C$V$GT$9from_rows",
    "_rjem_sdallocx": "_rjem_sdallocx",
    "dying_next": "10dying_next",
    "drop_err": "drop_in_place$LT$core..result..Result$LT$core..convert..Infallible$C$exch..E$GT$$GT$",
    "_Unwind_Resume": "_Unwind_Resume",
    "panic_in_cleanup": "panic_in_cleanup",
    "dedup_by": "8dedup_by",
    "btree_from_iter": "btree..map..BTreeMap",
    "shrink_to": "9shrink_to",
    "insertion_sort": "insertion_sort_shift_left",
    "driftsort_main": "driftsort_main",
    "drop_deque": "drop_in_place$LT$alloc..collections..vec_deque..VecDeque",
    "drop_vec": "drop_in_place$LT$alloc..vec..Vec",
}
def tp_fields(collect):
    return {0x6B: (PLT, collect), 0x7A: (PLT, "from_rows"), 0x1B5: (GOT, "_rjem_sdallocx"), 0x1F5: (GOT, "_rjem_sdallocx"),
            0x21F: (PLT, "dying_next"), 0x23A: (GOT, "_rjem_sdallocx"), 0x247: (PLT, "dying_next"),
            0x2CE: (GOT, "_rjem_sdallocx"), 0x2EC: (PLT, "drop_err"), 0x2F4: (PLT, "_Unwind_Resume"),
            0x2FA: (GOT, "panic_in_cleanup")}
FUNCS = [
    dict(name="try_collect_l1map_a", start=0x50FA520, end=0x50FA81E, claim=True, marker="try_process", next="it_next",
         dependency="rust-core", fields=tp_fields("collect_a"), callers=(0x5391B78,)),
    dict(name="try_collect_l1map_b", start=0x50FA820, end=0x50FAB1E, claim=True, marker="try_process", next="it_next2",
         dependency="rust-core", fields=tp_fields("collect_b"), callers=(0x539C998,)),
    dict(name="l1map_from_string_rows", start=0x4DBF670, end=0x4DBF77F, claim=False, marker="9from_rows", next=None,
         fields={0x2D: (PLT, "dedup_by"), 0x67: (PLT, "btree_from_iter"), 0xA0: (PLT, "shrink_to"),
                 0xCE: (PLT, "insertion_sort"), 0xDE: (GOT, "driftsort_main"), 0xF0: (PLT, "drop_deque"),
                 0xF8: (PLT, "_Unwind_Resume"), 0x103: (PLT, "drop_vec"), 0x10B: (PLT, "_Unwind_Resume")},
         callers=(0x50FA599, 0x50FA899)),
]


def operands_of(obj, symbol):
    secs = sections(obj)
    named = {s["name"]: s for s in secs}
    symbols = payload(obj, named[".symtab"])
    rows = []
    if ".rela.text." + symbol not in named:
        require(not object_operands(obj, symbol), "operands without relocations")
        return rows
    relocs = struct.iter_unpack("<QQq", payload(obj, named[".rela.text." + symbol]))
    for op, (_, info, _) in zip(object_operands(obj, symbol), relocs, strict=True):
        index = struct.unpack_from("<H", symbols, 24 * (info >> 32) + 6)[0]
        rows.append((*op[:3], op[3] or secs[index]["name"]))
    return rows


def build(name):
    out = WORK / name
    env = {**os.environ, "RUSTFLAGS": "-C link-arg=-Wl,--unresolved-symbols=ignore-all"}
    subprocess.run(["cargo", "+1.95.0", "rustc", "--quiet", "--release", "--offline", "--locked",
                    "--manifest-path", HERE / "probe/Cargo.toml", "-p", "exch", "--lib",
                    "--target-dir", out, "--", "-Csave-temps"],
                   check=True, cwd=ROOT, stderr=subprocess.DEVNULL, env=env)
    objects, bodies = {}, []
    for path in sorted((out / "release/deps").glob("exch.exch.*.rcgu.o")):
        obj = path.read_bytes()
        for symbols, body, _ in object_functions(obj):
            objects[symbols[0]] = obj
            bodies.append((symbols, body, obj))
    rebuilt = {}
    for f in FUNCS:
        rows = []
        for symbols, body, obj in bodies:
            if not any(f["marker"] in s for s in symbols) or len(body) != f["end"] - f["start"]:
                continue
            ops = operands_of(obj, symbols[0])
            if f["next"] is not None:
                collector = [op[3] for op in ops if op[0] == 0x6B][0]
                nexts = {op[3] for op in operands_of(objects[collector], collector) if op[3].startswith("it_next")}
                if nexts != {f["next"]}:
                    continue
            rows.append((body, ops))
        require(len(rows) == 1, "expected one rebuilt body for " + f["name"])
        rebuilt[f["name"]] = rows[0]
    return rebuilt


def read(image, address, size):
    at = image.offset(address)
    return bytes(image.blob[at:at + size])


def dynamic_symbols(image):
    if getattr(image, "glob_dat", None) is None:
        dynsym, dynstr = image.named[".dynsym"], image.named[".dynstr"]
        found = {}
        for slot, kind, _, index in image.relocations():
            if kind == 6:
                at = dynstr["offset"] + struct.unpack_from("<I", image.blob, dynsym["offset"] + 24 * index)[0]
                found[slot] = "sym:" + bytes(image.blob[at:image.blob.index(bytes(1), at)]).decode()
        image.glob_dat = found
    return image.glob_dat


def bind(func, body, operands, linked, image, registry):
    start = func["start"]
    require(len(body) == len(linked) == func["end"] - start, "extent")
    require([op[0] for op in operands] == sorted(func["fields"]), "relocation offsets")
    bindings, masks = [], []
    for off, kind, addend, symbol in operands:
        want, role = func["fields"][off]
        require(kind == want and addend == -4, "relocation")
        dest = start + off + 4 + struct.unpack_from("<i", linked, off)[0]
        code, window_id = CODE[role]
        row = {"offset": off, "role": role, "address": hex(dest)}
        if kind == GOT:
            value = image.relative().get(dest)
            if value is None:
                value = dynamic_symbols(image).get(dest)
            require(value == code, "linked operand")
            row["slot_value"] = hex(code) if isinstance(code, int) else code
        else:
            require(dest == code, "linked operand")
        require(SYMBOL[role] in symbol, "source symbol")
        if window_id is not None:
            window = registry.get(window_id)
            require(window is not None and window["start"] == code, "registered callee")
            row["callee_window"] = window_id
        bindings.append(row)
        masks.append({"offset": off, "kind": kind, "addend": addend, "width": 4})
    metrics = compare(body, linked, masks)
    require(metrics["relocation_qualified"], "instruction mismatch")
    return bindings, masks, metrics


def rejected(*args):
    try:
        bind(*args)
    except ValueError as error:
        return str(error)
    raise ValueError("accepted corruption")


def controls(func, body, operands, linked, image, registry):
    counts = {}
    for at in range(len(linked)):
        changed = bytearray(linked)
        changed[at] ^= 1
        reason = rejected(func, body, operands, bytes(changed), image, registry)
        counts[reason] = counts.get(reason, 0) + 1
    n = 4 * len(func["fields"])
    expected = {"instruction mismatch": len(linked) - n, "linked operand": n}
    require(counts == {k: v for k, v in expected.items() if v}, "byte controls")
    for i in range(len(operands)):
        renamed = [*operands]
        renamed[i] = (*operands[i][:3], "other")
        reason = rejected(func, body, renamed, linked, image, registry)
        require(reason == "source symbol", "symbol control")
        counts[reason] = counts.get(reason, 0) + 1
    return counts


def direct_callers(image, start):
    text = [s for s in sections(image.blob) if s["name"] == ".text"][0]
    found = []
    base, data = text["address"], payload(image.blob, text)
    for opcode in (b"\xe8", b"\xe9"):
        at = data.find(opcode)
        while at != -1:
            if at + 5 <= len(data) and base + at + 5 + struct.unpack_from("<i", data, at + 1)[0] == start:
                found.append(base + at)
            at = data.find(opcode, at + 1)
    return sorted(found)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = load_image(expected=TARGET)
    relative = image.relative()
    image.relative = lambda: relative
    registry = {w["id"]: w for w in load_registry(ROOT)["windows"]}
    first, second = build("a"), build("b")
    records, unclaimed, rebuilt, offset = [], [], b"", 0
    for func in FUNCS:
        start, end = func["start"], func["end"]
        require(image.exact_fde(start) == (start, end), "FDE")
        linked = read(image, start, end - start)
        body, operands = first[func["name"]]
        require((body, operands) == second[func["name"]], "second build differs")
        bindings, masks, metrics = bind(func, body, operands, linked, image, registry)
        callers = direct_callers(image, start)
        require(tuple(callers) == func["callers"], "direct callers")
        counts = controls(func, body, operands, linked, image, registry)
        print(func["name"], hex(start), metrics["bytes"], "bytes,", metrics["equal_non_relocation_bytes"], "/",
              metrics["non_relocation_bytes"], "outside", len(masks), "operands,", counts)
        print("  direct call/jmp sites", [hex(c) for c in callers], "two builds agree")
        if not func["claim"]:
            unclaimed.append({"name": func["name"], "start": start, "end": end, "comparison": metrics,
                              "direct_callers": [hex(c) for c in callers]})
            continue
        records.append({"name": func["name"], "start": start, "end": end, "source_offset": offset,
                        "source_body_sha256": digest(body), "target_body_sha256": digest(linked),
                        "target_hex": linked.hex(), "relocations": masks, "bindings": bindings,
                        "comparison": metrics, "corruptions_rejected": counts,
                        **({"dependency": func["dependency"]} if func.get("dependency") else {}),
                        "direct_callers": [hex(c) for c in callers]})
        rebuilt += body
        offset += len(body)
    proof = {"target_sha256": TARGET, "rustc": "1.95.0", "records": records, "unclaimed_controls": unclaimed}
    for name, data in (("bindings.json", json.dumps(proof, indent=2)), ("rebuilt.hex", rebuilt.hex())):
        if args.save:
            (HERE / name).write_text(data + "\n")
        require((HERE / name).read_text() == data + "\n", "archive differs: " + name)


if __name__ == "__main__":
    main()

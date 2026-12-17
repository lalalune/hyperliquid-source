"""RE-010. Rebuild the exchange L1Map row builder 0x4dc00f0; compare it with node #115.

0x4dc00f0 takes a Vec of 40-byte rows keyed by u64, stable-sorts it by key (insertion sort 0x53e5c30
below 21 rows, else driftsort_main through the GOT), dedups equal keys keeping the last value
(0x5b2e5b0), and builds Large(BTreeMap) above 64 rows (0x5153700) or a shrunk Small(VecDeque)
(0x580a260). Both direct call sites are pinned and lie in exchange windows. Its two std
callees, the dedup 0x5b2e5b0 and BTreeMap::from_iter 0x5153700, are rebuilt as unclaimed controls:
other packets already register them (RE-010-i3919-exchange-dedup-s22-wave5 and the foundation
L1Map library window node115-alt-l1map-library-5153700).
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
WORK = ROOT / "work/exchange115/l1map-from-rows"
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-002-node115-std-census"),
                str(HERE.parent / "RE-001-node115-foundation-utc-time")]
from bole_rate115 import load_image
from byte_progress import compare, digest, load_registry, require
from census import object_functions
from compare import object_operands, payload
from elf_index import sections

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
GOT, PLT = 9, 4
EXCHANGE_CALLERS = {0x50FAB99: "node115-i3919-w3-exchange-50fab20", 0x50FB7F9: "node115-i3919-w3-exchange-50fb780"}
CODE = {
    "dedup_by": (0x5B2E5B0, None),
    "btree_from_iter": (0x5153700, None),
    "shrink_to": (0x580A260, "node115-w20-unattributed-b-580a260"),
    "insertion_sort": (0x53E5C30, "node115-coll-w12-53e5c30"),
    "driftsort_main": (0x4F44320, "node115-coll-w12-4f44320"),
    "drop_deque": (0x4DEE250, "node115-w20-unattributed-b-4dee250"),
    "drop_vec": (0x4DEBFC0, "node115-w20-unattributed-b-4debfc0"),
    "_Unwind_Resume": (0x63F0A50, None),
    "_rjem_sdallocx": (0x635DE30, "node115-native-w3-tls-0320"),
    "_rjem_malloc": (0x6355830, "node115-native-w3-tls-0315"),
    "vec_from_iter": (0x5AD3BD0, "node115-coll-w12-5ad3bd0"),
    "bulk_push": (0x4CDD8B0, "node115-rsc-4cdd8b0"),
    "handle_alloc_error": (0x141E251, "node115-reserve-failure-141e251"),
    "driftsort_pairs": (0x4F39680, "node115-coll-w12-4f39680"),
    "drop_vec_pairs": (0x51B62E0, "node115-w20-unattributed-b-51b62e0"),
}
SYMBOL = {
    "dedup_by": "8dedup_by",
    "btree_from_iter": "btree..map..BTreeMap",
    "shrink_to": "9shrink_to",
    "insertion_sort": "insertion_sort_shift_left",
    "driftsort_main": "driftsort_main",
    "drop_deque": "drop_in_place$LT$alloc..collections..vec_deque..VecDeque",
    "drop_vec": "drop_in_place$LT$alloc..vec..Vec",
    "_Unwind_Resume": "_Unwind_Resume",
    "_rjem_sdallocx": "_rjem_sdallocx",
    "_rjem_malloc": "_rjem_malloc",
    "vec_from_iter": "spec_from_iter..SpecFromIter",
    "bulk_push": "btree6append",
    "handle_alloc_error": "handle_alloc_error",
    "driftsort_pairs": "driftsort_main",
    "drop_vec_pairs": "drop_in_place$LT$alloc..vec..Vec",
}
FUNCS = [
    dict(name="l1map_from_rows", start=0x4DC00F0, end=0x4DC0200, claim=True, marker="4exch8rows_map",
         fields={0x2D: (PLT, "dedup_by"), 0x68: (PLT, "btree_from_iter"), 0xA1: (PLT, "shrink_to"),
                 0xCF: (PLT, "insertion_sort"), 0xDF: (GOT, "driftsort_main"), 0xF1: (PLT, "drop_deque"),
                 0xF9: (PLT, "_Unwind_Resume"), 0x104: (PLT, "drop_vec"), 0x10C: (PLT, "_Unwind_Resume")},
         callers=tuple(sorted(EXCHANGE_CALLERS))),
    dict(name="vec_dedup_by_last_wins", start=0x5B2E5B0, end=0x5B2E730, claim=False,
         marker="Vec$LT$T$C$A$GT$8dedup_by",
         fields={0xA8: (GOT, "_rjem_sdallocx"), 0xBF: (GOT, "_rjem_sdallocx")}, callers=(0x4DC011C,)),
    dict(name="btreemap_from_iter_rows", start=0x5153700, end=0x5153878, claim=False,
         marker="btree..map..BTreeMap$LT$K$C$V$GT$$u20$as$u20$core..iter..traits..collect..FromIterator",
         fields={0x17: (PLT, "vec_from_iter"), 0x58: (GOT, "_rjem_malloc"), 0xCE: (PLT, "bulk_push"),
                 0x10F: (GOT, "_rjem_sdallocx"), 0x136: (PLT, "insertion_sort"), 0x14B: (GOT, "handle_alloc_error"),
                 0x158: (GOT, "driftsort_pairs"), 0x16C: (PLT, "drop_vec_pairs"), 0x174: (PLT, "_Unwind_Resume")},
         callers=(0x4DC0157,)),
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
    found = {f["marker"]: [] for f in FUNCS}
    for path in sorted((out / "release/deps").glob("exch.exch.*.rcgu.o")):
        obj = path.read_bytes()
        for symbols, body, _ in object_functions(obj):
            for f in FUNCS:
                marker = f["marker"]
                if any(marker in s for s in symbols) and (
                        not f.get("by_length") or len(body) == f["end"] - f["start"]):
                    found[marker].append((body, operands_of(obj, symbols[0])))
    rebuilt = {}
    for marker, rows in found.items():
        bodies = {body for body, _ in rows}
        require(len(rows) >= 1 and len(bodies) == 1, "expected one rebuilt body for " + marker)
        rebuilt[marker] = rows[0]
    return rebuilt


def read(image, address, size):
    at = image.offset(address)
    return bytes(image.blob[at:at + size])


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
            require(image.relative().get(dest) == code, "linked operand")
            row["slot_value"] = hex(code)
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
    for site, window_id in EXCHANGE_CALLERS.items():
        window = registry.get(window_id)
        require(window is not None and window["component"] == "exchange"
                and window["start"] <= site < window["end"], "exchange caller window")
    first, second = build("a"), build("b")
    records, unclaimed, rebuilt, offset = [], [], b"", 0
    for func in FUNCS:
        start, end = func["start"], func["end"]
        require(image.exact_fde(start) == (start, end), "FDE")
        linked = read(image, start, end - start)
        body, operands = first[func["marker"]]
        require((body, operands) == second[func["marker"]], "second build differs")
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

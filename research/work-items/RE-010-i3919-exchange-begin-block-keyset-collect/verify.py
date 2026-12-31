"""RE-010. Rebuild the exchange begin-block key-set collect 0x22c06b0 and its filter step 0x294c650;
compare them with node #115.

0x22c06b0 is BTreeSet<&K>::from_iter over an L1Map key iterator filtered by a captured mode byte
(mode 2 drops keys 125 and 135): the Vec collect is inlined, then stable sort (insertion sort
0x26d2df0 below 21 rows, else driftsort_main through the GOT) and the bulk build 0x243c5e0.
0x294c650 is the filter's find/try_fold over the L1Map iterator (VecDeque slices at tag 2, else
btree Iter::next 0x2388170). 0x26d2df0 is the insertion sort for the collected references.
Every direct call site is pinned.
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
WORK = ROOT / "work/exchange115/begin-block-keyset-collect"
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-002-node115-std-census"),
                str(HERE.parent / "RE-001-node115-foundation-utc-time")]
from bole_rate115 import load_image
from byte_progress import compare, digest, load_registry, require
from census import object_functions
from compare import object_operands, payload
from elf_index import sections

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
GOT, PLT = 9, 4
BEGIN_BLOCK = (0x2BDF8F0, 0x2BEAFA1)
CODE = {
    "_rjem_malloc": (0x6355830, "node115-native-w3-tls-0315"),
    "_rjem_sdallocx": (0x635DE30, "node115-native-w3-tls-0320"),
    "handle_error": (0x141E264, "node115-std-141e264"),
    "filter_find": (0x294C650, None),
    "do_reserve": (0x231E050, "node115-coll-w12-231e050"),
    "bulk_build": (0x243C5E0, "node115-rsc-243c5e0"),
    "insertion_sort": (0x26D2DF0, "node115-exchange-begin-block-keyset-sort-26d2df0"),
    "driftsort_main": (0x4F3A3E0, "node115-coll-w12-4f3a3e0"),
    "btree_iter_next": (0x2388170, "node115-w20-sysroot-mono-2388170"),
    "_Unwind_Resume": (0x63F0A50, None),
}
SYMBOL = {
    "_rjem_malloc": "_rjem_malloc",
    "_rjem_sdallocx": "_rjem_sdallocx",
    "handle_error": "12handle_error",
    "filter_find": "try_fold",
    "do_reserve": "do_reserve_and_handle",
    "bulk_build": "bulk_build_from_sorted_iter",
    "insertion_sort": "insertion_sort_shift_left",
    "driftsort_main": "driftsort_main",
    "btree_iter_next": "btree..map..Iter",
    "_Unwind_Resume": "_Unwind_Resume",
}
INTERMEDIATE = ()
S = (GOT, "_rjem_sdallocx")
FUNCS = [
    dict(name="keyset_collect", start=0x22C06B0, end=0x22C08E8, claim=True,
         marker="btree..set..BTreeSet$LT$T$GT$$u20$as$u20$core..iter..traits..collect..FromIterator",
         fields={0x4B: (PLT, "filter_find"), 0x67: (GOT, "_rjem_malloc"), 0x117: (PLT, "filter_find"),
                 0x143: (PLT, "do_reserve"), 0x195: (PLT, "bulk_build"), 0x1D6: (PLT, "insertion_sort"),
                 0x1E8: (GOT, "handle_error"), 0x1F9: (GOT, "driftsort_main"), 0x22C: S,
                 0x234: (PLT, "_Unwind_Resume")}, callers=(0x2BE0C2B,)),
    dict(name="filter_find", start=0x294C650, end=0x294C77D, claim=True, marker="try_fold", by_length=True,
         fields={0xF4: (PLT, "btree_iter_next")}, callers=(0x22C06FA, 0x22C07C6)),
    dict(name="insertion_sort", start=0x26D2DF0, end=0x26D2E62, claim=True, marker="insertion_sort_shift_left",
         by_length=True, fields={}, callers=(0x22C0885,)),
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
    require(image.exact_fde(BEGIN_BLOCK[0]) == BEGIN_BLOCK, "begin-block FDE")
    for hop in INTERMEDIATE:
        sites = direct_callers(image, hop)
        require(sites and all(BEGIN_BLOCK[0] <= s < BEGIN_BLOCK[1] for s in sites), "intermediate caller")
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
        require(not func["claim"] or all(BEGIN_BLOCK[0] <= c < BEGIN_BLOCK[1] or any(
            g["start"] <= c < g["end"] for g in FUNCS if g["claim"]) for c in callers),
                "caller outside begin-block")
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
                        "direct_callers": [hex(c) for c in callers]})
        rebuilt += body
        offset += len(body)
    proof = {"target_sha256": TARGET, "rustc": "1.95.0", "records": records, "unclaimed_controls": unclaimed}
    for name, data in (("bindings.json", json.dumps(proof, indent=2, sort_keys=True)), ("rebuilt.hex", rebuilt.hex())):
        if args.save:
            (HERE / name).write_text(data + "\n")
        require((HERE / name).read_text() == data + "\n", "archive differs: " + name)


if __name__ == "__main__":
    main()

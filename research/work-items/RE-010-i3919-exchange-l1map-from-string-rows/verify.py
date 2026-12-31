"""RE-010. Rebuild the exchange L1Map row builder 0x4dbf670; compare it with node 115.

0x4dbf670 takes a Vec of 32-byte rows keyed by String, stable-sorts it by key (insertion sort
0x53e7100 or driftsort_main 0x4f3c480 through the GOT), drops duplicate keys so the last value wins
(0x5b2cd40), and builds Large(BTreeMap) above 64 rows (0x515dc90) or a shrunk Small(VecDeque)
(0x5804820). Its two direct call sites are pinned; each lies in an unregistered 766-byte FDE
(0x50fa520, 0x50fa820) that is a same-size sibling of the registered exchange windows 0x50fab20 and
0x50fb780, the callers of the u64-keyed row builder 0x4dc00f0. The std dedup 0x5b2cd40 is rebuilt
from the same probe and recorded with a rust-alloc dependency tag.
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
WORK = ROOT / "work/exchange115/l1map-from-string-rows"
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-002-node115-std-census"),
                str(HERE.parent / "RE-001-node115-foundation-utc-time")]
from bole_rate115 import load_image
from byte_progress import compare, digest, load_registry, require
from census import object_functions
from compare import object_operands, payload
from elf_index import sections

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
GOT, PLT = 9, 4
CALLER_FDES = {0x50FA599: (0x50FA520, 0x50FA81E), 0x50FA899: (0x50FA820, 0x50FAB1E)}
EXCHANGE_SIBLINGS = ("node115-i3919-w3-exchange-50fab20", "node115-i3919-w3-exchange-50fb780")
CODE = {
    "dedup_by": (0x5B2CD40, None),
    "btree_from_iter": (0x515DC90, "node115-coll-w12-515dc90"),
    "shrink_to": (0x5804820, "node115-w20-unattributed-b-5804820"),
    "insertion_sort": (0x53E7100, "node115-coll-w12-53e7100"),
    "driftsort_main": (0x4F3C480, "node115-coll-w12-4f3c480"),
    "drop_deque": (0x4DE8050, "node115-w20-unattributed-b-4de8050"),
    "drop_vec": (0x4DFD0B0, "node115-w20-unattributed-b-4dfd0b0"),
    "_Unwind_Resume": (0x63F0A50, None),
    "_rjem_sdallocx": (0x635DE30, "node115-native-w3-tls-0320"),
    "bcmp": ("sym:bcmp", None),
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
    "bcmp": "bcmp",
}
FUNCS = [
    dict(name="l1map_from_string_rows", start=0x4DBF670, end=0x4DBF77F, claim=True, marker="4exch8rows_map",
         fields={0x2D: (PLT, "dedup_by"), 0x67: (PLT, "btree_from_iter"), 0xA0: (PLT, "shrink_to"),
                 0xCE: (PLT, "insertion_sort"), 0xDE: (GOT, "driftsort_main"), 0xF0: (PLT, "drop_deque"),
                 0xF8: (PLT, "_Unwind_Resume"), 0x103: (PLT, "drop_vec"), 0x10B: (PLT, "_Unwind_Resume")},
         callers=(0x50FA599, 0x50FA899)),
    dict(name="vec_dedup_by_string_key", start=0x5B2CD40, end=0x5B2CEF6, claim=True, marker="8dedup_by",
         dependency="rust-alloc",
         fields={0x89: (GOT, "bcmp"), 0xC9: (GOT, "_rjem_sdallocx"), 0x143: (GOT, "bcmp"), 0x191: (GOT, "_rjem_sdallocx")},
         callers=(0x4DBF69C,)),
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
    for window_id in EXCHANGE_SIBLINGS:
        window = registry.get(window_id)
        require(window is not None and window["component"] == "exchange"
                and window["end"] - window["start"] == 766, "exchange sibling window")
    for site, (start, end) in CALLER_FDES.items():
        require(image.fde(site) == (start, end) and end - start == 766, "caller FDE")
        require(all(w["component"] == "exchange" for w in registry.values()
                    if w["target"] == "node115" and w["start"] < end and start < w["end"]), "caller FDE owner")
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
    for name, data in (("bindings.json", json.dumps(proof, indent=2, sort_keys=True)), ("rebuilt.hex", rebuilt.hex())):
        if args.save:
            (HERE / name).write_text(data + "\n")
        require((HERE / name).read_text() == data + "\n", "archive differs: " + name)


if __name__ == "__main__":
    main()
